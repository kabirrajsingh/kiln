// Package virtaxclient provides a Go gRPC client wrapper around the Virtax
// Control API (v0.1.20) with Bearer authentication, TLS/CA and plaintext
// endpoint handling, best-effort leader discovery, and convenience helpers for
// machines, disks, points, networks, inside exec/calls, secrets, and services.
package virtaxclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	clusterctlpb "github.com/kabirrajsingh/kiln/gen/virtax/control/cluster"
	diskpb "github.com/kabirrajsingh/kiln/gen/virtax/control/disk"
	guestservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/guest_service"
	hostservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/host_service"
	insidepb "github.com/kabirrajsingh/kiln/gen/virtax/control/inside"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/control/machine"
	networkpb "github.com/kabirrajsingh/kiln/gen/virtax/control/network"
	pointpb "github.com/kabirrajsingh/kiln/gen/virtax/control/point"
	secretpb "github.com/kabirrajsingh/kiln/gen/virtax/control/secret"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// DefaultPort is the default plaintext Virtax Control API gRPC port.
	DefaultPort = "7400"
	// DefaultTimeout is used when Config.Timeout is zero.
	DefaultTimeout = 30 * time.Second
	// maxLeaderRetries bounds retries performed by WithLeaderRefresh.
	maxLeaderRetries = 2
	// leaderDiscoveryTimeout bounds the best-effort Leadership RPC.
	leaderDiscoveryTimeout = 3 * time.Second
	// maxRecvMsgSize allows large unary responses without hitting the 4 MiB default.
	maxRecvMsgSize = 16 << 20
)

// Config configures a connection to a Virtax Control API endpoint.
type Config struct {
	// Endpoint accepts:
	//   - https://host[:port]  (TLS, defaults to port 443)
	//   - http://host[:port]   (plaintext, defaults to port 80)
	//   - host:port            (plaintext)
	//   - host                 (plaintext, defaults to port 7400)
	Endpoint string
	// APIKey is sent on every RPC as `authorization: Bearer <APIKey>`.
	APIKey string
	// CACertPath optionally specifies a PEM CA certificate bundle for TLS endpoints.
	CACertPath string
	// Insecure disables TLS certificate verification when connecting over https://.
	Insecure bool
	// Timeout is the default per-request timeout for helper RPCs and leader discovery.
	Timeout time.Duration
}

// Client wraps a gRPC connection and typed Virtax Control API stubs.
type Client struct {
	mu       sync.RWMutex
	cfg      Config
	useTLS   bool
	endpoint string
	leader   string
	conn     *grpc.ClientConn

	Cluster      clusterctlpb.ClusterClient
	Machine      machinepb.MachineClient
	Disk         diskpb.DiskClient
	Point        pointpb.PointClient
	Network      networkpb.NetworkClient
	Inside       insidepb.InsideClient
	Secret       secretpb.SecretClient
	HostService  hostservicepb.HostServiceClient
	GuestService guestservicepb.GuestServiceClient
}

// Connect dials the Virtax Control API endpoint, attaches Bearer auth
// interceptors, and performs best-effort leader discovery via Cluster/Leadership.
func Connect(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	target, useTLS, err := parseEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	creds, err := buildTransportCredentials(useTLS, cfg.CACertPath, cfg.Insecure)
	if err != nil {
		return nil, err
	}

	conn, err := dial(target, creds, cfg.APIKey)
	if err != nil {
		return nil, fmt.Errorf("virtaxclient: dial %s: %w", target, err)
	}

	c := &Client{
		cfg:      cfg,
		useTLS:   useTLS,
		endpoint: target,
	}
	c.setConn(conn, target, "", useTLS)

	if err := c.discoverLeader(ctx); err != nil {
		// Surface explicit auth errors immediately instead of hiding bad keys.
		if code := status.Code(err); code == codes.Unauthenticated || code == codes.PermissionDenied {
			_ = c.Close()
			return nil, fmt.Errorf("virtaxclient: auth failed on %s: %w", target, err)
		}
	}
	return c, nil
}

// Close closes the underlying gRPC connection.
func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// Endpoint returns the active gRPC target address (leader address once resolved).
func (c *Client) Endpoint() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.endpoint
}

// Leader returns the resolved leader node name, if reported by Cluster/Leadership.
func (c *Client) Leader() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.leader
}

// WithLeaderRefresh invokes fn and, if it fails with gRPC UNAVAILABLE (for
// example during a leader election), refreshes leadership and retries fn.
func (c *Client) WithLeaderRefresh(ctx context.Context, fn func(context.Context) error) error {
	var err error
	for attempt := 0; attempt <= maxLeaderRetries; attempt++ {
		err = fn(ctx)
		if err == nil {
			return nil
		}
		if status.Code(err) != codes.Unavailable {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt == maxLeaderRetries {
			return err
		}
		_ = c.discoverLeader(ctx)
		timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

// Version returns cluster build and rule version information.
func (c *Client) Version(ctx context.Context) (*clusterctlpb.VersionAnswer, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.clusterClient().Version(ctx, &clusterctlpb.VersionRequest{})
}

// Nodes returns control nodes, member workers/ingress nodes, and the current leader name.
func (c *Client) Nodes(ctx context.Context) (*clusterctlpb.NodesAnswer, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.clusterClient().Nodes(ctx, &clusterctlpb.NodesRequest{})
}

// Pool returns storage pool volume utilization across the cluster.
func (c *Client) Pool(ctx context.Context) (*clusterctlpb.PoolAnswer, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.clusterClient().Pool(ctx, &clusterctlpb.PoolRequest{})
}

func (c *Client) discoverLeader(ctx context.Context) error {
	timeout := c.cfg.Timeout
	if timeout <= 0 || timeout > leaderDiscoveryTimeout {
		timeout = leaderDiscoveryTimeout
	}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stream, err := c.clusterClient().Leadership(lctx, &clusterctlpb.LeadershipRequest{})
	if err != nil {
		return err
	}
	ans, err := stream.Recv()
	// Cancel immediately after receiving the first leadership update.
	cancel()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	leader := ans.GetLeader()
	if leader == nil || strings.TrimSpace(leader.GetAt()) == "" {
		return nil
	}

	leaderTarget, leaderTLS, err := parseLeaderAddress(leader.GetAt(), c.useTLS)
	if err != nil {
		return err
	}

	c.mu.RLock()
	curEndpoint := c.endpoint
	curTLS := c.useTLS
	c.mu.RUnlock()

	if curTLS && !leaderTLS {
		return fmt.Errorf("virtaxclient: refusing TLS downgrade from https to http leader %q", leader.GetAt())
	}

	if leaderTarget == curEndpoint && leaderTLS == curTLS {
		c.mu.Lock()
		c.leader = leader.GetName()
		c.mu.Unlock()
		return nil
	}

	creds, err := buildTransportCredentials(leaderTLS, c.cfg.CACertPath, c.cfg.Insecure)
	if err != nil {
		return err
	}
	newConn, err := dial(leaderTarget, creds, c.cfg.APIKey)
	if err != nil {
		return err
	}

	oldConn := c.setConn(newConn, leaderTarget, leader.GetName(), leaderTLS)
	if oldConn != nil {
		_ = oldConn.Close()
	}
	return nil
}

func (c *Client) setConn(conn *grpc.ClientConn, target, leader string, useTLS bool) *grpc.ClientConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.conn
	c.conn = conn
	c.endpoint = target
	c.leader = leader
	c.useTLS = useTLS
	c.Cluster = clusterctlpb.NewClusterClient(conn)
	c.Machine = machinepb.NewMachineClient(conn)
	c.Disk = diskpb.NewDiskClient(conn)
	c.Point = pointpb.NewPointClient(conn)
	c.Network = networkpb.NewNetworkClient(conn)
	c.Inside = insidepb.NewInsideClient(conn)
	c.Secret = secretpb.NewSecretClient(conn)
	c.HostService = hostservicepb.NewHostServiceClient(conn)
	c.GuestService = guestservicepb.NewGuestServiceClient(conn)
	return old
}

func (c *Client) clusterClient() clusterctlpb.ClusterClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Cluster
}

func (c *Client) machineClient() machinepb.MachineClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Machine
}

func (c *Client) diskClient() diskpb.DiskClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Disk
}

func (c *Client) pointClient() pointpb.PointClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Point
}

func (c *Client) networkClient() networkpb.NetworkClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Network
}

func (c *Client) insideClient() insidepb.InsideClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Inside
}

func (c *Client) secretClient() secretpb.SecretClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Secret
}

func (c *Client) hostServiceClient() hostservicepb.HostServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.HostService
}

func (c *Client) guestServiceClient() guestservicepb.GuestServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.GuestService
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.cfg.Timeout)
}

func dial(target string, creds credentials.TransportCredentials, apiKey string) (*grpc.ClientConn, error) {
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxRecvMsgSize)),
		grpc.WithUnaryInterceptor(unaryAuthInterceptor(apiKey)),
		grpc.WithStreamInterceptor(streamAuthInterceptor(apiKey)),
	}
	return grpc.NewClient(target, opts...)
}

func unaryAuthInterceptor(apiKey string) grpc.UnaryClientInterceptor {
	authVal := bearerValue(apiKey)
	return func(
		ctx context.Context,
		method string,
		req, reply any,
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		if authVal != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authVal)
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

func streamAuthInterceptor(apiKey string) grpc.StreamClientInterceptor {
	authVal := bearerValue(apiKey)
	return func(
		ctx context.Context,
		desc *grpc.StreamDesc,
		cc *grpc.ClientConn,
		method string,
		streamer grpc.Streamer,
		opts ...grpc.CallOption,
	) (grpc.ClientStream, error) {
		if authVal != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authVal)
		}
		return streamer(ctx, desc, cc, method, opts...)
	}
}

func bearerValue(apiKey string) string {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(key), "bearer ") {
		return key
	}
	return "Bearer " + key
}

func parseEndpoint(raw string) (target string, useTLS bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, errors.New("virtaxclient: empty endpoint")
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false, fmt.Errorf("virtaxclient: invalid endpoint %q: %w", raw, err)
		}
		host := u.Hostname()
		if host == "" {
			return "", false, fmt.Errorf("virtaxclient: missing host in endpoint %q", raw)
		}
		port := u.Port()
		switch strings.ToLower(u.Scheme) {
		case "https":
			if port == "" {
				port = "443"
			}
			return net.JoinHostPort(host, port), true, nil
		case "http":
			if port == "" {
				port = "80"
			}
			return net.JoinHostPort(host, port), false, nil
		default:
			return "", false, fmt.Errorf("virtaxclient: unsupported scheme %q in endpoint %q", u.Scheme, raw)
		}
	}

	// Plaintext host:port, [ipv6]:port, ipv6, or bare host.
	if host, port, splitErr := net.SplitHostPort(s); splitErr == nil {
		if host == "" || port == "" {
			return "", false, fmt.Errorf("virtaxclient: invalid host:port endpoint %q", raw)
		}
		return net.JoinHostPort(host, port), false, nil
	}
	bare := strings.Trim(s, "[]")
	return net.JoinHostPort(bare, DefaultPort), false, nil
}

func parseLeaderAddress(raw string, defaultTLS bool) (target string, useTLS bool, err error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		return parseEndpoint(s)
	}
	target, _, err = parseEndpoint(s)
	if err != nil {
		return "", false, err
	}
	return target, defaultTLS, nil
}

func buildTransportCredentials(useTLS bool, caCertPath string, skipVerify bool) (credentials.TransportCredentials, error) {
	if !useTLS {
		return insecure.NewCredentials(), nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("virtaxclient: read CA cert %q: %w", caCertPath, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("virtaxclient: invalid PEM data in CA cert %q", caCertPath)
		}
	}
	return credentials.NewTLS(&tls.Config{
		RootCAs:            pool,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: skipVerify,
	}), nil
}

func makeDescribed(name string, labels map[string]string, tags []string) *machinemodelpb.Described {
	if name == "" && len(labels) == 0 && len(tags) == 0 {
		return nil
	}
	d := &machinemodelpb.Described{}
	if name != "" {
		n := name
		d.Name = &n
	}
	if len(labels) > 0 {
		cp := make(map[string]string, len(labels))
		for k, v := range labels {
			cp[k] = v
		}
		d.Labels = &machinemodelpb.Labels{Labels: cp}
	}
	if len(tags) > 0 {
		cp := make([]string, len(tags))
		copy(cp, tags)
		d.Tags = &machinemodelpb.Tags{Tags: cp}
	}
	return d
}

// compile-time check that clusterpb is referenced as intended for exported callers.
var _ *clusterpb.Placed
