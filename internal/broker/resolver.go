package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrNoSuchCaller is returned when the source IP does not belong to any microVM
// currently placed on this Virtax worker.
var ErrNoSuchCaller = errors.New("no such caller")

const (
	hostedCallChunkSize     = 1 << 20  // 1 MiB request chunks
	maxHostedResponseBytes  = 64 << 20 // 64 MiB response safety cap
)

// CallerIdentity identifies a verified microVM returned by Hosted/WhoIs.
type CallerIdentity struct {
	MachineID string `json:"machine_id"`
	Name      string `json:"name,omitempty"`
	Phase     string `json:"phase,omitempty"`
}

// CallerResolver authenticates source IPs against the Virtax worker and proxies
// unary RPCs to guest services on this worker.
type CallerResolver interface {
	WhoIs(ctx context.Context, ip string) (*CallerIdentity, error)
	CallGuest(ctx context.Context, machineID, service, method string, reqBytes []byte) ([]byte, error)
}

// NormalizeIP strips ports, zone IDs, and IPv4-mapped IPv6 prefixes (::ffff:).
func NormalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return s
}

// HostedClientResolver implements CallerResolver over virtax.cluster.HostedClient.
type HostedClientResolver struct {
	client clusterpb.HostedClient
}

// NewHostedClientResolver creates a CallerResolver backed by a Virtax HostedClient.
func NewHostedClientResolver(client clusterpb.HostedClient) *HostedClientResolver {
	return &HostedClientResolver{client: client}
}

// WhoIs resolves a remote IP to the microVM hosted on this worker.
func (r *HostedClientResolver) WhoIs(ctx context.Context, ip string) (*CallerIdentity, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("hosted client not configured")
	}
	cleanIP := NormalizeIP(ip)
	if cleanIP == "" {
		return nil, ErrNoSuchCaller
	}

	placed, err := r.client.WhoIs(ctx, &clusterpb.WhoIsRequest{Address: cleanIP})
	if err != nil {
		if isNoSuchCallerError(err) {
			return nil, ErrNoSuchCaller
		}
		return nil, fmt.Errorf("hosted WhoIs(%s): %w", cleanIP, err)
	}
	if placed == nil || placed.GetId() == "" {
		return nil, ErrNoSuchCaller
	}

	return &CallerIdentity{
		MachineID: placed.GetId(),
		Name:      placed.GetName(),
		Phase:     placed.GetPhase().String(),
	}, nil
}

// CallGuest proxies a unary guest RPC through the Virtax worker Hosted/Call bidi stream.
func (r *HostedClientResolver) CallGuest(ctx context.Context, machineID, service, method string, reqBytes []byte) ([]byte, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("hosted client not configured")
	}
	if strings.TrimSpace(machineID) == "" || strings.TrimSpace(service) == "" || strings.TrimSpace(method) == "" {
		return nil, errors.New("machine_id, service, and method are required")
	}

	stream, err := r.client.Call(ctx)
	if err != nil {
		return nil, fmt.Errorf("hosted Call open: %w", err)
	}

	startMsg := &clusterpb.HostedCallRequest{
		Request: &clusterpb.HostedCallRequest_Start{
			Start: &clusterpb.HostedCallStart{
				Machine: machineID,
				Service: service,
				Method:  method,
			},
		},
	}
	if err := stream.Send(startMsg); err != nil {
		return nil, fmt.Errorf("hosted Call send start: %w", err)
	}

	// Virtax's Hosted/Call -> init -> guest service bridge requires at least one Chunk frame
	// even for empty unary protobuf requests; otherwise Go gRPC unary servers fail with Unknown "EOF".
	if len(reqBytes) == 0 {
		chunkMsg := &clusterpb.HostedCallRequest{
			Request: &clusterpb.HostedCallRequest_Chunk{
				Chunk: &clusterpb.HostedChunk{Bytes: nil},
			},
		}
		if err := stream.Send(chunkMsg); err != nil {
			return nil, fmt.Errorf("hosted Call send empty chunk: %w", err)
		}
	} else {
		for offset := 0; offset < len(reqBytes); offset += hostedCallChunkSize {
			end := offset + hostedCallChunkSize
			if end > len(reqBytes) {
				end = len(reqBytes)
			}
			chunkMsg := &clusterpb.HostedCallRequest{
				Request: &clusterpb.HostedCallRequest_Chunk{
					Chunk: &clusterpb.HostedChunk{Bytes: reqBytes[offset:end]},
				},
			}
			if err := stream.Send(chunkMsg); err != nil {
				return nil, fmt.Errorf("hosted Call send chunk: %w", err)
			}
		}
	}

	if err := stream.CloseSend(); err != nil {
		return nil, fmt.Errorf("hosted Call close send: %w", err)
	}

	var buf bytes.Buffer
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if isNoSuchCallerError(err) {
				return nil, fmt.Errorf("%w: %v", ErrNoSuchCaller, err)
			}
			return nil, fmt.Errorf("hosted Call recv: %w", err)
		}
		data := chunk.GetBytes()
		if buf.Len()+len(data) > maxHostedResponseBytes {
			return nil, fmt.Errorf("hosted Call response exceeds %d bytes", maxHostedResponseBytes)
		}
		buf.Write(data)
	}
	return buf.Bytes(), nil
}

func isNoSuchCallerError(err error) bool {
	if errors.Is(err, ErrNoSuchCaller) {
		return true
	}
	if st, ok := status.FromError(err); ok {
		if st.Code() == codes.NotFound {
			return true
		}
		msg := strings.ToLower(st.Message())
		if strings.Contains(msg, "nosuchcaller") || strings.Contains(msg, "no such caller") {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "nosuchcaller") || strings.Contains(msg, "no such caller")
}
