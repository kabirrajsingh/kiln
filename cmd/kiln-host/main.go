package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	"github.com/kabirrajsingh/kiln/internal/broker"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	var (
		listenAddr   = flag.String("listen", "", "IP address (or host:port) to listen on (Virtax passes 169.254.169.254)")
		configPath   = flag.String("config", "", "Path to JSON config file")
		workerSocket = flag.String("worker", "", "Path to Virtax worker Hosted gRPC Unix socket")
	)
	flag.Parse()

	if strings.TrimSpace(*listenAddr) == "" {
		fmt.Fprintln(os.Stderr, "kiln-host: --listen is required")
		os.Exit(2)
	}
	if strings.TrimSpace(*workerSocket) == "" {
		fmt.Fprintln(os.Stderr, "kiln-host: --worker is required")
		os.Exit(2)
	}

	adminToken := os.Getenv("KILN_ADMIN_TOKEN")
	if strings.TrimSpace(adminToken) == "" {
		fmt.Fprintln(os.Stderr, "kiln-host: KILN_ADMIN_TOKEN environment variable is required and must not be empty")
		os.Exit(1)
	}
	signingKey := os.Getenv("KILN_SIGNING_KEY")
	if strings.TrimSpace(signingKey) == "" {
		fmt.Fprintln(os.Stderr, "kiln-host: KILN_SIGNING_KEY environment variable is required and must not be empty")
		os.Exit(1)
	}

	cfg, err := broker.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-host: load config: %v\n", err)
		os.Exit(1)
	}

	target := *workerSocket
	if !strings.HasPrefix(target, "unix://") {
		target = "unix://" + target
	}
	conn, err := grpc.NewClient(
		target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(64<<20),
			grpc.MaxCallSendMsgSize(16<<20),
		),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-host: dial worker socket %s: %v\n", target, err)
		os.Exit(1)
	}
	defer conn.Close()

	attestKeyRaw := os.Getenv("KILN_ATTEST_ED25519_KEY")
	attestPriv, err := loadAttestEd25519Key(attestKeyRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-host: load KILN_ATTEST_ED25519_KEY: %v\n", err)
		os.Exit(1)
	}
	attestMode := "ephemeral"
	if attestPriv != nil {
		attestMode = "configured"
	}

	resolver := broker.NewHostedClientResolver(clusterpb.NewHostedClient(conn))
	srv, err := broker.NewServer(broker.ServerOptions{
		Config:           cfg,
		Resolver:         resolver,
		AdminToken:       adminToken,
		SigningKey:       signingKey,
		AttestPrivateKey: attestPriv,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-host: init broker server: %v\n", err)
		os.Exit(1)
	}

	bindAddr := *listenAddr
	if _, _, err := net.SplitHostPort(bindAddr); err != nil {
		bindAddr = net.JoinHostPort(bindAddr, strconv.Itoa(cfg.ListenPort))
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-host: listen %s: %v\n", bindAddr, err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("kiln-host listening on %s (worker=%s, cas_dir=%s, attest_key_id=%s, attest_key_mode=%s)",
		ln.Addr().String(), target, cfg.CASDir, srv.AttestKeyID(), attestMode)
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "kiln-host: serve: %v\n", err)
		os.Exit(1)
	}
}

func loadAttestEd25519Key(raw string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if strings.Contains(s, "-----BEGIN ") {
		if !strings.Contains(s, "\n") && strings.Contains(s, `\n`) {
			s = strings.ReplaceAll(s, `\n`, "\n")
		}
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM block")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS#8 private key is not Ed25519")
		}
		return priv, nil
	}
	if b, err := hex.DecodeString(s); err == nil {
		return ed25519KeyFromBytes(b, "hex")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return ed25519KeyFromBytes(b, "base64")
		}
	}
	return nil, errors.New("expected PKCS#8 PEM, hex (32/64 bytes), or base64 (32/64 bytes)")
}

func ed25519KeyFromBytes(b []byte, format string) (ed25519.PrivateKey, error) {
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		priv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(priv, b)
		return priv, nil
	default:
		return nil, fmt.Errorf("invalid %s Ed25519 key length %d (want %d-byte seed or %d-byte private key)",
			format, len(b), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}
