package main

import (
	"context"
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

	resolver := broker.NewHostedClientResolver(clusterpb.NewHostedClient(conn))
	srv, err := broker.NewServer(broker.ServerOptions{
		Config:     cfg,
		Resolver:   resolver,
		AdminToken: adminToken,
		SigningKey: signingKey,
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

	log.Printf("kiln-host listening on %s (worker=%s, cas_dir=%s)", ln.Addr().String(), target, cfg.CASDir)
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "kiln-host: serve: %v\n", err)
		os.Exit(1)
	}
}
