package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	initpb "github.com/kabirrajsingh/kiln/gen/virtax/init"
	"github.com/kabirrajsingh/kiln/internal/guest"
	"google.golang.org/grpc"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "kiln-guest: usage: kiln-guest <unix-socket-path>")
		os.Exit(2)
	}
	sockPath := strings.TrimSpace(os.Args[len(os.Args)-1])
	if sockPath == "" {
		fmt.Fprintln(os.Stderr, "kiln-guest: empty socket path")
		os.Exit(2)
	}

	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "kiln-guest: create socket dir: %v\n", err)
		os.Exit(1)
	}
	if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "kiln-guest: remove stale socket %s: %v\n", sockPath, err)
		os.Exit(1)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln-guest: listen unix %s: %v\n", sockPath, err)
		os.Exit(1)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(16<<20),
		grpc.MaxSendMsgSize(64<<20),
	)
	svc := guest.NewService()
	defer func() { _ = svc.Close() }()
	initpb.RegisterGuestServer(grpcServer, svc)
	guestv1.RegisterRunnerServer(grpcServer, svc)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("kiln-guest shutting down")
		grpcServer.GracefulStop()
	}()

	log.Printf("kiln-guest listening on unix://%s", sockPath)
	if err := grpcServer.Serve(ln); err != nil {
		fmt.Fprintf(os.Stderr, "kiln-guest: serve: %v\n", err)
		os.Exit(1)
	}
}
