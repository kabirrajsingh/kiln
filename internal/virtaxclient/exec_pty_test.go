package virtaxclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	insidepb "github.com/kabirrajsingh/kiln/gen/virtax/control/inside"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type fakePTYServer struct {
	insidepb.UnimplementedInsideServer

	mu         sync.Mutex
	start      *insidepb.ExecStart
	stdin      bytes.Buffer
	gotEnd     bool
	resizes    []ResizeEvent
	signals    []insidepb.Signal
	onStart    func(stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written])
	exitCode   int32
	exitSignal string
	taken      bool
	stdoutSeq  [][]byte
	stderrSeq  [][]byte
	waitForAll bool
	allReady   chan struct{}
}

func (s *fakePTYServer) Exec(stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written]) error {
	var sendMu sync.Mutex
	send := func(w *insidepb.Written) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(w)
	}

	first, err := stream.Recv()
	if err != nil {
		return err
	}
	startReq := first.GetStart()
	if startReq == nil {
		return status.Error(codes.InvalidArgument, "expected ExecStart first")
	}
	s.mu.Lock()
	s.start = startReq
	onStart := s.onStart
	stdoutSeq := append([][]byte(nil), s.stdoutSeq...)
	stderrSeq := append([][]byte(nil), s.stderrSeq...)
	exitCode := s.exitCode
	exitSignal := s.exitSignal
	taken := s.taken
	waitForAll := s.waitForAll
	allReady := s.allReady
	s.mu.Unlock()

	if onStart != nil {
		onStart(stream)
		return nil
	}

	for _, chunk := range stdoutSeq {
		if err := send(&insidepb.Written{Written: &insidepb.Written_Output{Output: chunk}}); err != nil {
			return err
		}
	}
	for _, chunk := range stderrSeq {
		if err := send(&insidepb.Written{Written: &insidepb.Written_Errors{Errors: chunk}}); err != nil {
			return err
		}
	}

	if taken {
		return send(&insidepb.Written{Written: &insidepb.Written_Taken{Taken: &insidepb.Taken{}}})
	}

	if waitForAll {
		for {
			req, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			typed := req.GetTyped()
			if typed == nil {
				continue
			}
			s.mu.Lock()
			switch t := typed.GetTyped().(type) {
			case *insidepb.Typed_Bytes:
				s.stdin.Write(t.Bytes)
			case *insidepb.Typed_End:
				s.gotEnd = true
			case *insidepb.Typed_Resize:
				s.resizes = append(s.resizes, ResizeEvent{
					Columns: t.Resize.GetColumns(),
					Rows:    t.Resize.GetRows(),
				})
			case *insidepb.Typed_Signal:
				s.signals = append(s.signals, t.Signal)
			}
			done := s.gotEnd && len(s.resizes) > 0 && len(s.signals) > 0
			s.mu.Unlock()
			if done {
				if allReady != nil {
					close(allReady)
					allReady = nil
				}
				break
			}
		}
	}

	if exitSignal != "" {
		return send(&insidepb.Written{
			Written: &insidepb.Written_Exited{
				Exited: &insidepb.Exited{Exited: &insidepb.Exited_Signal{Signal: exitSignal}},
			},
		})
	}
	return send(&insidepb.Written{
		Written: &insidepb.Written_Exited{
			Exited: &insidepb.Exited{Exited: &insidepb.Exited_Code{Code: exitCode}},
		},
	})
}

func startFakePTYClient(t *testing.T, srv *fakePTYServer) *Client {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gs := grpc.NewServer()
	insidepb.RegisterInsideServer(gs, srv)
	go func() {
		_ = gs.Serve(lis)
	}()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		gs.Stop()
		_ = lis.Close()
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		gs.Stop()
		_ = lis.Close()
	})
	return &Client{
		cfg:    Config{Endpoint: lis.Addr().String(), Timeout: 5 * time.Second},
		conn:   conn,
		Inside: insidepb.NewInsideClient(conn),
	}
}

func TestExecInteractiveFullFlow(t *testing.T) {
	srv := &fakePTYServer{
		stdoutSeq:  [][]byte{[]byte("hello "), []byte("pty\n")},
		stderrSeq:  [][]byte{[]byte("warn1\n"), []byte("warn2\n")},
		exitCode:   42,
		waitForAll: true,
		allReady:   make(chan struct{}),
	}
	client := startFakePTYClient(t, srv)

	resizeCh := make(chan ResizeEvent, 2)
	signalCh := make(chan insidepb.Signal, 2)
	resizeCh <- ResizeEvent{Columns: 120, Rows: 40}
	signalCh <- insidepb.Signal_SIGNAL_INT
	close(resizeCh)
	close(signalCh)

	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := client.ExecInteractive(ctx, "mch_abc123", InteractiveExecOpts{
		Command:  []string{"/bin/sh", "-i"},
		Cwd:      "/workspace",
		Env:      map[string]string{"TERM": "xterm-256color"},
		User:     "root",
		Columns:  80,
		Rows:     24,
		Stdin:    strings.NewReader("echo hi\nexit\n"),
		Stdout:   &stdout,
		Stderr:   &stderr,
		ResizeCh: resizeCh,
		SignalCh: signalCh,
	})
	if err != nil {
		t.Fatalf("ExecInteractive: %v", err)
	}
	if res.ExitCode != 42 {
		t.Fatalf("exit code = %d, want 42", res.ExitCode)
	}
	if res.Duration <= 0 {
		t.Fatalf("expected positive duration, got %v", res.Duration)
	}
	if got := stdout.String(); got != "hello pty\n" {
		t.Fatalf("stdout = %q, want %q", got, "hello pty\n")
	}
	if got := stderr.String(); got != "warn1\nwarn2\n" {
		t.Fatalf("stderr = %q, want %q", got, "warn1\nwarn2\n")
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.start == nil || srv.start.GetMachine() != "mch_abc123" {
		t.Fatalf("unexpected start machine: %+v", srv.start)
	}
	ex := srv.start.GetExec()
	if ex.GetCwd() != "/workspace" || ex.GetUser() != "root" || ex.GetEnv()["TERM"] != "xterm-256color" {
		t.Fatalf("unexpected exec metadata: %+v", ex)
	}
	if ex.GetTerminal() == nil || ex.GetTerminal().GetColumns() != 80 || ex.GetTerminal().GetRows() != 24 {
		t.Fatalf("unexpected terminal size: %+v", ex.GetTerminal())
	}
	if !srv.gotEnd {
		t.Fatalf("expected Typed_End after stdin EOF")
	}
	if srv.stdin.String() != "echo hi\nexit\n" {
		t.Fatalf("stdin = %q, want %q", srv.stdin.String(), "echo hi\nexit\n")
	}
	if len(srv.resizes) != 1 || srv.resizes[0] != (ResizeEvent{Columns: 120, Rows: 40}) {
		t.Fatalf("resizes = %+v, want [{120 40}]", srv.resizes)
	}
	if len(srv.signals) != 1 || srv.signals[0] != insidepb.Signal_SIGNAL_INT {
		t.Fatalf("signals = %+v, want [SIGNAL_INT]", srv.signals)
	}
}

func TestExecInteractiveValidationAndEdgeCases(t *testing.T) {
	srv := &fakePTYServer{exitSignal: "SIGTERM"}
	client := startFakePTYClient(t, srv)

	if _, err := client.ExecInteractive(context.Background(), "", InteractiveExecOpts{Command: []string{"sh"}}); err == nil {
		t.Fatalf("expected error for empty machineID")
	}
	if _, err := client.ExecInteractive(context.Background(), "mch_1", InteractiveExecOpts{}); err == nil {
		t.Fatalf("expected error for empty command")
	}

	// Blocking stdin reader must not hang ExecInteractive after remote exit.
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	defer func() { _ = pr.Close() }()

	done := make(chan error, 1)
	var res *InteractiveExecResult
	go func() {
		var err error
		res, err = client.ExecInteractive(context.Background(), "mch_1", InteractiveExecOpts{
			Command: []string{"/bin/sh"},
			Stdin:   pr,
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ExecInteractive with blocking stdin: %v", err)
		}
		if res.Signal != "SIGTERM" {
			t.Fatalf("signal = %q, want SIGTERM", res.Signal)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ExecInteractive hung waiting for blocking stdin reader")
	}

	// Written_Taken returns error promptly.
	takenSrv := &fakePTYServer{taken: true}
	takenClient := startFakePTYClient(t, takenSrv)
	if _, err := takenClient.ExecInteractive(context.Background(), "mch_2", InteractiveExecOpts{Command: []string{"sh"}}); err == nil {
		t.Fatalf("expected error on Written_Taken")
	}

	// Zero Columns/Rows omits Terminal message.
	noTermSrv := &fakePTYServer{exitCode: 0}
	noTermClient := startFakePTYClient(t, noTermSrv)
	if _, err := noTermClient.ExecInteractive(context.Background(), "mch_3", InteractiveExecOpts{Command: []string{"true"}}); err != nil {
		t.Fatalf("ExecInteractive without terminal: %v", err)
	}
	noTermSrv.mu.Lock()
	term := noTermSrv.start.GetExec().GetTerminal()
	noTermSrv.mu.Unlock()
	if term != nil {
		t.Fatalf("expected nil Terminal when Columns/Rows are 0, got %+v", term)
	}
}
