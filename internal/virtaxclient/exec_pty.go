package virtaxclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	insidepb "github.com/kabirrajsingh/kiln/gen/virtax/control/inside"
)

const interactiveStdinChunkSize = 32 << 10 // 32 KiB for responsive interactive input

// ResizeEvent carries a PTY window dimension update sent via Typed_Resize.
type ResizeEvent struct {
	Columns uint32
	Rows    uint32
}

// InteractiveExecOpts configures a bidirectional PTY execution over Inside/Exec.
type InteractiveExecOpts struct {
	Command  []string
	Cwd      string
	Env      map[string]string
	User     string
	Columns  uint32
	Rows     uint32
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	ResizeCh <-chan ResizeEvent
	SignalCh <-chan insidepb.Signal
}

// InteractiveExecResult contains the exit outcome and elapsed duration of an interactive exec.
type InteractiveExecResult struct {
	ExitCode int32
	Signal   string
	Duration time.Duration
}

// ExecInteractive runs a command over the Inside/Exec bidirectional stream with optional
// PTY sizing, live stdin streaming, terminal resize forwarding, and signal forwarding.
func (c *Client) ExecInteractive(ctx context.Context, machineID string, opts InteractiveExecOpts) (*InteractiveExecResult, error) {
	if machineID == "" {
		return nil, errors.New("virtaxclient: ExecInteractive requires machineID")
	}
	if len(opts.Command) == 0 {
		return nil, errors.New("virtaxclient: ExecInteractive requires at least one command element")
	}

	execSpec := &insidepb.Exec{
		Command: opts.Command,
		Env:     opts.Env,
	}
	if opts.Cwd != "" {
		cwd := opts.Cwd
		execSpec.Cwd = &cwd
	}
	if opts.User != "" {
		user := opts.User
		execSpec.User = &user
	}
	if opts.Columns > 0 || opts.Rows > 0 {
		execSpec.Terminal = &insidepb.Terminal{
			Columns: opts.Columns,
			Rows:    opts.Rows,
		}
	}

	start := time.Now()
	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := c.insideClient().Exec(streamCtx)
	if err != nil {
		cancel()
		return nil, err
	}

	var (
		sendMu     sync.Mutex
		sendClosed bool
	)
	send := func(req *insidepb.ExecRequest) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		if sendClosed {
			return io.ErrClosedPipe
		}
		return stream.Send(req)
	}
	closeSend := func() {
		sendMu.Lock()
		if !sendClosed {
			sendClosed = true
			_ = stream.CloseSend()
		}
		sendMu.Unlock()
	}

	if err := send(&insidepb.ExecRequest{
		Request: &insidepb.ExecRequest_Start{
			Start: &insidepb.ExecStart{
				Machine: machineID,
				Exec:    execSpec,
			},
		},
	}); err != nil {
		cancel()
		closeSend()
		return nil, fmt.Errorf("virtaxclient: interactive exec start send: %w", err)
	}

	var ctrlDone chan struct{}
	if opts.ResizeCh != nil || opts.SignalCh != nil {
		ctrlDone = make(chan struct{})
		go func() {
			defer close(ctrlDone)
			resizeCh := opts.ResizeCh
			signalCh := opts.SignalCh
			for resizeCh != nil || signalCh != nil {
				select {
				case <-streamCtx.Done():
					return
				case ev, ok := <-resizeCh:
					if !ok {
						resizeCh = nil
						continue
					}
					if err := send(&insidepb.ExecRequest{
						Request: &insidepb.ExecRequest_Typed{
							Typed: &insidepb.Typed{
								Typed: &insidepb.Typed_Resize{
									Resize: &insidepb.Resize{
										Columns: ev.Columns,
										Rows:    ev.Rows,
									},
								},
							},
						},
					}); err != nil {
						return
					}
				case sig, ok := <-signalCh:
					if !ok {
						signalCh = nil
						continue
					}
					if err := send(&insidepb.ExecRequest{
						Request: &insidepb.ExecRequest_Typed{
							Typed: &insidepb.Typed{
								Typed: &insidepb.Typed_Signal{
									Signal: sig,
								},
							},
						},
					}); err != nil {
						return
					}
				}
			}
		}()
	}

	// Stdin forwarding exits on EOF, read error, send error, or context cancel.
	// We intentionally do not wait for Read() on return because an interactive TTY
	// or pipe reader may remain blocked after the remote process exits.
	if opts.Stdin != nil {
		go func() {
			buf := make([]byte, interactiveStdinChunkSize)
			for {
				if streamCtx.Err() != nil {
					return
				}
				n, readErr := opts.Stdin.Read(buf)
				if n > 0 {
					if err := send(&insidepb.ExecRequest{
						Request: &insidepb.ExecRequest_Typed{
							Typed: &insidepb.Typed{
								Typed: &insidepb.Typed_Bytes{Bytes: buf[:n]},
							},
						},
					}); err != nil {
						return
					}
				}
				if errors.Is(readErr, io.EOF) {
					_ = send(&insidepb.ExecRequest{
						Request: &insidepb.ExecRequest_Typed{
							Typed: &insidepb.Typed{
								Typed: &insidepb.Typed_End{End: true},
							},
						},
					})
					return
				}
				if readErr != nil {
					return
				}
			}
		}()
	}

	defer func() {
		// Cancel before closeSend so any in-flight stream.Send unblocks and releases sendMu.
		cancel()
		closeSend()
		if ctrlDone != nil {
			<-ctrlDone
		}
	}()

	var res InteractiveExecResult
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			res.Duration = time.Since(start)
			return &res, err
		}
		switch w := msg.GetWritten().(type) {
		case *insidepb.Written_Output:
			if opts.Stdout != nil && len(w.Output) > 0 {
				if _, err := opts.Stdout.Write(w.Output); err != nil {
					res.Duration = time.Since(start)
					return &res, fmt.Errorf("virtaxclient: write stdout: %w", err)
				}
			}
		case *insidepb.Written_Errors:
			if opts.Stderr != nil && len(w.Errors) > 0 {
				if _, err := opts.Stderr.Write(w.Errors); err != nil {
					res.Duration = time.Since(start)
					return &res, fmt.Errorf("virtaxclient: write stderr: %w", err)
				}
			}
		case *insidepb.Written_Exited:
			if w.Exited != nil {
				switch e := w.Exited.GetExited().(type) {
				case *insidepb.Exited_Code:
					res.ExitCode = e.Code
				case *insidepb.Exited_Signal:
					res.Signal = e.Signal
					res.ExitCode = 1
				}
			}
		case *insidepb.Written_Taken:
			res.Duration = time.Since(start)
			return &res, errors.New("virtaxclient: exec stream taken over by another caller")
		}
	}

	res.Duration = time.Since(start)
	return &res, nil
}
