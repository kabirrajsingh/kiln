package virtaxclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	guestservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/guest_service"
	hostservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/host_service"
	insidepb "github.com/kabirrajsingh/kiln/gen/virtax/control/inside"
	secretpb "github.com/kabirrajsingh/kiln/gen/virtax/control/secret"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"google.golang.org/protobuf/proto"
)

// MaxCallChunkSize caps each framed payload chunk sent over Inside/Call and Inside/Exec stdin.
const MaxCallChunkSize = 1 << 20 // 1 MiB

// ExecOpts configures a non-interactive command execution over Inside/Exec.
type ExecOpts struct {
	Command    []string
	Cwd        string
	Env        map[string]string
	User       string
	TimeoutSec uint64
	Stdin      []byte
}

// ExecResult contains collected output and exit status from Inside/Exec.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int32
	Signal   string
	Duration time.Duration
}

// Exec runs a command inside a running machine over the Inside/Exec bidi stream.
func (c *Client) Exec(ctx context.Context, machineID string, opts ExecOpts) (*ExecResult, error) {
	if machineID == "" {
		return nil, errors.New("virtaxclient: Exec requires machineID")
	}
	if len(opts.Command) == 0 {
		return nil, errors.New("virtaxclient: Exec requires at least one command element")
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
	if opts.TimeoutSec > 0 {
		t := opts.TimeoutSec
		execSpec.Timeout = &t
	}

	start := time.Now()
	stream, err := c.insideClient().Exec(ctx)
	if err != nil {
		return nil, err
	}

	if err := stream.Send(&insidepb.ExecRequest{
		Request: &insidepb.ExecRequest_Start{
			Start: &insidepb.ExecStart{
				Machine: machineID,
				Exec:    execSpec,
			},
		},
	}); err != nil {
		return nil, fmt.Errorf("virtaxclient: exec start send: %w", err)
	}

	for offset := 0; offset < len(opts.Stdin); offset += MaxCallChunkSize {
		end := offset + MaxCallChunkSize
		if end > len(opts.Stdin) {
			end = len(opts.Stdin)
		}
		if err := stream.Send(&insidepb.ExecRequest{
			Request: &insidepb.ExecRequest_Typed{
				Typed: &insidepb.Typed{
					Typed: &insidepb.Typed_Bytes{Bytes: opts.Stdin[offset:end]},
				},
			},
		}); err != nil {
			return nil, fmt.Errorf("virtaxclient: exec stdin send: %w", err)
		}
	}

	if err := stream.Send(&insidepb.ExecRequest{
		Request: &insidepb.ExecRequest_Typed{
			Typed: &insidepb.Typed{
				Typed: &insidepb.Typed_End{End: true},
			},
		},
	}); err != nil {
		return nil, fmt.Errorf("virtaxclient: exec stdin EOF send: %w", err)
	}
	if err := stream.CloseSend(); err != nil {
		return nil, fmt.Errorf("virtaxclient: exec close send: %w", err)
	}

	var (
		stdout bytes.Buffer
		stderr bytes.Buffer
		res    ExecResult
	)
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch w := msg.GetWritten().(type) {
		case *insidepb.Written_Output:
			stdout.Write(w.Output)
		case *insidepb.Written_Errors:
			stderr.Write(w.Errors)
		case *insidepb.Written_Exited:
			if w.Exited != nil {
				switch e := w.Exited.GetExited().(type) {
				case *insidepb.Exited_Code:
					res.ExitCode = e.Code
				case *insidepb.Exited_Signal:
					res.Signal = e.Signal
				}
			}
		case *insidepb.Written_Taken:
			res.Stdout = stdout.Bytes()
			res.Stderr = stderr.Bytes()
			res.Duration = time.Since(start)
			return &res, errors.New("virtaxclient: exec stream taken over by another caller")
		}
	}

	res.Stdout = stdout.Bytes()
	res.Stderr = stderr.Bytes()
	res.Duration = time.Since(start)
	return &res, nil
}

// CallGuestService invokes a unary protobuf RPC on a guest service inside a
// running machine over the Inside/Call bidi stream. It sends CallStart first,
// followed by marshaled request bytes chunked into <= 1 MiB frames, closes the
// send side, concatenates all returned Chunk frames, and unmarshals into resp.
func (c *Client) CallGuestService(
	ctx context.Context,
	machineID, service, method string,
	req proto.Message,
	resp proto.Message,
) error {
	if machineID == "" {
		return errors.New("virtaxclient: CallGuestService requires machineID")
	}
	if service == "" {
		return errors.New("virtaxclient: CallGuestService requires service")
	}
	if method == "" {
		return errors.New("virtaxclient: CallGuestService requires method")
	}

	var payload []byte
	if req != nil {
		var err error
		payload, err = proto.Marshal(req)
		if err != nil {
			return fmt.Errorf("virtaxclient: marshal guest request: %w", err)
		}
	}

	stream, err := c.insideClient().Call(ctx)
	if err != nil {
		return err
	}

	if err := stream.Send(&insidepb.CallRequest{
		Request: &insidepb.CallRequest_Start{
			Start: &insidepb.CallStart{
				Machine: machineID,
				Service: service,
				Method:  method,
			},
		},
	}); err != nil {
		return fmt.Errorf("virtaxclient: call start send: %w", err)
	}

	// Virtax's Inside/Call -> init -> guest service bridge requires at least one Chunk frame
	// even for empty unary protobuf requests (matching `vx inside call` behavior); otherwise
	// Go gRPC unary servers receive 0 frames and fail with Unknown "EOF".
	if len(payload) == 0 {
		if err := stream.Send(&insidepb.CallRequest{
			Request: &insidepb.CallRequest_Chunk{
				Chunk: &insidepb.Chunk{Bytes: nil},
			},
		}); err != nil {
			return fmt.Errorf("virtaxclient: call empty chunk send: %w", err)
		}
	} else {
		for offset := 0; offset < len(payload); offset += MaxCallChunkSize {
			end := offset + MaxCallChunkSize
			if end > len(payload) {
				end = len(payload)
			}
			if err := stream.Send(&insidepb.CallRequest{
				Request: &insidepb.CallRequest_Chunk{
					Chunk: &insidepb.Chunk{Bytes: payload[offset:end]},
				},
			}); err != nil {
				return fmt.Errorf("virtaxclient: call chunk send: %w", err)
			}
		}
	}

	if err := stream.CloseSend(); err != nil {
		return fmt.Errorf("virtaxclient: call close send: %w", err)
	}

	var replyBuf bytes.Buffer
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		replyBuf.Write(chunk.GetBytes())
	}

	if resp != nil {
		if err := proto.Unmarshal(replyBuf.Bytes(), resp); err != nil {
			return fmt.Errorf("virtaxclient: unmarshal guest response (%d bytes): %w", replyBuf.Len(), err)
		}
	}
	return nil
}

// ListHostServices lists host services configured on the cluster.
func (c *Client) ListHostServices(ctx context.Context) ([]*clusterpb.HostService, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	ans, err := c.hostServiceClient().List(ctx, &hostservicepb.ListRequest{})
	if err != nil {
		return nil, err
	}
	return ans.GetHostServices(), nil
}

// ListGuestServices lists guest services configured on the cluster.
func (c *Client) ListGuestServices(ctx context.Context) ([]*clusterpb.GuestService, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	ans, err := c.guestServiceClient().List(ctx, &guestservicepb.ListRequest{})
	if err != nil {
		return nil, err
	}
	return ans.GetGuestServices(), nil
}

// CreateSecretStore creates a secret store with optional initial secrets and labels.
func (c *Client) CreateSecretStore(
	ctx context.Context,
	name string,
	secrets map[string][]byte,
	labels map[string]string,
) (*machinemodelpb.SecretStore, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.secretClient().CreateStore(ctx, &secretpb.CreateStoreRequest{
		Secrets:   secrets,
		Described: makeDescribed(name, labels, nil),
	})
}

// SetSecret writes or updates a single secret inside storeID.
func (c *Client) SetSecret(
	ctx context.Context,
	storeID, name string,
	value []byte,
) (*machinemodelpb.SecretStore, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.secretClient().Set(ctx, &secretpb.SetRequest{
		Secret: &machinemodelpb.SecretRef{
			Store: storeID,
			Name:  name,
		},
		Value: value,
	})
}

// ListSecretStores lists all secret stores in the cluster.
func (c *Client) ListSecretStores(ctx context.Context) ([]*machinemodelpb.SecretStore, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	ans, err := c.secretClient().ListStores(ctx, &secretpb.ListStoresRequest{})
	if err != nil {
		return nil, err
	}
	return ans.GetStores(), nil
}

// RemoveSecretStore removes a secret store by ID.
func (c *Client) RemoveSecretStore(ctx context.Context, storeID string) error {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	_, err := c.secretClient().RemoveStore(ctx, &secretpb.RemoveStoreRequest{Store: storeID})
	return err
}
