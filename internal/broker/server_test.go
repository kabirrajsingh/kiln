package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/policy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type fakeResolver struct {
	mu      sync.RWMutex
	byIP    map[string]*CallerIdentity
	whoErr  error
	callFn  func(ctx context.Context, machineID, service, method string, reqBytes []byte) ([]byte, error)
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{byIP: make(map[string]*CallerIdentity)}
}

func (f *fakeResolver) WhoIs(_ context.Context, ip string) (*CallerIdentity, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.whoErr != nil {
		return nil, f.whoErr
	}
	id, ok := f.byIP[NormalizeIP(ip)]
	if !ok {
		return nil, ErrNoSuchCaller
	}
	cp := *id
	return &cp, nil
}

func (f *fakeResolver) CallGuest(ctx context.Context, machineID, service, method string, reqBytes []byte) ([]byte, error) {
	if f.callFn != nil {
		return f.callFn(ctx, machineID, service, method, reqBytes)
	}
	return append([]byte("echo:"), reqBytes...), nil
}

func newTestBroker(t *testing.T, resolver CallerResolver, upstreams map[string]UpstreamConfig, secrets map[string]string, nowFunc func() time.Time) *Server {
	t.Helper()
	cfg := &Config{
		ListenPort:        80,
		Upstreams:         upstreams,
		CASDir:            filepath.Join(t.TempDir(), "cas"),
		ProvenanceLimit:   500,
		MaxCASObjectBytes: 4 << 20,
		MaxProxyBodyBytes: 4 << 20,
		ProxyTimeoutSec:   10,
	}
	srv, err := NewServer(ServerOptions{
		Config:     cfg,
		Resolver:   resolver,
		AdminToken: "admin-super-secret",
		SigningKey: "hmac-signing-key-test",
		SecretLookup: func(env string) string {
			return secrets[env]
		},
		NowFunc: nowFunc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func doReq(srv http.Handler, method, target, remoteAddr, authHeader string, body []byte) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.RemoteAddr = remoteAddr
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestBrokerProxyAuthCacheForkAndExpiry(t *testing.T) {
	const realSecret = "real-registry-secret-token"
	var upstreamHits atomic.Int32
	var seenAuth atomic.Value

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("redirect target leaked Authorization header: %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v2/redirect" {
			http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
			return
		}
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("blob-content-for-" + r.URL.Path))
	}))
	defer upstream.Close()

	res := newFakeResolver()
	res.byIP["10.0.0.10"] = &CallerIdentity{MachineID: "vm-build-1", Name: "build-1", Phase: "PHASE_RUNNING"}
	res.byIP["10.0.0.11"] = &CallerIdentity{MachineID: "vm-fork-1", Name: "fork-1", Phase: "PHASE_RUNNING"}
	res.byIP["10.0.0.12"] = &CallerIdentity{MachineID: "vm-test-1", Name: "test-1", Phase: "PHASE_RUNNING"}
	res.byIP["10.0.0.13"] = &CallerIdentity{MachineID: "vm-expired-1", Name: "exp-1", Phase: "PHASE_RUNNING"}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	srv := newTestBroker(t, res, map[string]UpstreamConfig{
		"registry": {
			BaseURL:         upstream.URL,
			SecretEnv:       "KILN_UPSTREAM_TOKEN",
			AllowedMethods:  []string{"GET"},
			AllowedPrefixes: []string{"/v2/"},
			Cacheable:       true,
		},
		"publish": {
			BaseURL:   upstream.URL,
			SecretEnv: "KILN_UPSTREAM_TOKEN",
		},
	}, map[string]string{
		"KILN_UPSTREAM_TOKEN": realSecret,
	}, func() time.Time { return now })

	if _, err := srv.Leases().Grant(Lease{
		MachineID:        "vm-build-1",
		Phase:            "build",
		RunID:            "run-1",
		AllowedUpstreams: []string{"registry"},
		AllowCASRead:     true,
		AllowCASWrite:    true,
		ExpiresAt:        now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Leases().Grant(Lease{
		MachineID:        "vm-test-1",
		Phase:            "test",
		RunID:            "run-1",
		AllowedUpstreams: []string{"registry"},
		AllowCASRead:     true,
		AllowCASWrite:    false,
		ExpiresAt:        now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Leases().Grant(Lease{
		MachineID:        "vm-expired-1",
		Phase:            "build",
		RunID:            "run-1",
		AllowedUpstreams: []string{"registry"},
		ExpiresAt:        now.Add(-1 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Authorized build VM -> 200 OK, cache MISS, spoofed Authorization stripped.
	rec := doReq(srv, http.MethodGet, "/v1/proxy/registry/v2/app/blob", "[::ffff:10.0.0.10]:40001", "Bearer spoofed-by-vm", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Kiln-Cache") != "MISS" {
		t.Fatalf("expected X-Kiln-Cache=MISS, got %q", rec.Header().Get("X-Kiln-Cache"))
	}
	if got := seenAuth.Load().(string); got != "Bearer "+realSecret {
		t.Fatalf("expected real secret injected outbound, got %q", got)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
	}

	// 2. Repeated identical GET -> 200 OK, cache HIT, upstream hit count unchanged.
	rec = doReq(srv, http.MethodGet, "/v1/proxy/registry/v2/app/blob", "10.0.0.10:40002", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on cache hit, got %d", rec.Code)
	}
	if rec.Header().Get("X-Kiln-Cache") != "HIT" {
		t.Fatalf("expected X-Kiln-Cache=HIT, got %q", rec.Header().Get("X-Kiln-Cache"))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected upstream hit count to remain 1 on HIT, got %d", upstreamHits.Load())
	}

	// 3. Upstream redirect must NOT be followed (prevents credential leak).
	rec = doReq(srv, http.MethodGet, "/v1/proxy/registry/v2/redirect", "10.0.0.10:40003", "", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 passthrough without following redirect, got %d", rec.Code)
	}

	// 4. Forked shard VM replay attack (no lease for vm-fork-1) -> 403 Forbidden.
	rec = doReq(srv, http.MethodGet, "/v1/proxy/registry/v2/app/blob", "10.0.0.11:50001", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forked VM, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "no active lease") || !strings.Contains(rec.Body.String(), "forked VMs") {
		t.Fatalf("expected explicit fork denial reason, got %q", rec.Body.String())
	}

	// 5. Expired lease -> 403 Forbidden.
	rec = doReq(srv, http.MethodGet, "/v1/proxy/registry/v2/app/blob", "10.0.0.13:50002", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for expired lease, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "expired") {
		t.Fatalf("expected expired reason, got %q", rec.Body.String())
	}

	// 6. Test shard denied publish upstream -> 403 Forbidden.
	rec = doReq(srv, http.MethodGet, "/v1/proxy/publish/release", "10.0.0.12:50003", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed upstream, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "denied upstream=publish") {
		t.Fatalf("expected denied upstream reason, got %q", rec.Body.String())
	}

	// 7. Prefix & method enforcement.
	rec = doReq(srv, http.MethodGet, "/v1/proxy/registry/admin/secret", "10.0.0.10:40004", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed prefix, got %d", rec.Code)
	}
	rec = doReq(srv, http.MethodDelete, "/v1/proxy/registry/v2/app/blob", "10.0.0.10:40005", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed method, got %d", rec.Code)
	}

	// 8. Path traversal (raw and percent-encoded) -> 403 Forbidden.
	for _, badPath := range []string{
		"/v1/proxy/registry/v2/../secret",
		"/v1/proxy/registry/v2/%2e%2e/secret",
		"/v1/proxy/registry/v2/%2E%2E/secret",
	} {
		rec = doReq(srv, http.MethodGet, badPath, "10.0.0.10:40006", "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for traversal path %q, got %d", badPath, rec.Code)
		}
	}

	// 9. Non-VM caller on /v1/* -> 403 Forbidden.
	rec = doReq(srv, http.MethodGet, "/v1/whoami", "192.168.1.5:1234", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-VM on /v1/whoami, got %d", rec.Code)
	}

	// 10. Valid VM on /v1/whoami -> 200 OK.
	rec = doReq(srv, http.MethodGet, "/v1/whoami", "10.0.0.10:1234", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/whoami, got %d", rec.Code)
	}

	// 11. Provenance chain verification + tamper detection.
	entries := srv.Ledger().List("")
	if len(entries) < 8 {
		t.Fatalf("expected >=8 provenance entries, got %d", len(entries))
	}
	ok, badIdx, err := VerifyChain(entries, []byte("hmac-signing-key-test"))
	if !ok || badIdx != -1 || err != nil {
		t.Fatalf("VerifyChain failed on valid ledger: ok=%v idx=%d err=%v", ok, badIdx, err)
	}
	// Verify JSON round-trip still passes HMAC verification.
	raw, _ := json.Marshal(entries)
	var roundTripped []ProvenanceEntry
	if err := json.Unmarshal(raw, &roundTripped); err != nil {
		t.Fatal(err)
	}
	if ok, badIdx, err := VerifyChain(roundTripped, []byte("hmac-signing-key-test")); !ok {
		t.Fatalf("VerifyChain failed after JSON round-trip: idx=%d err=%v", badIdx, err)
	}
	// Tamper with entry #2 status.
	tampered := append([]ProvenanceEntry(nil), entries...)
	tampered[2].Status = 200
	if ok, badIdx, _ := VerifyChain(tampered, []byte("hmac-signing-key-test")); ok || badIdx != 2 {
		t.Fatalf("expected tamper detection at index 2, got ok=%v badIdx=%d", ok, badIdx)
	}
}

func TestBrokerAdminBoundariesAndGuestCall(t *testing.T) {
	res := newFakeResolver()
	res.byIP["10.0.0.10"] = &CallerIdentity{MachineID: "vm-build-1", Name: "build-1"}

	srv := newTestBroker(t, res, nil, nil, nil)

	// 1. VM calling /admin/v1/leases EVEN WITH valid admin token -> HARD 403 Forbidden.
	for _, path := range []string{"/admin/v1/leases", "/admin/v1/health", "/admin/v1/provenance", "//admin/v1/leases"} {
		rec := doReq(srv, http.MethodGet, path, "10.0.0.10:55555", "Bearer admin-super-secret", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected HARD 403 for VM calling %s with valid token, got %d", path, rec.Code)
		}
	}

	// 2. Host caller with missing or wrong token -> 401 Unauthorized.
	rec := doReq(srv, http.MethodGet, "/admin/v1/leases", "127.0.0.1:44444", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	rec = doReq(srv, http.MethodGet, "/admin/v1/leases", "127.0.0.1:44444", "Bearer wrong-token", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// 3. Host caller with valid token -> grant, list, revoke, provenance, health, guest-call.
	leaseBody := `{"machine_id":"vm-build-1","phase":"build","run_id":"run-42","allowed_upstreams":["registry"],"allow_cas_read":true,"allow_cas_write":true,"ttl_sec":60}`
	rec = doReq(srv, http.MethodPost, "/admin/v1/leases", "127.0.0.1:44444", "Bearer admin-super-secret", []byte(leaseBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 grant, got %d body=%s", rec.Code, rec.Body.String())
	}

	rec = doReq(srv, http.MethodGet, "/admin/v1/leases", "127.0.0.1:44444", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vm-build-1") {
		t.Fatalf("expected vm-build-1 in lease list, got %d %s", rec.Code, rec.Body.String())
	}

	guestReqPayload := base64.StdEncoding.EncodeToString([]byte("ping"))
	gcBody := `{"machine_id":"vm-build-1","service":"kiln.guest.v1.Runner","method":"Status","request_b64":"` + guestReqPayload + `"}`
	rec = doReq(srv, http.MethodPost, "/admin/v1/guest-call", "127.0.0.1:44444", "Bearer admin-super-secret", []byte(gcBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 guest-call, got %d %s", rec.Code, rec.Body.String())
	}
	var gcResp struct {
		ResponseB64 string `json:"response_b64"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gcResp); err != nil {
		t.Fatal(err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(gcResp.ResponseB64)
	if string(decoded) != "echo:ping" {
		t.Fatalf("unexpected guest-call response: %q", string(decoded))
	}

	rec = doReq(srv, http.MethodDelete, "/admin/v1/leases/vm-build-1", "127.0.0.1:44444", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoke, got %d", rec.Code)
	}

	rec = doReq(srv, http.MethodGet, "/admin/v1/provenance", "127.0.0.1:44444", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verified":true`) {
		t.Fatalf("expected verified provenance chain, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Unexpected WhoIs error on admin endpoint fails closed with 503.
	res.mu.Lock()
	res.whoErr = errors.New("worker socket dead")
	res.mu.Unlock()
	rec = doReq(srv, http.MethodGet, "/admin/v1/health", "127.0.0.1:44444", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when WhoIs errors, got %d", rec.Code)
	}
}

func TestBrokerCASPermissionsAndIntegrity(t *testing.T) {
	res := newFakeResolver()
	res.byIP["10.0.0.1"] = &CallerIdentity{MachineID: "vm-build"}
	res.byIP["10.0.0.2"] = &CallerIdentity{MachineID: "vm-test"}
	srv := newTestBroker(t, res, nil, nil, nil)

	_, _ = srv.Leases().Grant(Lease{
		MachineID:     "vm-build",
		Phase:         "build",
		AllowCASRead:  true,
		AllowCASWrite: true,
		ExpiresAt:     time.Now().Add(time.Minute),
	})
	_, _ = srv.Leases().Grant(Lease{
		MachineID:     "vm-test",
		Phase:         "test",
		AllowCASRead:  true,
		AllowCASWrite: false,
		ExpiresAt:     time.Now().Add(time.Minute),
	})

	payload := []byte("deterministic-artifact-bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	// Invalid digest rejected (path traversal protection).
	rec := doReq(srv, http.MethodGet, "/v1/cas/../../etc/passwd", "10.0.0.1:1000", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid digest, got %d", rec.Code)
	}

	// Test shard denied CAS write -> 403 Forbidden.
	rec = doReq(srv, http.MethodPut, "/v1/cas/"+digest, "10.0.0.2:1001", "", payload)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for test-shard CAS write, got %d", rec.Code)
	}

	// Build shard mismatched SHA-256 -> 400 Bad Request.
	rec = doReq(srv, http.MethodPut, "/v1/cas/"+digest, "10.0.0.1:1002", "", []byte("corrupted"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for hash mismatch, got %d", rec.Code)
	}

	// Build shard valid CAS write -> 201 Created.
	rec = doReq(srv, http.MethodPut, "/v1/cas/"+digest, "10.0.0.1:1003", "", payload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid CAS write, got %d %s", rec.Code, rec.Body.String())
	}

	// Test shard allowed CAS read -> 200 HIT.
	rec = doReq(srv, http.MethodGet, "/v1/cas/"+digest, "10.0.0.2:1004", "", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Kiln-Cache") != "HIT" || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("unexpected CAS read result: code=%d cache=%q body=%q", rec.Code, rec.Header().Get("X-Kiln-Cache"), rec.Body.String())
	}
}

type fakeHostedServer struct {
	clusterpb.UnimplementedHostedServer
	machines   map[string]*clusterpb.Placed
	mu         sync.Mutex
	lastChunks int
}

func (f *fakeHostedServer) WhoIs(_ context.Context, req *clusterpb.WhoIsRequest) (*clusterpb.Placed, error) {
	if p, ok := f.machines[req.GetAddress()]; ok {
		return p, nil
	}
	return nil, status.Error(codes.NotFound, "NoSuchCaller")
}

func (f *fakeHostedServer) Call(stream grpc.BidiStreamingServer[clusterpb.HostedCallRequest, clusterpb.HostedChunk]) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "missing start frame")
	}
	var payload bytes.Buffer
	chunks := 0
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		chunks++
		payload.Write(msg.GetChunk().GetBytes())
	}
	f.mu.Lock()
	f.lastChunks = chunks
	f.mu.Unlock()
	resp := append([]byte(start.GetMachine()+":"+start.GetService()+"/"+start.GetMethod()+":"), payload.Bytes()...)
	return stream.Send(&clusterpb.HostedChunk{Bytes: resp})
}

func TestHostedClientResolverUnixSocket(t *testing.T) {
	// Use a short /tmp dir to stay under macOS's 104-byte Unix socket path limit.
	sockDir, err := os.MkdirTemp("/tmp", "kiln-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "w.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	hosted := &fakeHostedServer{
		machines: map[string]*clusterpb.Placed{
			"10.42.0.5": {
				Id:    "m-123",
				Name:  "shard-0",
				Phase: machinepb.Phase_PHASE_RUNNING,
			},
		},
	}
	clusterpb.RegisterHostedServer(gs, hosted)
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	resolver := NewHostedClientResolver(clusterpb.NewHostedClient(conn))

	id, err := resolver.WhoIs(context.Background(), "[::ffff:10.42.0.5]:9999")
	if err != nil {
		t.Fatalf("WhoIs failed: %v", err)
	}
	if id.MachineID != "m-123" || id.Name != "shard-0" {
		t.Fatalf("unexpected caller identity: %+v", id)
	}

	if _, err := resolver.WhoIs(context.Background(), "10.42.0.99"); !errors.Is(err, ErrNoSuchCaller) {
		t.Fatalf("expected ErrNoSuchCaller, got %v", err)
	}

	out, err := resolver.CallGuest(context.Background(), "m-123", "kiln.guest.v1.Runner", "Status", []byte("hi"))
	if err != nil {
		t.Fatalf("CallGuest failed: %v", err)
	}
	if string(out) != "m-123:kiln.guest.v1.Runner/Status:hi" {
		t.Fatalf("unexpected CallGuest reply: %q", string(out))
	}

	// Empty unary request must still send 1 Chunk frame for Virtax Hosted/Call bridge.
	out, err = resolver.CallGuest(context.Background(), "m-123", "kiln-guest", "/kiln.guest.v1.Runner/Status", nil)
	if err != nil {
		t.Fatalf("CallGuest empty failed: %v", err)
	}
	hosted.mu.Lock()
	emptyChunks := hosted.lastChunks
	hosted.mu.Unlock()
	if emptyChunks != 1 {
		t.Fatalf("expected 1 chunk frame for empty CallGuest request, got %d", emptyChunks)
	}
	if string(out) != "m-123:kiln-guest//kiln.guest.v1.Runner/Status:" {
		t.Fatalf("unexpected empty CallGuest reply: %q", string(out))
	}
}

func TestBrokerStrictJSONNegativeTTLAndPrefixBoundary(t *testing.T) {
	if matchesAnyPrefix("/api2/secret", []string{"/api"}) {
		t.Fatalf("prefix /api must not match /api2/secret")
	}
	if !matchesAnyPrefix("/api", []string{"/api"}) || !matchesAnyPrefix("/api/v1", []string{"/api"}) {
		t.Fatalf("prefix /api must match /api and /api/v1")
	}
	if !matchesAnyPrefix("/api/v1", []string{"/api/"}) {
		t.Fatalf("prefix /api/ must match /api/v1")
	}

	srv := newTestBroker(t, newFakeResolver(), nil, nil, nil)
	// Unknown JSON field (e.g. ttl_seconds instead of ttl_sec) must fail loudly with 400.
	rec := doReq(srv, http.MethodPost, "/admin/v1/leases", "127.0.0.1:9999", "Bearer admin-super-secret",
		[]byte(`{"machine_id":"m-1","phase":"build","ttl_seconds":30}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field ttl_seconds, got %d %s", rec.Code, rec.Body.String())
	}

	// Negative ttl_sec must be rejected with 400.
	rec = doReq(srv, http.MethodPost, "/admin/v1/leases", "127.0.0.1:9999", "Bearer admin-super-secret",
		[]byte(`{"machine_id":"m-1","phase":"build","ttl_sec":-10}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative ttl_sec, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestBrokerEd25519AttestationEndpoints(t *testing.T) {
	res := newFakeResolver()
	res.byIP["10.0.0.10"] = &CallerIdentity{MachineID: "vm-guest-1", Name: "guest-1"}
	srv := newTestBroker(t, res, nil, nil, nil)

	// 1. Guest VM denied /admin/v1/attest/pubkey and /admin/v1/attest even with valid Bearer token -> 403.
	rec := doReq(srv, http.MethodGet, "/admin/v1/attest/pubkey", "10.0.0.10:55555", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HARD 403 for VM calling pubkey, got %d", rec.Code)
	}
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "10.0.0.10:55555", "Bearer admin-super-secret", []byte(`{"run_id":"run-attest-1","project":"demo"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HARD 403 for VM calling attest, got %d", rec.Code)
	}

	// 2. Host caller without Bearer token -> 401.
	rec = doReq(srv, http.MethodGet, "/admin/v1/attest/pubkey", "127.0.0.1:44444", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for pubkey without token, got %d", rec.Code)
	}
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "127.0.0.1:44444", "", []byte(`{"run_id":"run-attest-1","project":"demo"}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for attest without token, got %d", rec.Code)
	}

	// 3. Host caller with Bearer token fetches Ed25519 public key PEM.
	rec = doReq(srv, http.MethodGet, "/admin/v1/attest/pubkey", "127.0.0.1:44444", "Bearer admin-super-secret", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 pubkey, got %d body=%s", rec.Code, rec.Body.String())
	}
	var pubResp struct {
		Algorithm    string `json:"algorithm"`
		KeyID        string `json:"key_id"`
		PublicKeyPEM string `json:"public_key_pem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pubResp); err != nil {
		t.Fatalf("decode pubkey json: %v", err)
	}
	if pubResp.Algorithm != "ed25519-dsse" || pubResp.KeyID == "" {
		t.Fatalf("unexpected pubkey metadata: %+v", pubResp)
	}
	pub, err := policy.ParseEd25519PublicKeyPEM([]byte(pubResp.PublicKeyPEM))
	if err != nil {
		t.Fatalf("ParseEd25519PublicKeyPEM: %v", err)
	}
	if gotID := policy.Ed25519KeyID(pub); gotID != pubResp.KeyID {
		t.Fatalf("key_id mismatch: got %q, want %q", pubResp.KeyID, gotID)
	}

	// 4. Seed a ledger entry for run-attest-1 and sign an attestation with empty ProvenanceChainHead.
	seeded := srv.Ledger().Append(ProvenanceEntry{
		RunID:     "run-attest-1",
		MachineID: "vm-guest-1",
		Method:    http.MethodGet,
		Path:      "/v1/whoami",
		Status:    http.StatusOK,
	})
	reqPayload := []byte(`{"run_id":"run-attest-1","project":"demo","policy_enforced":true,"policy_passed":true,"artifacts_reproducible":true}`)
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "127.0.0.1:44444", "Bearer admin-super-secret", reqPayload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 attest, got %d body=%s", rec.Code, rec.Body.String())
	}

	var signed policy.SupplyChainAttestation
	if err := json.Unmarshal(rec.Body.Bytes(), &signed); err != nil {
		t.Fatalf("decode signed attestation: %v", err)
	}
	if signed.ProvenanceChainHead != seeded.EntryHash {
		t.Fatalf("provenance_chain_head = %q, want %q", signed.ProvenanceChainHead, seeded.EntryHash)
	}

	// 5. Verify offline using ONLY the returned public key PEM (no secret).
	if err := policy.VerifyAttestationEd25519(signed, pub); err != nil {
		t.Fatalf("VerifyAttestationEd25519 failed on valid attestation: %v", err)
	}

	// Matching current provenance_chain_head (after the prior /admin/v1/attest ledger append) must succeed (201).
	curEntries := srv.Ledger().List("run-attest-1")
	currentHead := curEntries[len(curEntries)-1].EntryHash
	matchPayload := []byte(`{"run_id":"run-attest-1","project":"demo","policy_enforced":true,"policy_passed":true,"artifacts_reproducible":true,"provenance_chain_head":"` + currentHead + `"}`)
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "127.0.0.1:44444", "Bearer admin-super-secret", matchPayload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for matching provenance_chain_head, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Mismatched provenance_chain_head must be rejected (400) without signing.
	badPayload := []byte(`{"run_id":"run-attest-1","project":"demo","provenance_chain_head":"deadbeef"}`)
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "127.0.0.1:44444", "Bearer admin-super-secret", badPayload)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched provenance_chain_head, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Empty ledger with caller-supplied non-empty provenance_chain_head must be rejected (400).
	forgedEmpty := []byte(`{"run_id":"run-empty-ledger","project":"demo","provenance_chain_head":"forged"}`)
	rec = doReq(srv, http.MethodPost, "/admin/v1/attest", "127.0.0.1:44444", "Bearer admin-super-secret", forgedEmpty)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for forged provenance_chain_head on empty ledger, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Tampering must fail verification.
	tampered := signed
	tampered.PolicyPassed = false
	if err := policy.VerifyAttestationEd25519(tampered, pub); err == nil {
		t.Fatal("expected VerifyAttestationEd25519 to reject tampered attestation")
	}

	// Ledger must record POST /admin/v1/attest with status 201 and remain valid.
	entries := srv.Ledger().List("run-attest-1")
	foundAttest := false
	for _, e := range entries {
		if e.Method == http.MethodPost && e.Path == "/admin/v1/attest" && e.Status == http.StatusCreated {
			foundAttest = true
			break
		}
	}
	if !foundAttest {
		t.Fatalf("expected provenance entry for POST /admin/v1/attest 201, got %+v", entries)
	}
	if ok, badIdx, err := srv.Ledger().VerifyFull(); !ok {
		t.Fatalf("ledger VerifyFull failed: idx=%d err=%v", badIdx, err)
	}
}
