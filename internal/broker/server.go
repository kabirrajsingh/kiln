package broker

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/kabirrajsingh/kiln/internal/policy"
)

const (
	maxAdminRequestBodyBytes = 16 << 20 // 16 MiB
	maxCacheMetaEntries      = 10000
)

// ServerOptions configures a broker HTTP Server.
type ServerOptions struct {
	Config           *Config
	Resolver         CallerResolver
	AdminToken       string
	SigningKey       string
	AttestPrivateKey ed25519.PrivateKey
	SecretLookup     func(envName string) string
	HTTPClient       *http.Client
	NowFunc          func() time.Time
}

// Server implements the kiln-host HTTP control and data-plane broker.
type Server struct {
	cfg          *Config
	resolver     CallerResolver
	leases       *LeaseStore
	cas          *CAS
	ledger       *ProvenanceLedger
	adminToken   []byte
	attestPriv   ed25519.PrivateKey
	attestPub    ed25519.PublicKey
	attestPubPEM string
	attestKeyID  string
	secretLookup func(string) string
	httpClient   *http.Client
	startedAt    time.Time

	cacheMetaMu      sync.RWMutex
	cacheContentType map[string]string
}

// NewServer constructs a broker Server with hardened defaults.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("broker config is required")
	}
	if opts.Resolver == nil {
		return nil, errors.New("caller resolver is required")
	}
	if strings.TrimSpace(opts.AdminToken) == "" {
		return nil, errors.New("KILN_ADMIN_TOKEN must not be empty")
	}
	if strings.TrimSpace(opts.SigningKey) == "" {
		return nil, errors.New("KILN_SIGNING_KEY must not be empty")
	}

	opts.Config.applyDefaults()

	casStore, err := NewCAS(opts.Config.CASDir, opts.Config.MaxCASObjectBytes)
	if err != nil {
		return nil, err
	}

	ledger, err := NewProvenanceLedger([]byte(opts.SigningKey), opts.Config.ProvenanceLimit)
	if err != nil {
		return nil, err
	}

	leases := NewLeaseStore()
	if opts.NowFunc != nil {
		leases.nowFunc = opts.NowFunc
	}

	secretLookup := opts.SecretLookup
	if secretLookup == nil {
		secretLookup = os.Getenv
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: time.Duration(opts.Config.ProxyTimeoutSec) * time.Second,
			// Never follow redirects automatically so injected credentials cannot
			// be leaked to a redirected host.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	var (
		attestPriv ed25519.PrivateKey
		attestPub  ed25519.PublicKey
	)
	if len(opts.AttestPrivateKey) == 0 {
		attestPub, attestPriv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral ed25519 attestation key: %w", err)
		}
	} else {
		if len(opts.AttestPrivateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("AttestPrivateKey must be %d bytes, got %d", ed25519.PrivateKeySize, len(opts.AttestPrivateKey))
		}
		attestPriv = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(attestPriv, opts.AttestPrivateKey)
		attestPub = attestPriv.Public().(ed25519.PublicKey)
	}
	attestPubPEM, err := policy.EncodeEd25519PublicKeyPEM(attestPub)
	if err != nil {
		return nil, fmt.Errorf("encode attestation public key: %w", err)
	}
	attestKeyID := policy.Ed25519KeyID(attestPub)

	return &Server{
		cfg:              opts.Config,
		resolver:         opts.Resolver,
		leases:           leases,
		cas:              casStore,
		ledger:           ledger,
		adminToken:       []byte(opts.AdminToken),
		attestPriv:       attestPriv,
		attestPub:        attestPub,
		attestPubPEM:     attestPubPEM,
		attestKeyID:      attestKeyID,
		secretLookup:     secretLookup,
		httpClient:       httpClient,
		startedAt:        time.Now().UTC(),
		cacheContentType: make(map[string]string),
	}, nil
}

// AttestKeyID returns the public identifier of the broker's Ed25519 attestation key.
func (s *Server) AttestKeyID() string { return s.attestKeyID }

// Leases exposes the underlying lease store (useful for inspection and tests).
func (s *Server) Leases() *LeaseStore { return s.leases }

// CAS exposes the underlying content-addressed store.
func (s *Server) CAS() *CAS { return s.cas }

// Ledger exposes the HMAC-chained provenance ledger.
func (s *Server) Ledger() *ProvenanceLedger { return s.ledger }

// ServeHTTP enforces strict route separation between VM-facing /v1/* endpoints
// and host-only /admin/v1/* endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.ContainsRune(r.URL.Path, '\x00') || strings.ContainsRune(r.RequestURI, '\x00') {
		writeJSONError(w, http.StatusBadRequest, "invalid request path")
		return
	}

	cleaned := path.Clean("/" + r.URL.Path)
	switch {
	case cleaned == "/admin/v1" || strings.HasPrefix(cleaned, "/admin/v1/"):
		s.handleAdmin(w, r, cleaned)
	case strings.HasPrefix(r.URL.Path, "/v1/cas/"):
		s.handleVM(w, r, r.URL.Path)
	case cleaned == "/v1" || strings.HasPrefix(cleaned, "/v1/"):
		s.handleVM(w, r, cleaned)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) remoteIP(r *http.Request) string {
	// Security invariant: NEVER trust X-Forwarded-For or X-Real-IP headers.
	return NormalizeIP(r.RemoteAddr)
}

func (s *Server) handleVM(w http.ResponseWriter, r *http.Request, cleaned string) {
	srcIP := s.remoteIP(r)
	caller, err := s.resolver.WhoIs(r.Context(), srcIP)
	if err != nil || caller == nil || caller.MachineID == "" {
		reason := fmt.Sprintf("source ip %s is not a known microVM on this worker", srcIP)
		s.ledger.Append(ProvenanceEntry{
			SrcIP:  srcIP,
			Method: r.Method,
			Path:   r.URL.Path,
			Status: http.StatusForbidden,
			Reason: reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	switch {
	case cleaned == "/v1/whoami":
		s.handleWhoAmI(w, r, caller, srcIP)
	case strings.HasPrefix(cleaned, "/v1/proxy/"):
		s.handleProxy(w, r, caller, srcIP)
	case strings.HasPrefix(cleaned, "/v1/cas/"):
		s.handleCAS(w, r, caller, srcIP, cleaned)
	default:
		reason := "unknown vm endpoint"
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusNotFound,
			Reason:    reason,
		})
		writeJSONError(w, http.StatusNotFound, reason)
	}
}

func (s *Server) handleWhoAmI(w http.ResponseWriter, r *http.Request, caller *CallerIdentity, srcIP string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var activeLease *Lease
	var runID, phase string
	if l, ok := s.leases.Get(caller.MachineID); ok {
		lCopy := l
		activeLease = &lCopy
		runID = l.RunID
		phase = l.Phase
	}
	s.ledger.Append(ProvenanceEntry{
		RunID:      runID,
		MachineID:  caller.MachineID,
		SrcIP:      srcIP,
		LeasePhase: phase,
		Method:     r.Method,
		Path:       r.URL.Path,
		Status:     http.StatusOK,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"machine_id": caller.MachineID,
		"name":       caller.Name,
		"phase":      caller.Phase,
		"lease":      activeLease,
	})
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request, caller *CallerIdentity, srcIP string) {
	rawEscaped := r.URL.EscapedPath()
	// Normalize leading repeated slashes for prefix extraction while retaining
	// percent-encoding so %2e%2e traversal attempts are rejected explicitly.
	trimmedEscaped := strings.TrimLeft(rawEscaped, "/")
	if !strings.HasPrefix(trimmedEscaped, "v1/proxy/") {
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusBadRequest,
			Reason:    "invalid proxy path",
		})
		writeJSONError(w, http.StatusBadRequest, "invalid proxy path")
		return
	}
	rest := strings.TrimPrefix(trimmedEscaped, "v1/proxy/")
	slashIdx := strings.IndexByte(rest, '/')
	var upstream, escapedSubpath string
	if slashIdx < 0 {
		upstream = rest
		escapedSubpath = "/"
	} else {
		upstream = rest[:slashIdx]
		escapedSubpath = rest[slashIdx:]
	}
	if upstream == "" || strings.Contains(upstream, "..") || strings.Contains(upstream, "%") {
		reason := "invalid upstream name"
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusBadRequest,
			Reason:    reason,
		})
		writeJSONError(w, http.StatusBadRequest, reason)
		return
	}

	if hasPathTraversal(escapedSubpath) {
		reason := "path traversal rejected on proxied path"
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Upstream:  upstream,
			Status:    http.StatusForbidden,
			Reason:    reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	lease, active, expired := s.leases.GetState(caller.MachineID)
	if !active {
		var reason string
		if expired {
			reason = fmt.Sprintf("machine_id %s lease expired (phase=%s)", caller.MachineID, lease.Phase)
		} else {
			reason = fmt.Sprintf("machine_id %s holds no active lease (forked VMs do not inherit parent leases)", caller.MachineID)
		}
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusForbidden,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	upCfg, ok := s.cfg.Upstreams[upstream]
	if !ok {
		reason := fmt.Sprintf("unknown upstream %q", upstream)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusNotFound,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusNotFound, reason)
		return
	}

	if !lease.AllowsUpstream(upstream) {
		reason := fmt.Sprintf("machine_id %s holds lease phase=%s, denied upstream=%s", caller.MachineID, lease.Phase, upstream)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusForbidden,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	if len(upCfg.AllowedMethods) > 0 && !containsString(upCfg.AllowedMethods, strings.ToUpper(r.Method)) {
		reason := fmt.Sprintf("method %s not allowed for upstream %s", r.Method, upstream)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusForbidden,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	unescapedSubpath, err := url.PathUnescape(escapedSubpath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path encoding")
		return
	}
	if !strings.HasPrefix(unescapedSubpath, "/") {
		unescapedSubpath = "/" + unescapedSubpath
	}

	if len(upCfg.AllowedPrefixes) > 0 && !matchesAnyPrefix(unescapedSubpath, upCfg.AllowedPrefixes) {
		reason := fmt.Sprintf("path %s denied by upstream %s prefix policy", unescapedSubpath, upstream)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusForbidden,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	cacheable := upCfg.Cacheable && r.Method == http.MethodGet
	var cacheKey string
	if cacheable {
		cacheKey = HashKey(upstream, unescapedSubpath, r.URL.RawQuery)
		f, size, found, err := s.cas.OpenCacheEntry(cacheKey)
		if err == nil && found {
			defer f.Close()
			if ct := s.getCacheContentType(cacheKey); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.Header().Set("X-Kiln-Cache", "HIT")
			w.WriteHeader(http.StatusOK)
			n, _ := io.Copy(w, f)
			if n == 0 {
				n = size
			}
			s.ledger.Append(ProvenanceEntry{
				RunID:       lease.RunID,
				MachineID:   caller.MachineID,
				SrcIP:       srcIP,
				LeasePhase:  lease.Phase,
				Method:      r.Method,
				Path:        r.URL.Path,
				Upstream:    upstream,
				Status:      http.StatusOK,
				CacheStatus: "HIT",
				Bytes:       n,
			})
			return
		}
	}

	targetURL, err := buildOutboundURL(upCfg.BaseURL, unescapedSubpath, escapedSubpath, r.URL.RawQuery)
	if err != nil {
		reason := fmt.Sprintf("invalid upstream URL: %v", err)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusBadGateway,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusBadGateway, "upstream URL error")
		return
	}

	var reqBody io.Reader
	if r.Body != nil {
		reqBody = http.MaxBytesReader(w, r.Body, s.cfg.MaxProxyBodyBytes)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), reqBody)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to construct upstream request")
		return
	}
	outReq.Host = targetURL.Host
	copySafeRequestHeaders(outReq.Header, r.Header)

	// Inject the host-side upstream credential strictly on the outbound request.
	if upCfg.SecretEnv != "" {
		if secret := s.secretLookup(upCfg.SecretEnv); secret != "" {
			headerName := upCfg.AuthHeader
			if headerName == "" {
				headerName = "Authorization"
			}
			outReq.Header.Set(headerName, upCfg.AuthPrefix+secret)
		}
	}

	resp, err := s.httpClient.Do(outReq)
	if err != nil {
		reason := fmt.Sprintf("upstream %s request failed: %v", upstream, err)
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Upstream:   upstream,
			Status:     http.StatusBadGateway,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	copySafeResponseHeaders(w.Header(), resp.Header)

	cacheStatus := ""
	if cacheable && resp.StatusCode == http.StatusOK {
		cacheStatus = "MISS"
		w.Header().Set("X-Kiln-Cache", "MISS")

		data, err := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxCASObjectBytes+1))
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, "failed reading upstream response")
			return
		}
		if int64(len(data)) <= s.cfg.MaxCASObjectBytes {
			if _, err := s.cas.PutCacheEntry(cacheKey, data); err == nil {
				s.setCacheContentType(cacheKey, resp.Header.Get("Content-Type"))
			}
		}
		w.WriteHeader(resp.StatusCode)
		n, _ := w.Write(data)
		s.ledger.Append(ProvenanceEntry{
			RunID:       lease.RunID,
			MachineID:   caller.MachineID,
			SrcIP:       srcIP,
			LeasePhase:  lease.Phase,
			Method:      r.Method,
			Path:        r.URL.Path,
			Upstream:    upstream,
			Status:      resp.StatusCode,
			CacheStatus: cacheStatus,
			Bytes:       int64(n),
		})
		return
	}

	if cacheable {
		cacheStatus = "MISS"
		w.Header().Set("X-Kiln-Cache", "MISS")
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	s.ledger.Append(ProvenanceEntry{
		RunID:       lease.RunID,
		MachineID:   caller.MachineID,
		SrcIP:       srcIP,
		LeasePhase:  lease.Phase,
		Method:      r.Method,
		Path:        r.URL.Path,
		Upstream:    upstream,
		Status:      resp.StatusCode,
		CacheStatus: cacheStatus,
		Bytes:       n,
	})
}

func (s *Server) handleCAS(w http.ResponseWriter, r *http.Request, caller *CallerIdentity, srcIP, cleaned string) {
	digest := strings.TrimPrefix(cleaned, "/v1/cas/")
	if !IsValidSHA256(digest) {
		reason := "invalid sha256 digest"
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusBadRequest,
			Reason:    reason,
		})
		writeJSONError(w, http.StatusBadRequest, reason)
		return
	}

	lease, active, expired := s.leases.GetState(caller.MachineID)
	if !active {
		var reason string
		if expired {
			reason = fmt.Sprintf("machine_id %s lease expired (phase=%s)", caller.MachineID, lease.Phase)
		} else {
			reason = fmt.Sprintf("machine_id %s holds no active lease (forked VMs do not inherit parent leases)", caller.MachineID)
		}
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Status:     http.StatusForbidden,
			Reason:     reason,
		})
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !lease.AllowCASRead {
			reason := fmt.Sprintf("machine_id %s holds lease phase=%s, denied CAS read", caller.MachineID, lease.Phase)
			s.ledger.Append(ProvenanceEntry{
				RunID:      lease.RunID,
				MachineID:  caller.MachineID,
				SrcIP:      srcIP,
				LeasePhase: lease.Phase,
				Method:     r.Method,
				Path:       r.URL.Path,
				Status:     http.StatusForbidden,
				Reason:     reason,
			})
			writeJSONError(w, http.StatusForbidden, reason)
			return
		}
		f, size, ok, err := s.cas.Open(digest)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "cas read error")
			return
		}
		if !ok {
			s.ledger.Append(ProvenanceEntry{
				RunID:       lease.RunID,
				MachineID:   caller.MachineID,
				SrcIP:       srcIP,
				LeasePhase:  lease.Phase,
				Method:      r.Method,
				Path:        r.URL.Path,
				Status:      http.StatusNotFound,
				CacheStatus: "MISS",
				Reason:      "object not found",
			})
			writeJSONError(w, http.StatusNotFound, "object not found")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Kiln-Cache", "HIT")
		w.WriteHeader(http.StatusOK)
		var written int64
		if r.Method == http.MethodGet {
			written, _ = io.Copy(w, f)
		} else {
			written = size
		}
		s.ledger.Append(ProvenanceEntry{
			RunID:       lease.RunID,
			MachineID:   caller.MachineID,
			SrcIP:       srcIP,
			LeasePhase:  lease.Phase,
			Method:      r.Method,
			Path:        r.URL.Path,
			Status:      http.StatusOK,
			CacheStatus: "HIT",
			Bytes:       written,
		})

	case http.MethodPut:
		if !lease.AllowCASWrite {
			reason := fmt.Sprintf("machine_id %s holds lease phase=%s, denied CAS write", caller.MachineID, lease.Phase)
			s.ledger.Append(ProvenanceEntry{
				RunID:      lease.RunID,
				MachineID:  caller.MachineID,
				SrcIP:      srcIP,
				LeasePhase: lease.Phase,
				Method:     r.Method,
				Path:       r.URL.Path,
				Status:     http.StatusForbidden,
				Reason:     reason,
			})
			writeJSONError(w, http.StatusForbidden, reason)
			return
		}
		n, err := s.cas.Put(digest, r.Body)
		if err != nil {
			status := http.StatusInternalServerError
			msg := "cas write failed"
			switch {
			case errors.Is(err, ErrHashMismatch), errors.Is(err, ErrInvalidSHA256):
				status = http.StatusBadRequest
				msg = err.Error()
			case errors.Is(err, ErrObjectTooLarge):
				status = http.StatusRequestEntityTooLarge
				msg = err.Error()
			}
			s.ledger.Append(ProvenanceEntry{
				RunID:      lease.RunID,
				MachineID:  caller.MachineID,
				SrcIP:      srcIP,
				LeasePhase: lease.Phase,
				Method:     r.Method,
				Path:       r.URL.Path,
				Status:     status,
				Reason:     msg,
			})
			writeJSONError(w, status, msg)
			return
		}
		s.ledger.Append(ProvenanceEntry{
			RunID:      lease.RunID,
			MachineID:  caller.MachineID,
			SrcIP:      srcIP,
			LeasePhase: lease.Phase,
			Method:     r.Method,
			Path:       r.URL.Path,
			Status:     http.StatusCreated,
			Bytes:      n,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"sha256": digest,
			"bytes":  n,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request, cleaned string) {
	srcIP := s.remoteIP(r)

	// HARD SECURITY BOUNDARY 1: /admin/v1/* MUST fail WhoIs(remoteIP).
	// Even if a microVM holds the valid admin bearer token, access is denied.
	caller, err := s.resolver.WhoIs(r.Context(), srcIP)
	if err == nil && caller != nil {
		reason := fmt.Sprintf("admin API is forbidden from microVMs (machine_id=%s)", caller.MachineID)
		s.ledger.Append(ProvenanceEntry{
			MachineID: caller.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusForbidden,
			Reason:    reason,
		})
		writeJSONError(w, http.StatusForbidden, "admin API is forbidden from microVMs")
		return
	}
	if err != nil && !errors.Is(err, ErrNoSuchCaller) {
		reason := "caller identity check failed"
		s.ledger.Append(ProvenanceEntry{
			SrcIP:  srcIP,
			Method: r.Method,
			Path:   r.URL.Path,
			Status: http.StatusServiceUnavailable,
			Reason: reason,
		})
		writeJSONError(w, http.StatusServiceUnavailable, reason)
		return
	}

	// HARD SECURITY BOUNDARY 2: Constant-time Bearer token check.
	if !s.verifyAdminToken(r.Header.Get("Authorization")) {
		reason := "invalid or missing admin bearer token"
		s.ledger.Append(ProvenanceEntry{
			SrcIP:  srcIP,
			Method: r.Method,
			Path:   r.URL.Path,
			Status: http.StatusUnauthorized,
			Reason: reason,
		})
		writeJSONError(w, http.StatusUnauthorized, reason)
		return
	}

	switch {
	case cleaned == "/admin/v1/health" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "ok",
			"uptime_ms":          time.Since(s.startedAt).Milliseconds(),
			"active_leases":      len(s.leases.List()),
			"provenance_entries": s.ledger.Len(),
		})

	case cleaned == "/admin/v1/leases" && r.Method == http.MethodPost:
		s.handleAdminGrantLease(w, r, srcIP)

	case cleaned == "/admin/v1/leases" && r.Method == http.MethodGet:
		leases := s.leases.List()
		writeJSON(w, http.StatusOK, map[string]any{"leases": leases})

	case strings.HasPrefix(cleaned, "/admin/v1/leases/") && r.Method == http.MethodDelete:
		machineID := strings.TrimPrefix(cleaned, "/admin/v1/leases/")
		revoked := s.leases.Revoke(machineID)
		s.ledger.Append(ProvenanceEntry{
			MachineID: machineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    http.StatusOK,
			Reason:    fmt.Sprintf("lease revoked=%t", revoked),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"machine_id": machineID,
			"revoked":    revoked,
		})

	case cleaned == "/admin/v1/provenance" && r.Method == http.MethodGet:
		runID := r.URL.Query().Get("run_id")
		entries := s.ledger.List(runID)
		verified, _, _ := s.ledger.VerifyFull()
		writeJSON(w, http.StatusOK, map[string]any{
			"entries":  entries,
			"verified": verified,
		})

	case cleaned == "/admin/v1/guest-call" && r.Method == http.MethodPost:
		s.handleAdminGuestCall(w, r, srcIP)

	case cleaned == "/admin/v1/attest/pubkey" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]string{
			"algorithm":      "ed25519-dsse",
			"key_id":         s.attestKeyID,
			"public_key_pem": s.attestPubPEM,
		})

	case cleaned == "/admin/v1/attest" && r.Method == http.MethodPost:
		s.handleAdminAttest(w, r, srcIP)

	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleAdminAttest(w http.ResponseWriter, r *http.Request, srcIP string) {
	var req policy.SupplyChainAttestation
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}

	entries := s.ledger.List(req.RunID)
	var ledgerHead string
	if len(entries) > 0 {
		ledgerHead = entries[len(entries)-1].EntryHash
	}
	if supplied := strings.TrimSpace(req.ProvenanceChainHead); supplied != "" {
		if supplied != ledgerHead {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("provenance_chain_head mismatch: supplied %q does not match broker ledger head %q", supplied, ledgerHead))
			return
		}
		req.ProvenanceChainHead = supplied
	} else if ledgerHead != "" {
		req.ProvenanceChainHead = ledgerHead
	}

	signed, err := policy.SignAttestationEd25519(req, s.attestPriv)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("sign attestation: %v", err))
		return
	}

	s.ledger.Append(ProvenanceEntry{
		RunID:  signed.RunID,
		SrcIP:  srcIP,
		Method: http.MethodPost,
		Path:   "/admin/v1/attest",
		Status: http.StatusCreated,
		Reason: fmt.Sprintf("attestation signed key_id=%s", s.attestKeyID),
	})
	writeJSON(w, http.StatusCreated, signed)
}

type grantLeaseRequest struct {
	MachineID        string    `json:"machine_id"`
	Phase            string    `json:"phase"`
	RunID            string    `json:"run_id"`
	AllowedUpstreams []string  `json:"allowed_upstreams"`
	AllowCASRead     bool      `json:"allow_cas_read"`
	AllowCASWrite    bool      `json:"allow_cas_write"`
	ExpiresAt        time.Time `json:"expires_at"`
	TTLSec           int64     `json:"ttl_sec"`
}

func (s *Server) handleAdminGrantLease(w http.ResponseWriter, r *http.Request, srcIP string) {
	var req grantLeaseRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if req.TTLSec < 0 {
		writeJSONError(w, http.StatusBadRequest, "ttl_sec must be >= 0")
		return
	}
	expiresAt := req.ExpiresAt
	if expiresAt.IsZero() && req.TTLSec > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(req.TTLSec) * time.Second)
	}
	granted, err := s.leases.Grant(Lease{
		MachineID:        req.MachineID,
		Phase:            req.Phase,
		RunID:            req.RunID,
		AllowedUpstreams: req.AllowedUpstreams,
		AllowCASRead:     req.AllowCASRead,
		AllowCASWrite:    req.AllowCASWrite,
		ExpiresAt:        expiresAt,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.ledger.Append(ProvenanceEntry{
		RunID:      granted.RunID,
		MachineID:  granted.MachineID,
		SrcIP:      srcIP,
		LeasePhase: granted.Phase,
		Method:     r.Method,
		Path:       r.URL.Path,
		Status:     http.StatusCreated,
		Reason:     fmt.Sprintf("lease granted phase=%s", granted.Phase),
	})
	writeJSON(w, http.StatusCreated, granted)
}

type guestCallRequest struct {
	MachineID  string `json:"machine_id"`
	Service    string `json:"service"`
	Method     string `json:"method"`
	RequestB64 string `json:"request_b64"`
}

func (s *Server) handleAdminGuestCall(w http.ResponseWriter, r *http.Request, srcIP string) {
	var req guestCallRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if strings.TrimSpace(req.MachineID) == "" || strings.TrimSpace(req.Service) == "" || strings.TrimSpace(req.Method) == "" {
		writeJSONError(w, http.StatusBadRequest, "machine_id, service, and method are required")
		return
	}
	var reqBytes []byte
	if req.RequestB64 != "" {
		var err error
		reqBytes, err = base64.StdEncoding.DecodeString(req.RequestB64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid request_b64")
			return
		}
	}

	respBytes, err := s.resolver.CallGuest(r.Context(), req.MachineID, req.Service, req.Method, reqBytes)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrNoSuchCaller) {
			status = http.StatusNotFound
		}
		s.ledger.Append(ProvenanceEntry{
			MachineID: req.MachineID,
			SrcIP:     srcIP,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    status,
			Reason:    fmt.Sprintf("guest-call %s/%s failed: %v", req.Service, req.Method, err),
		})
		writeJSONError(w, status, err.Error())
		return
	}

	s.ledger.Append(ProvenanceEntry{
		MachineID: req.MachineID,
		SrcIP:     srcIP,
		Method:    r.Method,
		Path:      r.URL.Path,
		Status:    http.StatusOK,
		Bytes:     int64(len(respBytes)),
		Reason:    fmt.Sprintf("guest-call %s/%s ok", req.Service, req.Method),
	})
	writeJSON(w, http.StatusOK, map[string]string{
		"response_b64": base64.StdEncoding.EncodeToString(respBytes),
	})
}

func (s *Server) verifyAdminToken(authHeader string) bool {
	const prefix = "Bearer "
	if len(authHeader) <= len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return false
	}
	provided := authHeader[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), s.adminToken) == 1
}

func (s *Server) getCacheContentType(key string) string {
	s.cacheMetaMu.RLock()
	defer s.cacheMetaMu.RUnlock()
	return s.cacheContentType[key]
}

func (s *Server) setCacheContentType(key, contentType string) {
	if contentType == "" {
		return
	}
	s.cacheMetaMu.Lock()
	defer s.cacheMetaMu.Unlock()
	if len(s.cacheContentType) >= maxCacheMetaEntries {
		clear(s.cacheContentType)
	}
	s.cacheContentType[key] = contentType
}

func hasPathTraversal(escapedPath string) bool {
	lower := strings.ToLower(escapedPath)
	if strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") ||
		strings.Contains(escapedPath, "\\") ||
		strings.ContainsRune(escapedPath, '\x00') {
		return true
	}
	for _, seg := range strings.Split(escapedPath, "/") {
		if seg == ".." {
			return true
		}
	}
	unescaped, err := url.PathUnescape(escapedPath)
	if err != nil {
		return true
	}
	if strings.Contains(unescaped, "\\") || strings.ContainsRune(unescaped, '\x00') {
		return true
	}
	for _, seg := range strings.Split(unescaped, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func matchesAnyPrefix(p string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix == "" || prefix == "/" {
			return true
		}
		norm := prefix
		if !strings.HasPrefix(norm, "/") {
			norm = "/" + norm
		}
		if strings.HasSuffix(norm, "/") {
			if strings.HasPrefix(p, norm) {
				return true
			}
		} else if p == norm || strings.HasPrefix(p, norm+"/") {
			return true
		}
	}
	return false
}

func buildOutboundURL(baseURL, unescapedSubpath, escapedSubpath, rawQuery string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("unsupported upstream scheme %q", base.Scheme)
	}
	if base.Host == "" {
		return nil, errors.New("upstream base_url missing host")
	}

	joinedPath := strings.TrimRight(base.Path, "/") + unescapedSubpath
	joinedRawPath := strings.TrimRight(base.EscapedPath(), "/") + escapedSubpath
	out := &url.URL{
		Scheme:   base.Scheme,
		Host:     base.Host,
		Path:     joinedPath,
		RawPath:  joinedRawPath,
		RawQuery: rawQuery,
	}
	if out.Scheme != base.Scheme || out.Host != base.Host {
		return nil, errors.New("outbound url escaped upstream origin")
	}
	return out, nil
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func copySafeRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		canon := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[canon] {
			continue
		}
		switch canon {
		case "Authorization", "Cookie", "Host", "X-Forwarded-For", "X-Real-Ip":
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func copySafeResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		canon := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[canon] {
			continue
		}
		switch canon {
		case "Authorization", "Proxy-Authorization", "Content-Length":
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data in JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
