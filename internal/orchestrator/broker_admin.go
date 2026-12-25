package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kabirrajsingh/kiln/internal/policy"
)

// BrokerAdminClient speaks to kiln-host's host-only /admin/v1/* HTTP API.
// VMs can never call these endpoints because kiln-host rejects any IP known to Hosted/WhoIs.
type BrokerAdminClient struct {
	BaseURL    string
	AdminToken string
	HTTP       *http.Client
}

// NewBrokerAdminClient constructs a new admin client for kiln-host.
func NewBrokerAdminClient(baseURL, adminToken string) *BrokerAdminClient {
	return &BrokerAdminClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		AdminToken: adminToken,
		HTTP:       &http.Client{Timeout: 10 * time.Second},
	}
}

// LeaseRequest describes a capability lease granted to a specific Virtax machine ID.
type LeaseRequest struct {
	MachineID        string   `json:"machine_id"`
	Phase            string   `json:"phase"`
	RunID            string   `json:"run_id,omitempty"`
	AllowedUpstreams []string `json:"allowed_upstreams,omitempty"`
	AllowCASRead     bool     `json:"allow_cas_read"`
	AllowCASWrite    bool     `json:"allow_cas_write"`
	TTLSeconds       int      `json:"ttl_sec"`
}

// ProvenanceRecord mirrors kiln-host's HMAC-chained provenance entry.
type ProvenanceRecord struct {
	Seq         int64  `json:"seq"`
	RunID       string `json:"run_id"`
	Timestamp   string `json:"timestamp"`
	MachineID   string `json:"machine_id"`
	SrcIP       string `json:"src_ip"`
	LeasePhase  string `json:"lease_phase"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Upstream    string `json:"upstream"`
	Status      int    `json:"status"`
	CacheStatus string `json:"cache_status"`
	Bytes       int64  `json:"bytes"`
	Reason      string `json:"reason"`
	PrevHash    string `json:"prev_hash"`
	EntryHash   string `json:"entry_hash"`
}

// ProvenanceResponse wraps the list and chain verification result from /admin/v1/provenance.
type ProvenanceResponse struct {
	Entries  []ProvenanceRecord `json:"entries"`
	Verified bool               `json:"verified"`
}

func (b *BrokerAdminClient) do(ctx context.Context, method, path string, body any, out any) error {
	if b == nil || b.BaseURL == "" {
		return nil
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if b.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.AdminToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("broker %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Health verifies kiln-host is reachable from the host.
func (b *BrokerAdminClient) Health(ctx context.Context) error {
	return b.do(ctx, http.MethodGet, "/admin/v1/health", nil, nil)
}

// GrantLease registers a phase-scoped lease bound to machineID.
func (b *BrokerAdminClient) GrantLease(ctx context.Context, req LeaseRequest) error {
	return b.do(ctx, http.MethodPost, "/admin/v1/leases", req, nil)
}

// RevokeLease revokes a machine's active lease immediately.
func (b *BrokerAdminClient) RevokeLease(ctx context.Context, machineID string) error {
	return b.do(ctx, http.MethodDelete, "/admin/v1/leases/"+url.PathEscape(machineID), nil, nil)
}

// GetProvenance fetches signed provenance events (optionally filtered by runID).
func (b *BrokerAdminClient) GetProvenance(ctx context.Context, runID string) (*ProvenanceResponse, error) {
	if b == nil || b.BaseURL == "" {
		return &ProvenanceResponse{}, nil
	}
	q := ""
	if runID != "" {
		q = "?run_id=" + url.QueryEscape(runID)
	}
	var out ProvenanceResponse
	if err := b.do(ctx, http.MethodGet, "/admin/v1/provenance"+q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AttestPubKeyResponse mirrors GET /admin/v1/attest/pubkey.
type AttestPubKeyResponse struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// GetAttestPubKey fetches the broker's public Ed25519 attestation key (safe to publish).
func (b *BrokerAdminClient) GetAttestPubKey(ctx context.Context) (*AttestPubKeyResponse, error) {
	if b == nil || b.BaseURL == "" {
		return nil, fmt.Errorf("broker client not configured")
	}
	var out AttestPubKeyResponse
	if err := b.do(ctx, http.MethodGet, "/admin/v1/attest/pubkey", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignAttestation requests kiln-host to sign att using its host-held Ed25519 key (DSSE / in-toto v1).
func (b *BrokerAdminClient) SignAttestation(ctx context.Context, att policy.SupplyChainAttestation) (*policy.SupplyChainAttestation, error) {
	if b == nil || b.BaseURL == "" {
		return nil, fmt.Errorf("broker client not configured")
	}
	var out policy.SupplyChainAttestation
	if err := b.do(ctx, http.MethodPost, "/admin/v1/attest", att, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
