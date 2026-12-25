package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AttestationVersion identifies the canonical Kiln supply-chain attestation schema.
const AttestationVersion = "kiln.attestation/v1"

// ShardAttestation records policy evaluation, artifacts, and BPF program IDs
// for a single forked shard.
type ShardAttestation struct {
	Index          int               `json:"index"`
	MachineID      string            `json:"machine_id"`
	Status         string            `json:"status"`
	PolicyPassed   bool              `json:"policy_passed"`
	ViolationCount int               `json:"violation_count"`
	Artifacts      map[string]string `json:"artifacts,omitempty"`
	BPFProgIDs     []uint32          `json:"bpf_prog_ids,omitempty"`
}

// SupplyChainAttestation is a signed provenance and eBPF policy statement for a Kiln run.
type SupplyChainAttestation struct {
	Version               string             `json:"version"`
	RunID                 string             `json:"run_id"`
	Project               string             `json:"project"`
	GeneratedAt           string             `json:"generated_at"`
	StageMerkleKeys       map[string]string  `json:"stage_merkle_keys,omitempty"`
	BasePointID           string             `json:"base_point_id,omitempty"`
	KernelRelease         string             `json:"kernel_release,omitempty"`
	BPFProgIDs            []uint32           `json:"bpf_prog_ids,omitempty"`
	PolicyEnforced        bool               `json:"policy_enforced"`
	PolicyPassed          bool               `json:"policy_passed"`
	ArtifactsReproducible bool               `json:"artifacts_reproducible"`
	ReproducibleArtifacts map[string]string  `json:"reproducible_artifacts,omitempty"`
	ProvenanceChainHead   string             `json:"provenance_chain_head,omitempty"`
	Shards                []ShardAttestation `json:"shards,omitempty"`
	StatementSHA256       string             `json:"statement_sha256,omitempty"`
	HMACSHA256            string             `json:"hmac_sha256,omitempty"`
}

// BuildSignedAttestation populates default metadata when omitted, computes the
// canonical JSON SHA-256 digest, and signs those exact canonical bytes with HMAC-SHA256.
func BuildSignedAttestation(att SupplyChainAttestation, signingKey []byte) (SupplyChainAttestation, error) {
	if len(signingKey) == 0 {
		return SupplyChainAttestation{}, fmt.Errorf("build signed attestation: signing key must not be empty")
	}
	if strings.TrimSpace(att.Version) == "" {
		att.Version = AttestationVersion
	}
	if strings.TrimSpace(att.GeneratedAt) == "" {
		att.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}

	payload, err := canonicalAttestationPayload(att)
	if err != nil {
		return SupplyChainAttestation{}, fmt.Errorf("build signed attestation: %w", err)
	}

	sum := sha256.Sum256(payload)
	att.StatementSHA256 = hex.EncodeToString(sum[:])
	att.HMACSHA256 = computeHMACSHA256(payload, signingKey)
	return att, nil
}

// VerifyAttestation checks that att carries both a canonical SHA-256 digest and
// a valid HMAC-SHA256 signature computed over the canonical payload bytes.
func VerifyAttestation(att SupplyChainAttestation, signingKey []byte) error {
	if len(signingKey) == 0 {
		return fmt.Errorf("verify attestation: signing key must not be empty")
	}
	if strings.TrimSpace(att.StatementSHA256) == "" {
		return fmt.Errorf("verify attestation: missing statement_sha256")
	}
	if strings.TrimSpace(att.HMACSHA256) == "" {
		return fmt.Errorf("verify attestation: missing hmac_sha256")
	}

	payload, err := canonicalAttestationPayload(att)
	if err != nil {
		return fmt.Errorf("verify attestation: %w", err)
	}

	sum := sha256.Sum256(payload)
	expectedSHA := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(att.StatementSHA256), []byte(expectedSHA)) != 1 {
		return fmt.Errorf("verify attestation: statement_sha256 mismatch (got %q, want %q)", att.StatementSHA256, expectedSHA)
	}

	expectedHMAC := computeHMACSHA256(payload, signingKey)
	if subtle.ConstantTimeCompare([]byte(att.HMACSHA256), []byte(expectedHMAC)) != 1 {
		return fmt.Errorf("verify attestation: hmac_sha256 verification failed")
	}
	return nil
}

func canonicalAttestationPayload(att SupplyChainAttestation) ([]byte, error) {
	att.StatementSHA256 = ""
	att.HMACSHA256 = ""
	payload, err := json.Marshal(att)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical payload: %w", err)
	}
	return payload, nil
}

func computeHMACSHA256(payload, signingKey []byte) string {
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
