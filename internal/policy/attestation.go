package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kabirrajsingh/kiln/internal/pipeline"
)

// AttestationVersion identifies the canonical Kiln supply-chain attestation schema.
const AttestationVersion = "kiln.attestation/v1"

// in-toto v1 / DSSE v1 identifiers for Kiln Ed25519 attestations.
const (
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	KilnPredicateType   = "https://kiln.virtax.dev/attestation/v1"
	DSSEPayloadType     = "application/vnd.in-toto+json"

	SigningAlgEd25519DSSE = "ed25519-dsse"
	SigningAlgHMACSHA256  = "hmac-sha256"
)

// DSSESignature holds a single base64-encoded signature within a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope is a standard Dead Simple Signing Envelope (DSSE v1).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type inTotoStatement struct {
	Type          string                 `json:"_type"`
	Subject       []inTotoSubject        `json:"subject"`
	PredicateType string                 `json:"predicateType"`
	Predicate     SupplyChainAttestation `json:"predicate"`
}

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
	PolicySHA256          string             `json:"policy_sha256,omitempty"`
	VirtaxVersion         string             `json:"virtax_version,omitempty"`
	ArtifactsReproducible bool               `json:"artifacts_reproducible"`
	ReproducibleArtifacts map[string]string  `json:"reproducible_artifacts,omitempty"`
	ProvenanceChainHead   string             `json:"provenance_chain_head,omitempty"`
	Shards                []ShardAttestation `json:"shards,omitempty"`
	SigningAlg            string             `json:"signing_alg,omitempty"`
	KeyID                 string             `json:"key_id,omitempty"`
	PublicKeyPEM          string             `json:"public_key_pem,omitempty"`
	DSSE                  *DSSEEnvelope      `json:"dsse,omitempty"`
	StatementSHA256       string             `json:"statement_sha256,omitempty"`
	HMACSHA256            string             `json:"hmac_sha256,omitempty"`
}

// ComputePolicySHA256 returns the lowercase hex SHA-256 digest of a deterministic
// JSON serialization of cfg (normalizing empty slices to nil).
func ComputePolicySHA256(cfg pipeline.PolicyConfig) string {
	norm := cfg
	if len(norm.AllowedExecPrefixes) == 0 {
		norm.AllowedExecPrefixes = nil
	}
	if len(norm.AllowedWritePrefixes) == 0 {
		norm.AllowedWritePrefixes = nil
	}
	if len(norm.AllowedConnectCIDRs) == 0 {
		norm.AllowedConnectCIDRs = nil
	}
	if len(norm.CollectArtifacts) == 0 {
		norm.CollectArtifacts = nil
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Ed25519KeyID returns the first 16 hex chars of SHA-256 over the PKIX DER public key.
func Ed25519KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])[:16]
}

// EncodeEd25519PublicKeyPEM encodes an Ed25519 public key as a PKIX "PUBLIC KEY" PEM block.
func EncodeEd25519PublicKeyPEM(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("encode ed25519 public key: invalid key size %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encode ed25519 public key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
	return string(block), nil
}

// ParseEd25519PublicKeyPEM parses a PKIX "PUBLIC KEY" PEM block into an Ed25519 public key.
func ParseEd25519PublicKeyPEM(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("parse ed25519 public key: no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("parse ed25519 public key: unexpected PEM type %q (want PUBLIC KEY)", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ed25519 public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("parse ed25519 public key: unexpected key type %T", parsed)
	}
	return pub, nil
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
	att.SigningAlg = SigningAlgHMACSHA256
	att.DSSE = nil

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

// SignAttestationEd25519 wraps att in an in-toto v1 Statement and signs it using
// Ed25519 inside a standard DSSE v1 envelope.
func SignAttestationEd25519(att SupplyChainAttestation, priv ed25519.PrivateKey) (SupplyChainAttestation, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SupplyChainAttestation{}, fmt.Errorf("sign attestation ed25519: invalid private key size %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubPEM, err := EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		return SupplyChainAttestation{}, fmt.Errorf("sign attestation ed25519: %w", err)
	}
	keyID := Ed25519KeyID(pub)

	if strings.TrimSpace(att.Version) == "" {
		att.Version = AttestationVersion
	}
	if strings.TrimSpace(att.GeneratedAt) == "" {
		att.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	att.SigningAlg = SigningAlgEd25519DSSE
	att.KeyID = keyID
	att.PublicKeyPEM = pubPEM
	att.HMACSHA256 = ""
	att.DSSE = nil

	canonical, err := canonicalAttestationPayload(att)
	if err != nil {
		return SupplyChainAttestation{}, fmt.Errorf("sign attestation ed25519: %w", err)
	}
	sum := sha256.Sum256(canonical)
	statementSHA := hex.EncodeToString(sum[:])

	predicate := att
	predicate.StatementSHA256 = ""
	predicate.HMACSHA256 = ""
	predicate.DSSE = nil

	stmt := inTotoStatement{
		Type:          InTotoStatementType,
		Subject:       buildInTotoSubjects(predicate, statementSHA),
		PredicateType: KilnPredicateType,
		Predicate:     predicate,
	}
	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		return SupplyChainAttestation{}, fmt.Errorf("sign attestation ed25519: marshal in-toto statement: %w", err)
	}

	pae := dssePAE(DSSEPayloadType, stmtBytes)
	sig := ed25519.Sign(priv, pae)

	att.StatementSHA256 = statementSHA
	att.DSSE = &DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	return att, nil
}

// VerifyAttestationEd25519 verifies the DSSE v1 Ed25519 signature, in-toto v1
// statement envelope, and exact binding between outer attestation fields and the
// signed inner predicate.
func VerifyAttestationEd25519(att SupplyChainAttestation, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("verify attestation ed25519: invalid public key size %d", len(pub))
	}
	if att.DSSE == nil {
		return fmt.Errorf("verify attestation ed25519: missing dsse envelope")
	}
	if att.DSSE.PayloadType != DSSEPayloadType {
		return fmt.Errorf("verify attestation ed25519: unexpected dsse payloadType %q (want %q)", att.DSSE.PayloadType, DSSEPayloadType)
	}
	if len(att.DSSE.Signatures) == 0 {
		return fmt.Errorf("verify attestation ed25519: missing dsse signatures")
	}
	if strings.TrimSpace(att.StatementSHA256) == "" {
		return fmt.Errorf("verify attestation ed25519: missing statement_sha256")
	}

	stmtBytes, err := base64.StdEncoding.DecodeString(att.DSSE.Payload)
	if err != nil {
		return fmt.Errorf("verify attestation ed25519: decode dsse payload: %w", err)
	}
	pae := dssePAE(att.DSSE.PayloadType, stmtBytes)

	sigVerified := false
	for _, s := range att.DSSE.Signatures {
		sigBytes, decErr := base64.StdEncoding.DecodeString(s.Sig)
		if decErr != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			sigVerified = true
			break
		}
	}
	if !sigVerified {
		return fmt.Errorf("verify attestation ed25519: no valid ed25519 signature matched dsse payload")
	}

	var stmt inTotoStatement
	if err := json.Unmarshal(stmtBytes, &stmt); err != nil {
		return fmt.Errorf("verify attestation ed25519: parse in-toto statement: %w", err)
	}
	if stmt.Type != InTotoStatementType {
		return fmt.Errorf("verify attestation ed25519: unexpected statement _type %q", stmt.Type)
	}
	if stmt.PredicateType != KilnPredicateType {
		return fmt.Errorf("verify attestation ed25519: unexpected statement predicateType %q", stmt.PredicateType)
	}

	outerCanonical, err := canonicalAttestationPayload(att)
	if err != nil {
		return fmt.Errorf("verify attestation ed25519: outer payload: %w", err)
	}
	outerSum := sha256.Sum256(outerCanonical)
	outerSHA := hex.EncodeToString(outerSum[:])
	if subtle.ConstantTimeCompare([]byte(att.StatementSHA256), []byte(outerSHA)) != 1 {
		return fmt.Errorf("verify attestation ed25519: statement_sha256 mismatch (got %q, want %q)", att.StatementSHA256, outerSHA)
	}

	innerCanonical, err := canonicalAttestationPayload(stmt.Predicate)
	if err != nil {
		return fmt.Errorf("verify attestation ed25519: inner predicate: %w", err)
	}
	innerSum := sha256.Sum256(innerCanonical)
	innerSHA := hex.EncodeToString(innerSum[:])
	if subtle.ConstantTimeCompare([]byte(innerSHA), []byte(outerSHA)) != 1 || !bytes.Equal(outerCanonical, innerCanonical) {
		return fmt.Errorf("verify attestation ed25519: outer attestation fields do not match signed in-toto predicate")
	}
	return nil
}

func buildInTotoSubjects(att SupplyChainAttestation, statementSHA string) []inTotoSubject {
	if len(att.ReproducibleArtifacts) > 0 {
		paths := make([]string, 0, len(att.ReproducibleArtifacts))
		for p := range att.ReproducibleArtifacts {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		subjects := make([]inTotoSubject, 0, len(paths))
		for _, p := range paths {
			subjects = append(subjects, inTotoSubject{
				Name:   p,
				Digest: map[string]string{"sha256": att.ReproducibleArtifacts[p]},
			})
		}
		return subjects
	}
	return []inTotoSubject{
		{
			Name:   "kiln-run:" + att.RunID,
			Digest: map[string]string{"sha256": statementSHA},
		},
	}
}

func dssePAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

func canonicalAttestationPayload(att SupplyChainAttestation) ([]byte, error) {
	att.StatementSHA256 = ""
	att.HMACSHA256 = ""
	att.DSSE = nil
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
