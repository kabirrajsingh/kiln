package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kabirrajsingh/kiln/internal/policy"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
)

func TestRunExitError(t *testing.T) {
	cases := []struct {
		name     string
		rep      *telemetry.RunReport
		err      error
		wantNil  bool
		wantCode int
		wantErr  error
	}{
		{
			name:    "passed report returns nil",
			rep:     &telemetry.RunReport{Status: "passed"},
			wantNil: true,
		},
		{
			name:     "failed report returns exit 1",
			rep:      &telemetry.RunReport{Status: "failed"},
			wantCode: 1,
		},
		{
			name:     "policy_violation report returns exit 1",
			rep:      &telemetry.RunReport{Status: "policy_violation"},
			wantCode: 1,
		},
		{
			name:    "explicit error takes precedence",
			rep:     &telemetry.RunReport{Status: "failed"},
			err:     errors.New("boom"),
			wantErr: errors.New("boom"),
		},
		{
			name:    "nil report with nil error returns nil",
			wantNil: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runExitError(tc.rep, tc.err)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil, got %v", got)
				}
				return
			}
			if tc.wantErr != nil {
				if got == nil || got.Error() != tc.wantErr.Error() {
					t.Fatalf("expected err %q, got %v", tc.wantErr, got)
				}
				return
			}
			var ec exitCodeError
			if !errors.As(got, &ec) || int(ec) != tc.wantCode {
				t.Fatalf("expected exitCodeError(%d), got %v", tc.wantCode, got)
			}
		})
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fnErr := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), fnErr
}

func TestCmdVerifyAttestation(t *testing.T) {
	dir := t.TempDir()
	brokerPub, brokerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate broker key: %v", err)
	}
	attackerPub, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}

	brokerPubPEM, err := policy.EncodeEd25519PublicKeyPEM(brokerPub)
	if err != nil {
		t.Fatalf("encode broker pubkey: %v", err)
	}
	brokerPubPath := filepath.Join(dir, "broker.pub")
	if err := os.WriteFile(brokerPubPath, []byte(brokerPubPEM), 0o600); err != nil {
		t.Fatalf("write broker pubkey: %v", err)
	}
	// Ensure attacker pubkey PEM is valid (embedded automatically by SignAttestationEd25519).
	if _, err := policy.EncodeEd25519PublicKeyPEM(attackerPub); err != nil {
		t.Fatalf("encode attacker pubkey: %v", err)
	}

	base := policy.SupplyChainAttestation{
		RunID:                 "run-verify-test",
		Project:               "kiln-test",
		PolicyEnforced:        true,
		PolicyPassed:          true,
		ArtifactsReproducible: true,
	}
	validSigned, err := policy.SignAttestationEd25519(base, brokerPriv)
	if err != nil {
		t.Fatalf("sign broker attestation: %v", err)
	}
	validPath := filepath.Join(dir, "valid.json")
	writeJSONFile(t, validPath, validSigned)

	forgedSigned, err := policy.SignAttestationEd25519(base, attackerPriv)
	if err != nil {
		t.Fatalf("sign forged attestation: %v", err)
	}
	forgedPath := filepath.Join(dir, "forged.json")
	writeJSONFile(t, forgedPath, forgedSigned)

	tampered := validSigned
	tampered.PolicyPassed = false
	tamperedPath := filepath.Join(dir, "tampered.json")
	writeJSONFile(t, tamperedPath, tampered)

	t.Run("missing pub-key refuses embedded public_key_pem", func(t *testing.T) {
		_, err := captureStdout(t, func() error {
			return cmdVerifyAttestation([]string{"--file", forgedPath})
		})
		if err == nil || !strings.Contains(err.Error(), "--pub-key") {
			t.Fatalf("expected --pub-key required error, got %v", err)
		}
	})

	t.Run("forged attestation rejected with broker pub-key", func(t *testing.T) {
		_, err := captureStdout(t, func() error {
			return cmdVerifyAttestation([]string{"--file", forgedPath, "--pub-key", brokerPubPath})
		})
		if err == nil {
			t.Fatal("expected forged attestation to fail against broker pub-key")
		}
	})

	t.Run("broker-signed attestation passes with trusted=true", func(t *testing.T) {
		out, err := captureStdout(t, func() error {
			return cmdVerifyAttestation([]string{"--file", validPath, "--pub-key", brokerPubPath})
		})
		if err != nil {
			t.Fatalf("expected valid attestation to pass, got %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode output JSON %q: %v", out, err)
		}
		if resp["verified"] != true || resp["trusted"] != true {
			t.Fatalf("unexpected verify response: %#v", resp)
		}
	})

	t.Run("allow-self-signed passes with trusted=false", func(t *testing.T) {
		out, err := captureStdout(t, func() error {
			return cmdVerifyAttestation([]string{"--file", forgedPath, "--allow-self-signed"})
		})
		if err != nil {
			t.Fatalf("expected --allow-self-signed to succeed, got %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode output JSON %q: %v", out, err)
		}
		if resp["verified"] != true || resp["trusted"] != false {
			t.Fatalf("expected verified=true trusted=false, got %#v", resp)
		}
	})

	t.Run("tampered attestation rejected with broker pub-key", func(t *testing.T) {
		_, err := captureStdout(t, func() error {
			return cmdVerifyAttestation([]string{"--file", tamperedPath, "--pub-key", brokerPubPath})
		})
		if err == nil {
			t.Fatal("expected tampered attestation to fail verification")
		}
	})
}

func writeJSONFile(t *testing.T, p string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", p, err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}
