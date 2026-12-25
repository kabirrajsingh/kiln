package main

import (
	"errors"
	"testing"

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
