package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRESP2EncodeDecode(t *testing.T) {
	wire := encodeRESPCommand("SET", "product:SKU-000042", `{"stock":1042}`)
	want := "*3\r\n$3\r\nSET\r\n$18\r\nproduct:SKU-000042\r\n$14\r\n{\"stock\":1042}\r\n"
	if string(wire) != want {
		t.Fatalf("encodeRESPCommand mismatch:\n got: %q\nwant: %q", string(wire), want)
	}

	// Verify round-trip decoding across all RESP2 types.
	stream := strings.Join([]string{
		"+PONG\r\n",
		"-ERR wrongtype\r\n",
		":42\r\n",
		"$5\r\nhello\r\n",
		"$-1\r\n",
		"*2\r\n$3\r\nfoo\r\n:7\r\n",
		"*-1\r\n",
	}, "")
	r := bufio.NewReader(strings.NewReader(stream))

	v, err := readRESPValue(r, 0)
	if err != nil || v.kind != respSimpleString || v.str != "PONG" {
		t.Fatalf("simple string decode failed: %+v err=%v", v, err)
	}

	_, err = readRESPValue(r, 0)
	var re *respError
	if !errors.As(err, &re) || re.msg != "ERR wrongtype" {
		t.Fatalf("error decode failed: %v", err)
	}

	v, err = readRESPValue(r, 0)
	if err != nil || v.kind != respInteger || v.num != 42 {
		t.Fatalf("integer decode failed: %+v err=%v", v, err)
	}

	v, err = readRESPValue(r, 0)
	if err != nil || v.kind != respBulkString || v.str != "hello" || v.isNull {
		t.Fatalf("bulk string decode failed: %+v err=%v", v, err)
	}

	v, err = readRESPValue(r, 0)
	if err != nil || v.kind != respBulkString || !v.isNull {
		t.Fatalf("null bulk string decode failed: %+v err=%v", v, err)
	}

	v, err = readRESPValue(r, 0)
	if err != nil || v.kind != respArray || len(v.arr) != 2 || v.arr[0].str != "foo" || v.arr[1].num != 7 {
		t.Fatalf("array decode failed: %+v err=%v", v, err)
	}

	v, err = readRESPValue(r, 0)
	if err != nil || v.kind != respArray || !v.isNull {
		t.Fatalf("null array decode failed: %+v err=%v", v, err)
	}

	// Reject malformed bulk length and terminator.
	if _, err := readRESPValue(bufio.NewReader(strings.NewReader("$-5\r\n")), 0); err == nil {
		t.Fatal("expected error for negative bulk length")
	}
	if _, err := readRESPValue(bufio.NewReader(strings.NewReader("$3\r\nabcXX")), 0); err == nil {
		t.Fatal("expected error for bad bulk terminator")
	}
}

type mockRESPServer struct {
	ln   net.Listener
	mu   sync.Mutex
	data map[string]string
	wg   sync.WaitGroup
}

func startMockRESPServer(t *testing.T) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock resp: %v", err)
	}
	m := &mockRESPServer{
		ln:   ln,
		data: make(map[string]string),
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func(c net.Conn) {
				defer m.wg.Done()
				defer c.Close()
				m.serveConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		m.wg.Wait()
	})
	return m
}

func (m *mockRESPServer) addr() string {
	return m.ln.Addr().String()
}

func (m *mockRESPServer) serveConn(conn net.Conn) {
	r := bufio.NewReader(conn)
	for {
		val, err := readRESPValue(r, 0)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				var b bytes.Buffer
				fmt.Fprintf(&b, "-ERR %s\r\n", err.Error())
				_, _ = conn.Write(b.Bytes())
			}
			return
		}
		if val.kind != respArray || len(val.arr) == 0 {
			_, _ = conn.Write([]byte("-ERR expected command array\r\n"))
			return
		}
		cmd := strings.ToUpper(val.arr[0].str)
		args := val.arr[1:]

		switch cmd {
		case "PING":
			_, _ = conn.Write([]byte("+PONG\r\n"))
		case "SET":
			if len(args) != 2 {
				_, _ = conn.Write([]byte("-ERR wrong args for SET\r\n"))
				continue
			}
			m.mu.Lock()
			m.data[args[0].str] = args[1].str
			m.mu.Unlock()
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "MSET":
			if len(args)%2 != 0 {
				_, _ = conn.Write([]byte("-ERR wrong args for MSET\r\n"))
				continue
			}
			m.mu.Lock()
			for i := 0; i < len(args); i += 2 {
				m.data[args[i].str] = args[i+1].str
			}
			m.mu.Unlock()
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "GET":
			if len(args) != 1 {
				_, _ = conn.Write([]byte("-ERR wrong args for GET\r\n"))
				continue
			}
			m.mu.Lock()
			v, ok := m.data[args[0].str]
			m.mu.Unlock()
			if !ok {
				_, _ = conn.Write([]byte("$-1\r\n"))
				continue
			}
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(v), v)
		case "DEL":
			var deleted int64
			m.mu.Lock()
			for _, a := range args {
				if _, ok := m.data[a.str]; ok {
					delete(m.data, a.str)
					deleted++
				}
			}
			m.mu.Unlock()
			_, _ = fmt.Fprintf(conn, ":%d\r\n", deleted)
		case "DBSIZE":
			m.mu.Lock()
			n := len(m.data)
			m.mu.Unlock()
			_, _ = fmt.Fprintf(conn, ":%d\r\n", n)
		case "FLUSHDB":
			m.mu.Lock()
			clear(m.data)
			m.mu.Unlock()
			_, _ = conn.Write([]byte("+OK\r\n"))
		default:
			_, _ = fmt.Fprintf(conn, "-ERR unknown command %s\r\n", cmd)
		}
	}
}

func TestRESP2ClientWithMockServer(t *testing.T) {
	mock := startMockRESPServer(t)
	cli := newRESPClient(mock.addr(), 4)
	defer cli.Close()

	ctx := context.Background()
	pong, err := cli.Ping(ctx)
	if err != nil || pong != "PONG" {
		t.Fatalf("Ping got (%q, %v), want PONG", pong, err)
	}

	if err := cli.Set(ctx, "k1", "v1"); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	got, ok, err := cli.Get(ctx, "k1")
	if err != nil || !ok || got != "v1" {
		t.Fatalf("Get k1 got (%q, %v, %v), want (v1, true, nil)", got, ok, err)
	}
	if _, ok, err := cli.Get(ctx, "missing"); err != nil || ok {
		t.Fatalf("Get missing got (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	// Bulk MSet larger than batch size (250) to verify chunking.
	const totalKeys = 520
	kv := make([]string, 0, totalKeys*2)
	delKeys := make([]string, 0, totalKeys)
	for i := 0; i < totalKeys; i++ {
		k := fmt.Sprintf("product:SKU-%06d", i)
		kv = append(kv, k, fmt.Sprintf(`{"sku":"SKU-%06d","stock":%d}`, i, i))
		delKeys = append(delKeys, k)
	}
	if err := cli.MSet(ctx, kv); err != nil {
		t.Fatalf("MSet failed: %v", err)
	}
	dbSize, err := cli.DBSize(ctx)
	if err != nil || dbSize != totalKeys+1 {
		t.Fatalf("DBSize got (%d, %v), want %d", dbSize, err, totalKeys+1)
	}
	deleted, err := cli.Del(ctx, delKeys)
	if err != nil || deleted != totalKeys {
		t.Fatalf("Del got (%d, %v), want %d", deleted, err, totalKeys)
	}

	// Application-level error must keep connection reusable.
	_, err = cli.do(ctx, "NOPE")
	var re *respError
	if !errors.As(err, &re) {
		t.Fatalf("expected respError for unknown cmd, got %v", err)
	}
	if pong, err := cli.Ping(ctx); err != nil || pong != "PONG" {
		t.Fatalf("Ping after error failed: (%q, %v)", pong, err)
	}

	if err := cli.FlushDB(ctx); err != nil {
		t.Fatalf("FlushDB failed: %v", err)
	}
	if dbSize, err := cli.DBSize(ctx); err != nil || dbSize != 0 {
		t.Fatalf("DBSize after FlushDB got (%d, %v), want 0", dbSize, err)
	}
}

func TestFlakyEndpointDeterminism(t *testing.T) {
	dir := t.TempDir()
	noncePath := filepath.Join(dir, "shard_nonce")
	srv := &server{
		nonceFile:  noncePath,
		policyFile: filepath.Join(dir, "version_policy.txt"),
	}
	ts := httptest.NewServer(srv.routes())
	defer ts.Close()

	// Find one deterministic failing nonce and one deterministic passing nonce.
	var failNonce, passNonce string
	fails := 0
	const sampleSize = 256
	for i := 0; i < sampleSize; i++ {
		nonce := fmt.Sprintf("shard-nonce-%04d", i)
		sum := sha256.Sum256([]byte(nonce))
		wantFail := (sum[0] % 8) < 3
		out := evaluateFlaky(nonce)
		if out.OK == wantFail {
			t.Fatalf("nonce %s: got ok=%v wantFail=%v (hash_byte=%d bucket=%d)", nonce, out.OK, wantFail, out.HashByte, out.Bucket)
		}
		if wantFail {
			fails++
			if failNonce == "" {
				failNonce = nonce
			}
		} else if passNonce == "" {
			passNonce = nonce
		}
	}
	if fails == 0 || fails == sampleSize {
		t.Fatalf("expected mixed pass/fail distribution, got %d/%d failures", fails, sampleSize)
	}

	// Query parameter overrides nonce file and yields exact repeatable HTTP status & body.
	for i := 0; i < 3; i++ {
		resp, err := http.Get(ts.URL + "/flaky?nonce=" + failNonce)
		if err != nil {
			t.Fatalf("GET /flaky failNonce: %v", err)
		}
		var out flakyOutcome
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError || out.OK || out.Error != "stale_valkey_balance_race" || out.Nonce != failNonce {
			t.Fatalf("unexpected failing /flaky response: status=%d body=%+v", resp.StatusCode, out)
		}
	}

	// Verify fallback to /run/kiln/shard_nonce file when query parameter is omitted.
	if err := os.WriteFile(noncePath, []byte(passNonce+"\n"), 0o644); err != nil {
		t.Fatalf("write nonce file: %v", err)
	}
	resp, err := http.Get(ts.URL + "/flaky")
	if err != nil {
		t.Fatalf("GET /flaky from file: %v", err)
	}
	var out flakyOutcome
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !out.OK || out.Nonce != passNonce {
		t.Fatalf("unexpected passing /flaky response: status=%d body=%+v", resp.StatusCode, out)
	}
}

func TestVersionEndpointPolicy(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "version_policy.txt")
	srv := &server{policyFile: policyPath}
	ts := httptest.NewServer(srv.routes())
	defer ts.Close()

	// Missing file defaults to v1-ok.
	resp, err := http.Get(ts.URL + "/version")
	if err != nil {
		t.Fatalf("GET /version default: %v", err)
	}
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || body["version"] != "v1-ok" {
		t.Fatalf("expected default v1-ok, got status=%d body=%v", resp.StatusCode, body)
	}

	// REGRESSION triggers HTTP 500.
	if err := os.WriteFile(policyPath, []byte("v2-REGRESSION-bad-commit\n"), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	resp, err = http.Get(ts.URL + "/version")
	if err != nil {
		t.Fatalf("GET /version regression: %v", err)
	}
	body = nil
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || body["ok"] != false {
		t.Fatalf("expected 500 on REGRESSION, got status=%d body=%v", resp.StatusCode, body)
	}
}

func TestComputeSeedCounts(t *testing.T) {
	c := computeSeedCounts(100000)
	if c.accounts != 10000 || c.products != 10000 || c.ledger != 80000 {
		t.Fatalf("computeSeedCounts(100000) = %+v, want {10000 10000 80000}", c)
	}
	c = computeSeedCounts(0)
	if c.accounts+c.products+c.ledger != 100000 {
		t.Fatalf("computeSeedCounts(0) total mismatch: %+v", c)
	}
}

func TestPRNGSeedAndMethodValidation(t *testing.T) {
	cases := []struct {
		raw     string
		want    float64
		wantHas bool
		wantErr bool
	}{
		{raw: "", wantHas: false},
		{raw: "   ", wantHas: false},
		{raw: "0.25", want: 0.25, wantHas: true},
		{raw: "-1", want: -1.0, wantHas: true},
		{raw: "1", want: 1.0, wantHas: true},
		{raw: "1.0001", wantErr: true},
		{raw: "-1.0001", wantErr: true},
		{raw: "NaN", wantErr: true},
		{raw: "Inf", wantErr: true},
		{raw: "not-a-float", wantErr: true},
	}
	for _, tc := range cases {
		got, has, err := parseOptionalSeed(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseOptionalSeed(%q): expected error, got (%v, %v)", tc.raw, got, has)
			}
			continue
		}
		if err != nil || has != tc.wantHas || got != tc.want {
			t.Fatalf("parseOptionalSeed(%q) = (%v, %v, %v), want (%v, %v, nil)", tc.raw, got, has, err, tc.want, tc.wantHas)
		}
	}

	srv := &server{policyFile: filepath.Join(t.TempDir(), "policy.txt")}
	ts := httptest.NewServer(srv.routes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/prng-warm")
	if err != nil {
		t.Fatalf("GET /prng-warm: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /prng-warm status=%d, want 405", resp.StatusCode)
	}

	resp, err = http.Post(ts.URL+"/prng-probe", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /prng-probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /prng-probe status=%d, want 405", resp.StatusCode)
	}

	resp, err = http.Get(ts.URL + "/prng-probe?seed=2.5")
	if err != nil {
		t.Fatalf("GET /prng-probe?seed=2.5: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET /prng-probe?seed=2.5 status=%d, want 400", resp.StatusCode)
	}
}
