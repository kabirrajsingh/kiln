package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lib/pq"
)

const (
	defaultAddr        = "127.0.0.1:8081"
	defaultPGDSN       = "postgres://postgres:postgres@127.0.0.1:5432/kiln?sslmode=disable"
	defaultRedisAddr   = "127.0.0.1:6379"
	defaultPolicyFile  = "/workspace/app/version_policy.txt"
	defaultNonceFile   = "/run/kiln/shard_nonce"
	defaultSeedRows    = 100000
	defaultWarmKeys    = 10000
	maxBodyBytes       = 1 << 20 // 1 MiB
	maxRESPBulkBytes   = 64 << 20
	maxRESPArrayLen    = 1_000_000
	maxRESPDepth       = 8
	redisBatchSize     = 250
	defaultDialTimeout = 2 * time.Second
	defaultCmdTimeout  = 5 * time.Second
	poisonedSKU        = "SKU-000042"
)

var productCategories = []string{"compute", "storage", "network", "security"}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS accounts (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	balance_cents BIGINT NOT NULL,
	tier TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE SEQUENCE IF NOT EXISTS accounts_id_seq OWNED BY accounts.id;
ALTER TABLE accounts ALTER COLUMN id SET DEFAULT nextval('accounts_id_seq');

CREATE TABLE IF NOT EXISTS products (
	sku TEXT PRIMARY KEY,
	category TEXT NOT NULL,
	name TEXT NOT NULL,
	stock INTEGER NOT NULL,
	price_cents INTEGER NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
	id BIGSERIAL PRIMARY KEY,
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	sku TEXT NOT NULL,
	qty INTEGER NOT NULL,
	total_cents BIGINT NOT NULL,
	shard TEXT NOT NULL,
	status TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ledger_entries (
	id BIGSERIAL PRIMARY KEY,
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	order_id BIGINT REFERENCES orders(id) ON DELETE CASCADE,
	sku TEXT NOT NULL,
	entry_type TEXT NOT NULL,
	amount_cents BIGINT NOT NULL,
	note TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS service_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	poisoned BOOLEAN NOT NULL DEFAULT FALSE,
	poison_note TEXT NOT NULL DEFAULT '',
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO service_state (id, poisoned, poison_note)
VALUES (1, FALSE, '')
ON CONFLICT (id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_products_category ON products(category);
CREATE INDEX IF NOT EXISTS idx_ledger_sku ON ledger_entries(sku);
CREATE INDEX IF NOT EXISTS idx_ledger_order_id ON ledger_entries(order_id);
CREATE INDEX IF NOT EXISTS idx_orders_sku ON orders(sku);
`

// ---------------------------------------------------------------------------
// Minimal zero-dependency RESP2 TCP client for Valkey / Redis
// ---------------------------------------------------------------------------

type respKind byte

const (
	respSimpleString respKind = '+'
	respErrorKind    respKind = '-'
	respInteger      respKind = ':'
	respBulkString   respKind = '$'
	respArray        respKind = '*'
)

type respValue struct {
	kind   respKind
	str    string
	num    int64
	arr    []respValue
	isNull bool
}

type respError struct {
	msg string
}

func (e *respError) Error() string {
	return "resp error: " + e.msg
}

func encodeRESPCommand(args ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, arg := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(arg), arg)
	}
	return b.Bytes()
}

const maxRESPLineBytes = 64 << 10 // 64 KiB cap prevents unbounded line growth

func readRESPLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxRESPLineBytes {
			return "", fmt.Errorf("RESP line exceeds %d bytes", maxRESPLineBytes)
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
	if len(buf) < 2 || buf[len(buf)-2] != '\r' {
		return "", fmt.Errorf("invalid RESP line terminator")
	}
	return string(buf[:len(buf)-2]), nil
}

func readRESPValue(r *bufio.Reader, depth int) (respValue, error) {
	if depth > maxRESPDepth {
		return respValue{}, fmt.Errorf("RESP nesting depth exceeded")
	}
	line, err := readRESPLine(r)
	if err != nil {
		return respValue{}, err
	}
	if len(line) == 0 {
		return respValue{}, fmt.Errorf("empty RESP frame")
	}
	prefix := respKind(line[0])
	payload := line[1:]

	switch prefix {
	case respSimpleString:
		return respValue{kind: respSimpleString, str: payload}, nil
	case respErrorKind:
		return respValue{kind: respErrorKind, str: payload}, &respError{msg: payload}
	case respInteger:
		n, err := strconv.ParseInt(payload, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP integer %q: %w", payload, err)
		}
		return respValue{kind: respInteger, num: n}, nil
	case respBulkString:
		n, err := strconv.ParseInt(payload, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP bulk length %q: %w", payload, err)
		}
		if n == -1 {
			return respValue{kind: respBulkString, isNull: true}, nil
		}
		if n < -1 || n > maxRESPBulkBytes {
			return respValue{}, fmt.Errorf("RESP bulk length out of bounds: %d", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return respValue{}, err
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return respValue{}, fmt.Errorf("invalid RESP bulk string terminator")
		}
		return respValue{kind: respBulkString, str: string(buf[:n])}, nil
	case respArray:
		n, err := strconv.ParseInt(payload, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP array length %q: %w", payload, err)
		}
		if n == -1 {
			return respValue{kind: respArray, isNull: true}, nil
		}
		if n < -1 || n > maxRESPArrayLen {
			return respValue{}, fmt.Errorf("RESP array length out of bounds: %d", n)
		}
		elems := make([]respValue, n)
		for i := int64(0); i < n; i++ {
			v, err := readRESPValue(r, depth+1)
			if err != nil {
				return respValue{}, err
			}
			elems[i] = v
		}
		return respValue{kind: respArray, arr: elems}, nil
	default:
		return respValue{}, fmt.Errorf("unknown RESP type prefix %q", string(prefix))
	}
}

type respConn struct {
	net.Conn
	r *bufio.Reader
}

type respClient struct {
	addr        string
	dialTimeout time.Duration
	cmdTimeout  time.Duration
	pool        chan *respConn
	mu          sync.Mutex
	closed      bool
}

func newRESPClient(addr string, maxIdle int) *respClient {
	if maxIdle < 1 {
		maxIdle = 8
	}
	return &respClient{
		addr:        addr,
		dialTimeout: defaultDialTimeout,
		cmdTimeout:  defaultCmdTimeout,
		pool:        make(chan *respConn, maxIdle),
	}
}

func (c *respClient) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()

	for {
		select {
		case conn := <-c.pool:
			_ = conn.Close()
		default:
			return
		}
	}
}

func (c *respClient) acquire(ctx context.Context) (*respConn, bool, error) {
	select {
	case conn := <-c.pool:
		return conn, true, nil
	default:
	}
	dialer := &net.Dialer{Timeout: c.dialTimeout}
	nc, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, false, err
	}
	return &respConn{Conn: nc, r: bufio.NewReaderSize(nc, 16*1024)}, false, nil
}

func (c *respClient) release(conn *respConn) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		_ = conn.Close()
		return
	}
	select {
	case c.pool <- conn:
	default:
		_ = conn.Close()
	}
}

func (c *respClient) do(ctx context.Context, args ...string) (respValue, error) {
	wire := encodeRESPCommand(args...)
	for attempt := 0; attempt < 2; attempt++ {
		conn, reused, err := c.acquire(ctx)
		if err != nil {
			return respValue{}, err
		}

		deadline := time.Now().Add(c.cmdTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			if reused && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return respValue{}, err
		}

		if _, err := conn.Write(wire); err != nil {
			_ = conn.Close()
			if reused && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return respValue{}, err
		}

		val, err := readRESPValue(conn.r, 0)
		if err != nil {
			var re *respError
			if errors.As(err, &re) {
				// Server replied with an application-level error; connection is still healthy.
				c.release(conn)
				return val, err
			}
			_ = conn.Close()
			if reused && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return respValue{}, err
		}
		c.release(conn)
		return val, nil
	}
	return respValue{}, fmt.Errorf("redis command failed after retry")
}

func (c *respClient) Ping(ctx context.Context) (string, error) {
	val, err := c.do(ctx, "PING")
	if err != nil {
		return "", err
	}
	return val.str, nil
}

func (c *respClient) Set(ctx context.Context, key, value string) error {
	_, err := c.do(ctx, "SET", key, value)
	return err
}

func (c *respClient) MSet(ctx context.Context, kv []string) error {
	if len(kv) == 0 {
		return nil
	}
	if len(kv)%2 != 0 {
		return fmt.Errorf("MSET requires an even number of key/value arguments")
	}
	step := redisBatchSize * 2
	for i := 0; i < len(kv); i += step {
		end := i + step
		if end > len(kv) {
			end = len(kv)
		}
		args := make([]string, 0, 1+(end-i))
		args = append(args, "MSET")
		args = append(args, kv[i:end]...)
		if _, err := c.do(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

func (c *respClient) Get(ctx context.Context, key string) (string, bool, error) {
	val, err := c.do(ctx, "GET", key)
	if err != nil {
		return "", false, err
	}
	if val.isNull {
		return "", false, nil
	}
	return val.str, true, nil
}

func (c *respClient) Del(ctx context.Context, keys []string) (int64, error) {
	var deleted int64
	for i := 0; i < len(keys); i += redisBatchSize {
		end := i + redisBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		args := make([]string, 0, 1+(end-i))
		args = append(args, "DEL")
		args = append(args, keys[i:end]...)
		val, err := c.do(ctx, args...)
		if err != nil {
			return deleted, err
		}
		deleted += val.num
	}
	return deleted, nil
}

func (c *respClient) DBSize(ctx context.Context) (int64, error) {
	val, err := c.do(ctx, "DBSIZE")
	if err != nil {
		return 0, err
	}
	return val.num, nil
}

func (c *respClient) FlushDB(ctx context.Context) error {
	_, err := c.do(ctx, "FLUSHDB")
	return err
}

// ---------------------------------------------------------------------------
// Server domain logic & HTTP handlers
// ---------------------------------------------------------------------------

type server struct {
	db          *sql.DB
	redis       *respClient
	policyFile  string
	nonceFile   string
	startedAt   time.Time
	pid         int
	seedMu      sync.Mutex
	schemaMu    sync.Mutex
	schemaReady bool
}

type seedCounts struct {
	accounts int
	products int
	ledger   int
}

func computeSeedCounts(rows int) seedCounts {
	if rows <= 0 {
		rows = defaultSeedRows
	}
	if rows < 40 {
		rows = 40
	}
	accounts := rows / 10
	products := rows / 10
	if accounts < 4 {
		accounts = 4
	}
	if products < 4 {
		products = 4
	}
	ledger := rows - accounts - products
	if ledger < 0 {
		ledger = 0
	}
	return seedCounts{accounts: accounts, products: products, ledger: ledger}
}

type flakyOutcome struct {
	OK       bool   `json:"ok"`
	Status   string `json:"status,omitempty"`
	Error    string `json:"error,omitempty"`
	Nonce    string `json:"nonce"`
	HashByte int    `json:"hash_byte"`
	Bucket   int    `json:"bucket"`
}

// evaluateFlaky deterministically derives pass/fail from SHA-256(nonce)[0] % 8 < 3
// (exact 37.5% failure probability) and runs a real two-goroutine synchronized
// stale-cache balance check window without introducing any Go memory data race.
func evaluateFlaky(nonce string) flakyOutcome {
	sum := sha256.Sum256([]byte(nonce))
	b := sum[0]
	bucket := int(b % 8)
	shouldFail := bucket < 3

	const initialBalance int64 = 10000
	const orderDebit int64 = 1550
	expectedAfterDebit := initialBalance - orderDebit

	debitCommitted := make(chan struct{})
	cachePublished := make(chan struct{})
	var cachedBalance int64
	var mu sync.Mutex
	cachedBalance = initialBalance

	var wg sync.WaitGroup
	wg.Add(2)

	// Writer goroutine commits the debit and publishes the cache update.
	go func() {
		defer wg.Done()
		if shouldFail {
			// Simulate cache lag: allow reader to observe stale balance before publishing.
			close(debitCommitted)
			<-cachePublished
			mu.Lock()
			cachedBalance = expectedAfterDebit
			mu.Unlock()
			return
		}
		mu.Lock()
		cachedBalance = expectedAfterDebit
		mu.Unlock()
		close(debitCommitted)
		close(cachePublished)
	}()

	// Reader goroutine validates the cached balance after debit commit.
	var observedBalance int64
	go func() {
		defer wg.Done()
		<-debitCommitted
		mu.Lock()
		observedBalance = cachedBalance
		mu.Unlock()
		if shouldFail {
			close(cachePublished)
		}
	}()

	wg.Wait()

	if observedBalance != expectedAfterDebit {
		return flakyOutcome{
			OK:       false,
			Error:    "stale_valkey_balance_race",
			Nonce:    nonce,
			HashByte: int(b),
			Bucket:   bucket,
		}
	}
	return flakyOutcome{
		OK:       true,
		Status:   "pass",
		Nonce:    nonce,
		HashByte: int(b),
		Bucket:   bucket,
	}
}

type productCacheDoc struct {
	SKU        string `json:"sku"`
	Category   string `json:"category"`
	Name       string `json:"name"`
	Stock      int    `json:"stock"`
	PriceCents int    `json:"price_cents"`
	Poisoned   bool   `json:"poisoned,omitempty"`
}

func (s *server) readVersionPolicy() string {
	data, err := os.ReadFile(s.policyFile)
	if err != nil {
		return "v1-ok"
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "v1-ok"
	}
	return v
}

func (s *server) readShardNonce(queryNonce string) string {
	if n := strings.TrimSpace(queryNonce); n != "" {
		return n
	}
	data, err := os.ReadFile(s.nonceFile)
	if err == nil {
		if n := strings.TrimSpace(string(data)); n != "" {
			return n
		}
	}
	return "missing"
}

func (s *server) ensureSchema(ctx context.Context) error {
	s.schemaMu.Lock()
	defer s.schemaMu.Unlock()
	if s.schemaReady {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, schemaSQL); err != nil {
		return err
	}
	s.schemaReady = true
	return nil
}

func (s *server) resetSchemaFlag() {
	s.schemaMu.Lock()
	s.schemaReady = false
	s.schemaMu.Unlock()
}

func isUndefinedTableErr(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && string(pqErr.Code) == "42P01"
}

type dbStats struct {
	accounts      int64
	products      int64
	ledgerEntries int64
	orders        int64
	poisoned      bool
	poisonNote    string
}

func (s *server) queryStats(ctx context.Context) (dbStats, error) {
	if err := s.ensureSchema(ctx); err != nil {
		return dbStats{}, err
	}
	var st dbStats
	query := `
		SELECT
			(SELECT COUNT(*) FROM accounts),
			(SELECT COUNT(*) FROM products),
			(SELECT COUNT(*) FROM ledger_entries),
			(SELECT COUNT(*) FROM orders),
			COALESCE((SELECT poisoned FROM service_state WHERE id = 1), FALSE),
			COALESCE((SELECT poison_note FROM service_state WHERE id = 1), '')
	`
	err := s.db.QueryRowContext(ctx, query).Scan(
		&st.accounts,
		&st.products,
		&st.ledgerEntries,
		&st.orders,
		&st.poisoned,
		&st.poisonNote,
	)
	if isUndefinedTableErr(err) {
		s.resetSchemaFlag()
		if err2 := s.ensureSchema(ctx); err2 != nil {
			return dbStats{}, err2
		}
		err = s.db.QueryRowContext(ctx, query).Scan(
			&st.accounts,
			&st.products,
			&st.ledgerEntries,
			&st.orders,
			&st.poisoned,
			&st.poisonNote,
		)
	}
	return st, err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeMethodError(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
		"ok":    false,
		"error": "method not allowed",
	})
}

func (s *server) warmProductsFromDB(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT sku, category, name, stock, price_cents
		FROM products
		ORDER BY sku
		LIMIT $1
	`, limit)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	kv := make([]string, 0, limit*2)
	count := 0
	for rows.Next() {
		var p productCacheDoc
		if err := rows.Scan(&p.SKU, &p.Category, &p.Name, &p.Stock, &p.PriceCents); err != nil {
			return count, err
		}
		raw, err := json.Marshal(p)
		if err != nil {
			return count, err
		}
		kv = append(kv, "product:"+p.SKU, string(raw))
		count++
	}
	if err := rows.Err(); err != nil {
		return count, err
	}
	if err := s.redis.MSet(ctx, kv); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodError(w, http.MethodGet)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	st, pgErr := s.queryStats(ctx)
	if pgErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("postgres unavailable: %v", pgErr),
		})
		return
	}

	redisKeys, redisErr := s.redis.DBSize(ctx)
	if redisErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("valkey unavailable: %v", redisErr),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"accounts":       st.accounts,
		"products":       st.products,
		"ledger_entries": st.ledgerEntries,
		"orders":         st.orders,
		"redis_keys":     redisKeys,
		"pid":            s.pid,
		"uptime_ms":      time.Since(s.startedAt).Milliseconds(),
		"poisoned":       st.poisoned,
		"version":        s.readVersionPolicy(),
	})
}

func (s *server) handleSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodError(w, http.MethodPost)
		return
	}
	start := time.Now()
	q := r.URL.Query()

	rowsParam := defaultSeedRows
	if raw := strings.TrimSpace(q.Get("rows")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 500000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid rows parameter (want 1..500000)"})
			return
		}
		rowsParam = n
	}

	warmParam := defaultWarmKeys
	if raw := strings.TrimSpace(q.Get("warm")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 100000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid warm parameter (want 0..100000)"})
			return
		}
		warmParam = n
	}

	reset := q.Get("reset") == "1" || strings.EqualFold(q.Get("reset"), "true")
	counts := computeSeedCounts(rowsParam)
	if warmParam > counts.products {
		warmParam = counts.products
	}

	s.seedMu.Lock()
	defer s.seedMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	if err := s.ensureSchema(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	st, err := s.queryStats(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if !reset && st.accounts >= int64(counts.accounts) && st.products >= int64(counts.products) {
		redisKeys, err := s.redis.DBSize(ctx)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey dbsize: %v", err)})
			return
		}
		warmed := 0
		if redisKeys < int64(warmParam) {
			warmed, err = s.warmProductsFromDB(ctx, warmParam)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey warm: %v", err)})
				return
			}
			redisKeys, err = s.redis.DBSize(ctx)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey dbsize: %v", err)})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"skipped":        true,
			"accounts":       st.accounts,
			"products":       st.products,
			"ledger_entries": st.ledgerEntries,
			"orders":         st.orders,
			"redis_keys":     redisKeys,
			"warmed":         warmed,
			"elapsed_ms":     time.Since(start).Milliseconds(),
		})
		return
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if reset || st.accounts > 0 || st.products > 0 || st.ledgerEntries > 0 || st.orders > 0 {
		if _, err := tx.ExecContext(ctx, `TRUNCATE TABLE ledger_entries, orders, products, accounts RESTART IDENTITY CASCADE`); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("truncate: %v", err)})
			return
		}
		if err := s.redis.FlushDB(ctx); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey flushdb: %v", err)})
			return
		}
	}

	// Bulk COPY accounts
	acctStmt, err := tx.PrepareContext(ctx, pq.CopyIn("accounts", "id", "name", "balance_cents", "tier"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy accounts prepare: %v", err)})
		return
	}
	tiers := []string{"starter", "growth", "enterprise", "internal"}
	for i := 1; i <= counts.accounts; i++ {
		if _, err := acctStmt.Exec(i, fmt.Sprintf("account-%06d", i), int64(100_000_000), tiers[i%len(tiers)]); err != nil {
			_ = acctStmt.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy accounts row %d: %v", i, err)})
			return
		}
	}
	if _, err := acctStmt.Exec(); err != nil {
		_ = acctStmt.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy accounts flush: %v", err)})
		return
	}
	if err := acctStmt.Close(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy accounts close: %v", err)})
		return
	}
	if _, err := tx.ExecContext(ctx, `SELECT setval('accounts_id_seq', COALESCE((SELECT MAX(id) FROM accounts), 1))`); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("setval accounts_id_seq: %v", err)})
		return
	}

	// Bulk COPY products and collect the first warmParam entries for Valkey.
	prodStmt, err := tx.PrepareContext(ctx, pq.CopyIn("products", "sku", "category", "name", "stock", "price_cents"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy products prepare: %v", err)})
		return
	}
	warmKV := make([]string, 0, warmParam*2)
	for i := 0; i < counts.products; i++ {
		sku := fmt.Sprintf("SKU-%06d", i)
		cat := productCategories[i%len(productCategories)]
		name := fmt.Sprintf("%s-item-%06d", cat, i)
		stock := 1000 + (i % 500)
		price := 500 + (i%100)*25
		if _, err := prodStmt.Exec(sku, cat, name, stock, price); err != nil {
			_ = prodStmt.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy products row %d: %v", i, err)})
			return
		}
		if i < warmParam {
			raw, err := json.Marshal(productCacheDoc{
				SKU:        sku,
				Category:   cat,
				Name:       name,
				Stock:      stock,
				PriceCents: price,
			})
			if err != nil {
				_ = prodStmt.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("marshal product %s: %v", sku, err)})
				return
			}
			warmKV = append(warmKV, "product:"+sku, string(raw))
		}
	}
	if _, err := prodStmt.Exec(); err != nil {
		_ = prodStmt.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy products flush: %v", err)})
		return
	}
	if err := prodStmt.Close(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy products close: %v", err)})
		return
	}

	// Bulk COPY ledger_entries linked to valid accounts and product SKUs.
	ledgerStmt, err := tx.PrepareContext(ctx, pq.CopyIn("ledger_entries", "account_id", "sku", "entry_type", "amount_cents", "note"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy ledger prepare: %v", err)})
		return
	}
	for i := 0; i < counts.ledger; i++ {
		acctID := (i % counts.accounts) + 1
		sku := fmt.Sprintf("SKU-%06d", i%counts.products)
		amt := int64(1000 + (i % 500))
		if _, err := ledgerStmt.Exec(acctID, sku, "seed_credit", amt, "initial seed credit"); err != nil {
			_ = ledgerStmt.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy ledger row %d: %v", i, err)})
			return
		}
	}
	if _, err := ledgerStmt.Exec(); err != nil {
		_ = ledgerStmt.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy ledger flush: %v", err)})
		return
	}
	if err := ledgerStmt.Close(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("copy ledger close: %v", err)})
		return
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO service_state (id, poisoned, poison_note, updated_at)
		VALUES (1, FALSE, '', NOW())
		ON CONFLICT (id) DO UPDATE
		SET poisoned = FALSE, poison_note = '', updated_at = NOW()
	`); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("reset service_state: %v", err)})
		return
	}

	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("commit seed: %v", err)})
		return
	}
	committed = true

	if err := s.redis.MSet(ctx, warmKV); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey mset warm: %v", err)})
		return
	}
	redisKeys, err := s.redis.DBSize(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("valkey dbsize: %v", err)})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"skipped":        false,
		"accounts":       counts.accounts,
		"products":       counts.products,
		"ledger_entries": counts.ledger,
		"orders":         0,
		"redis_keys":     redisKeys,
		"warmed":         len(warmKV) / 2,
		"elapsed_ms":     time.Since(start).Milliseconds(),
	})
}

type orderRequest struct {
	SKU       string `json:"sku"`
	AccountID int    `json:"account_id"`
	Qty       int    `json:"qty"`
	Shard     string `json:"shard"`
}

func (s *server) handleOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodError(w, http.MethodPost)
		return
	}
	var req orderRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)})
		return
	}
	req.SKU = strings.TrimSpace(req.SKU)
	if req.SKU == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "sku is required"})
		return
	}
	if req.AccountID == 0 {
		req.AccountID = 1
	}
	if req.AccountID < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "account_id must be positive"})
		return
	}
	if req.Qty == 0 {
		req.Qty = 1
	}
	if req.Qty < 0 || req.Qty > 10000 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "qty must be between 1 and 10000"})
		return
	}
	req.Shard = strings.TrimSpace(req.Shard)
	if req.Shard == "" {
		req.Shard = "default"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := s.ensureSchema(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var category, name string
	var priceCents, stock int
	err = tx.QueryRowContext(ctx, `
		SELECT category, name, price_cents, stock
		FROM products
		WHERE sku = $1
		FOR UPDATE
	`, req.SKU).Scan(&category, &name, &priceCents, &stock)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "product not found", "sku": req.SKU})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if stock < req.Qty {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "insufficient stock", "sku": req.SKU, "stock": stock})
		return
	}

	totalCents := int64(priceCents) * int64(req.Qty)
	var newStock int
	if err := tx.QueryRowContext(ctx, `
		UPDATE products
		SET stock = stock - $1
		WHERE sku = $2
		RETURNING stock
	`, req.Qty, req.SKU).Scan(&newStock); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	var balanceCents int64
	err = tx.QueryRowContext(ctx, `
		SELECT balance_cents
		FROM accounts
		WHERE id = $1
		FOR UPDATE
	`, req.AccountID).Scan(&balanceCents)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account not found", "account_id": req.AccountID})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if balanceCents < totalCents {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "insufficient balance", "account_id": req.AccountID})
		return
	}
	var newBalance int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE accounts
		SET balance_cents = balance_cents - $1
		WHERE id = $2
		RETURNING balance_cents
	`, totalCents, req.AccountID).Scan(&newBalance); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	var orderID int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO orders (account_id, sku, qty, total_cents, shard, status)
		VALUES ($1, $2, $3, $4, $5, 'confirmed')
		RETURNING id
	`, req.AccountID, req.SKU, req.Qty, totalCents, req.Shard).Scan(&orderID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ledger_entries (account_id, order_id, sku, entry_type, amount_cents, note)
		VALUES ($1, $2, $3, 'order_debit', $4, $5)
	`, req.AccountID, orderID, req.SKU, -totalCents, fmt.Sprintf("order %d shard=%s", orderID, req.Shard)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed = true

	orderDoc := map[string]any{
		"order_id":    orderID,
		"sku":         req.SKU,
		"account_id":  req.AccountID,
		"qty":         req.Qty,
		"total_cents": totalCents,
		"new_stock":   newStock,
		"new_balance": newBalance,
		"shard":       req.Shard,
		"ts":          time.Now().UTC().Format(time.RFC3339Nano),
	}
	orderJSON, _ := json.Marshal(orderDoc)
	prodJSON, _ := json.Marshal(productCacheDoc{
		SKU:        req.SKU,
		Category:   category,
		Name:       name,
		Stock:      newStock,
		PriceCents: priceCents,
	})
	if err := s.redis.MSet(ctx, []string{
		"order:last:" + req.Shard, string(orderJSON),
		"product:" + req.SKU, string(prodJSON),
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("order committed but valkey cache update failed: %v", err),
		})
		return
	}

	orderDoc["ok"] = true
	writeJSON(w, http.StatusOK, orderDoc)
}

func (s *server) handleCategoryDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeMethodError(w, "POST, DELETE")
		return
	}
	start := time.Now()
	category := strings.TrimSpace(r.URL.Query().Get("name"))
	if category == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name query parameter is required"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if err := s.ensureSchema(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	rows, err := tx.QueryContext(ctx, `
		DELETE FROM products
		WHERE category = $1
		RETURNING sku
	`, category)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	deletedSKUs := make([]string, 0, 256)
	for rows.Next() {
		var sku string
		if err := rows.Scan(&sku); err != nil {
			_ = rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		deletedSKUs = append(deletedSKUs, sku)
	}
	if err := rows.Close(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	var deletedLedger int64
	if len(deletedSKUs) > 0 {
		// Remove dependent seed ledger rows scoped to deleted SKUs while preserving
		// historical order debit ledger entries (order_id IS NOT NULL).
		res, err := tx.ExecContext(ctx, `
			DELETE FROM ledger_entries
			WHERE order_id IS NULL AND sku = ANY($1)
		`, pq.Array(deletedSKUs))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		deletedLedger, _ = res.RowsAffected()
	}

	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed = true

	var deletedRedisKeys int64
	if len(deletedSKUs) > 0 {
		keys := make([]string, len(deletedSKUs))
		for i, sku := range deletedSKUs {
			keys[i] = "product:" + sku
		}
		deletedRedisKeys, err = s.redis.Del(ctx, keys)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("postgres deleted category but valkey del failed: %v", err),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"category":               category,
		"deleted_products":       len(deletedSKUs),
		"deleted_ledger_entries": deletedLedger,
		"deleted_redis_keys":     deletedRedisKeys,
		"elapsed_ms":             time.Since(start).Milliseconds(),
	})
}

func (s *server) handleDebugPoison(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodError(w, http.MethodPost)
		return
	}
	note := strings.TrimSpace(r.URL.Query().Get("note"))
	if note == "" {
		note = "manual_poison"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := s.ensureSchema(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO service_state (id, poisoned, poison_note, updated_at)
		VALUES (1, TRUE, $1, NOW())
		ON CONFLICT (id) DO UPDATE
		SET poisoned = TRUE, poison_note = EXCLUDED.poison_note, updated_at = NOW()
	`, note); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	res, err := tx.ExecContext(ctx, `UPDATE products SET stock = -999 WHERE sku = $1`, poisonedSKU)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	affected, _ := res.RowsAffected()

	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	committed = true

	poisonState, _ := json.Marshal(map[string]any{
		"poisoned": true,
		"note":     note,
		"sku":      poisonedSKU,
		"stock":    -999,
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
	})
	poisonProd, _ := json.Marshal(productCacheDoc{
		SKU:      poisonedSKU,
		Category: "network",
		Name:     "network-item-000042",
		Stock:    -999,
		Poisoned: true,
	})
	if err := s.redis.MSet(ctx, []string{
		"poisoned:state", string(poisonState),
		"product:" + poisonedSKU, string(poisonProd),
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("postgres poisoned but valkey write failed: %v", err),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"poisoned":          true,
		"note":              note,
		"sku":               poisonedSKU,
		"stock":             -999,
		"products_affected": affected,
	})
}

func (s *server) handleFlaky(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodError(w, http.MethodGet)
		return
	}
	nonce := s.readShardNonce(r.URL.Query().Get("nonce"))
	out := evaluateFlaky(nonce)
	if !out.OK {
		writeJSON(w, http.StatusInternalServerError, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) handleIntegrity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodError(w, http.MethodGet)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	issues := make([]string, 0)
	pgAlive := false
	valkeyAlive := false

	st, err := s.queryStats(ctx)
	var negativeStock, orderDebits, orphanOrders, orphanAccounts int64
	if err != nil {
		issues = append(issues, fmt.Sprintf("postgres_error: %v", err))
	} else {
		pgAlive = true
		err = s.db.QueryRowContext(ctx, `
			SELECT
				(SELECT COUNT(*) FROM products WHERE stock < 0),
				(SELECT COUNT(*) FROM ledger_entries WHERE entry_type = 'order_debit'),
				(SELECT COUNT(*) FROM ledger_entries l LEFT JOIN orders o ON o.id = l.order_id WHERE l.order_id IS NOT NULL AND o.id IS NULL),
				(SELECT COUNT(*) FROM ledger_entries l LEFT JOIN accounts a ON a.id = l.account_id WHERE a.id IS NULL)
		`).Scan(&negativeStock, &orderDebits, &orphanOrders, &orphanAccounts)
		if err != nil {
			pgAlive = false
			issues = append(issues, fmt.Sprintf("postgres_integrity_query_error: %v", err))
		} else {
			if st.poisoned {
				issues = append(issues, fmt.Sprintf("service_state_poisoned: %s", st.poisonNote))
			}
			if negativeStock > 0 {
				issues = append(issues, fmt.Sprintf("negative_stock_products=%d", negativeStock))
			}
			if orderDebits != st.orders {
				issues = append(issues, fmt.Sprintf("order_debit_mismatch orders=%d debits=%d", st.orders, orderDebits))
			}
			if orphanOrders > 0 {
				issues = append(issues, fmt.Sprintf("orphan_order_ledger_entries=%d", orphanOrders))
			}
			if orphanAccounts > 0 {
				issues = append(issues, fmt.Sprintf("orphan_account_ledger_entries=%d", orphanAccounts))
			}
		}
	}

	var redisKeys int64
	pong, pingErr := s.redis.Ping(ctx)
	if pingErr != nil || strings.ToUpper(pong) != "PONG" {
		if pingErr != nil {
			issues = append(issues, fmt.Sprintf("valkey_ping_error: %v", pingErr))
		} else {
			issues = append(issues, fmt.Sprintf("valkey_unexpected_ping: %q", pong))
		}
	} else {
		valkeyAlive = true
		redisKeys, err = s.redis.DBSize(ctx)
		if err != nil {
			valkeyAlive = false
			issues = append(issues, fmt.Sprintf("valkey_dbsize_error: %v", err))
		}
	}

	ok := len(issues) == 0
	integrity := "ok"
	status := http.StatusOK
	if !ok {
		integrity = "corrupted"
		if !pgAlive || !valkeyAlive {
			status = http.StatusServiceUnavailable
		} else {
			status = http.StatusInternalServerError
		}
	}

	resp := map[string]any{
		"ok":              ok,
		"integrity":       integrity,
		"pg_alive":        pgAlive,
		"valkey_alive":    valkeyAlive,
		"accounts":        st.accounts,
		"products":        st.products,
		"ledger_entries":  st.ledgerEntries,
		"orders":          st.orders,
		"order_debits":    orderDebits,
		"negative_stock":  negativeStock,
		"orphan_orders":   orphanOrders,
		"orphan_accounts": orphanAccounts,
		"redis_keys":      redisKeys,
		"poisoned":        st.poisoned,
		"poison_note":     st.poisonNote,
	}
	if len(issues) > 0 {
		resp["issues"] = issues
	}
	writeJSON(w, status, resp)
}

func (s *server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodError(w, http.MethodGet)
		return
	}
	ver := s.readVersionPolicy()
	if strings.Contains(ver, "REGRESSION") {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":      false,
			"version": ver,
			"error":   "version policy regression detected",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": ver,
	})
}

func (s *server) readKilnStateFile(name string) string {
	candidates := []string{
		"/run/kiln/" + name,
		"/workspace/.kiln/" + name,
	}
	if name == "shard_nonce" && s.nonceFile != "" {
		candidates = append([]string{s.nonceFile}, candidates...)
	}
	for _, p := range candidates {
		if data, err := os.ReadFile(p); err == nil {
			if v := strings.TrimSpace(string(data)); v != "" {
				return v
			}
		}
	}
	return ""
}

func writeKilnStateFile(name, content string) string {
	for _, dir := range []string{"/run/kiln", "/workspace/.kiln"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			continue
		}
		dst := dir + "/" + name
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			continue
		}
		if err := os.Rename(tmp, dst); err == nil {
			return dst
		}
		_ = os.Remove(tmp)
	}
	return ""
}

func parseOptionalSeed(raw string) (float64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < -1.0 || v > 1.0 {
		return 0, false, fmt.Errorf("invalid seed %q: must be a finite float in [-1.0, 1.0]", raw)
	}
	return v, true, nil
}

func readUrandomHex(n int) string {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, n)
	if _, err := io.ReadFull(f, buf); err != nil {
		return ""
	}
	return hex.EncodeToString(buf)
}

func (s *server) handlePRNGWarm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodError(w, http.MethodPost)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// Keep exactly one live idle PG16 backend in the pool so an un-reseeded fork
	// demonstrably inherits the same pre-fork backend and pg_global_prng_state.
	s.db.SetMaxIdleConns(0)
	s.db.SetMaxIdleConns(1)

	var pgPID int
	var warmRand float64
	if err := s.db.QueryRowContext(ctx, "SELECT pg_backend_pid(), random()").Scan(&pgPID, &warmRand); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	wrotePath := writeKilnStateFile("pre_fork_pg_pid", strconv.Itoa(pgPID)+"\n")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"pg_backend_pid": pgPID,
		"warm_random":    warmRand,
		"pid_file":       wrotePath,
	})
}

func (s *server) handlePRNGProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodError(w, http.MethodGet)
		return
	}
	seedVal, hasSeed, err := parseOptionalSeed(r.URL.Query().Get("seed"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var (
		pgPID    int
		r1       float64
		r2       float64
		r3       float64
		pgUUID   string
		lastErr  error
		attempts int
	)
	for attempt := 0; attempt < 3; attempt++ {
		attempts = attempt + 1
		conn, cerr := s.db.Conn(ctx)
		if cerr != nil {
			lastErr = cerr
			s.db.SetMaxIdleConns(0)
			s.db.SetMaxIdleConns(1)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if hasSeed {
			_, cerr = conn.ExecContext(ctx, "SELECT setseed($1)", seedVal)
		}
		if cerr == nil {
			cerr = conn.QueryRowContext(ctx, "SELECT pg_backend_pid(), random(), random(), random(), gen_random_uuid()::text").Scan(&pgPID, &r1, &r2, &r3, &pgUUID)
		}
		_ = conn.Close()
		if cerr == nil {
			lastErr = nil
			break
		}
		lastErr = cerr
		// Evict stale/terminated idle connection cleanly before retrying.
		s.db.SetMaxIdleConns(0)
		s.db.SetMaxIdleConns(1)
		time.Sleep(50 * time.Millisecond)
	}
	if lastErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "attempts": attempts, "error": lastErr.Error()})
		return
	}

	cryptoBuf := make([]byte, 16)
	appCryptoHex := ""
	if _, rerr := rand.Read(cryptoBuf); rerr == nil {
		appCryptoHex = hex.EncodeToString(cryptoBuf)
	}
	preForkPID := 0
	if rawPID := s.readKilnStateFile("pre_fork_pg_pid"); rawPID != "" {
		if n, perr := strconv.Atoi(rawPID); perr == nil {
			preForkPID = n
		}
	}

	resp := map[string]any{
		"ok":              true,
		"pg_backend_pid":  pgPID,
		"pre_fork_pg_pid": preForkPID,
		"attempts":        attempts,
		"seed_applied":    hasSeed,
		"pg_random":       []float64{r1, r2, r3},
		"pg_uuid":         pgUUID,
		"urandom_hex":     readUrandomHex(16),
		"app_crypto_hex":  appCryptoHex,
		"shard_nonce":     s.readKilnStateFile("shard_nonce"),
		"fork_generation": s.readKilnStateFile("fork_generation"),
	}
	if rawReseed := s.readKilnStateFile("post_fork_reseed.json"); rawReseed != "" && json.Valid([]byte(rawReseed)) {
		resp["post_fork_reseed"] = json.RawMessage(rawReseed)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/seed", s.handleSeed)
	mux.HandleFunc("/order", s.handleOrder)
	mux.HandleFunc("/category/delete", s.handleCategoryDelete)
	mux.HandleFunc("/debug/poison", s.handleDebugPoison)
	mux.HandleFunc("/flaky", s.handleFlaky)
	mux.HandleFunc("/integrity", s.handleIntegrity)
	mux.HandleFunc("/version", s.handleVersion)
	mux.HandleFunc("/prng-warm", s.handlePRNGWarm)
	mux.HandleFunc("/prng-probe", s.handlePRNGProbe)
	return mux
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOrDefault("ORDERSVC_ADDR", defaultAddr), "HTTP listen address")
	pgDSN := flag.String("pg", envOrDefault("ORDERSVC_PG_DSN", defaultPGDSN), "PostgreSQL DSN")
	redisAddr := flag.String("redis", envOrDefault("ORDERSVC_REDIS_ADDR", defaultRedisAddr), "Valkey/Redis TCP address")
	policyFile := flag.String("policy", envOrDefault("ORDERSVC_VERSION_POLICY", defaultPolicyFile), "Path to version policy file")
	nonceFile := flag.String("nonce-file", envOrDefault("ORDERSVC_NONCE_FILE", defaultNonceFile), "Path to shard nonce file")
	flag.Parse()

	db, err := sql.Open("postgres", *pgDSN)
	if err != nil {
		log.Fatalf("open postgres: %v", err)
	}
	defer db.Close()

	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(15 * time.Minute)

	rc := newRESPClient(*redisAddr, 8)
	defer rc.Close()

	srv := &server{
		db:         db,
		redis:      rc,
		policyFile: *policyFile,
		nonceFile:  *nonceFile,
		startedAt:  time.Now(),
		pid:        os.Getpid(),
	}

	initCtx, initCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := srv.ensureSchema(initCtx); err != nil {
		log.Printf("warning: initial schema setup deferred: %v", err)
	}
	initCancel()

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("ordersvc listening on %s (pid=%d, redis=%s)", *addr, srv.pid, *redisAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("received %s, shutting down", sig)
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
	}
}
