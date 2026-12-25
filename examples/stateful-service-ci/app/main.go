package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// inventorysvc is a realistic stateful HTTP + SQLite WAL microservice used to
// demonstrate kiln's build-once, fork-RAM-across-N-destructive-shards workflow.
//
// Seeding 50,000 rows + warming the in-memory LRU cache takes real CPU/disk work
// once during the `seed` stage. All 4 integration test shards fork directly from
// that live running Virtax Point, mutate/delete thousands of rows simultaneously
// with zero cross-shard interference, and never re-seed.
//
// When INJECT_SHARD2_BUG=1 is set and KILN_SHARD_INDEX=2, the service records a
// deterministic corrupted cache entry + dirty uncommitted order state so Proof 4
// demonstrates freezing and time-travel attaching to a live Failure Point.

type cacheEntry struct {
	SKU      string `json:"sku"`
	Stock    int    `json:"stock"`
	Price    int    `json:"price_cents"`
	Poisoned bool   `json:"poisoned,omitempty"`
}

type Server struct {
	db       *sql.DB
	mu       sync.RWMutex
	cache    map[string]cacheEntry
	poisoned bool
	dirtyNote string
	startedAt time.Time
}

func openDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	schema := `
CREATE TABLE IF NOT EXISTS items (
  sku TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  stock INTEGER NOT NULL,
  price_cents INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sku TEXT NOT NULL,
  qty INTEGER NOT NULL,
  shard TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func seedDB(db *sql.DB, rows int) error {
	start := time.Now()
	var existing int
	if err := db.QueryRow("SELECT COUNT(*) FROM items").Scan(&existing); err != nil {
		return err
	}
	if existing >= rows {
		log.Printf("seed: already has %d items", existing)
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT OR REPLACE INTO items(sku, category, stock, price_cents) VALUES (?, ?, ?, ?)")
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	cats := []string{"compute", "storage", "network", "security"}
	for i := 0; i < rows; i++ {
		sku := fmt.Sprintf("SKU-%06d", i)
		cat := cats[i%len(cats)]
		stock := 100 + (i % 500)
		price := 500 + (i%100)*25
		if _, err := stmt.Exec(sku, cat, stock, price); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	log.Printf("seed: inserted %d rows in %s", rows, time.Since(start))
	return nil
}

func (s *Server) warmCache(limit int) error {
	rows, err := s.db.Query("SELECT sku, stock, price_cents FROM items ORDER BY sku LIMIT ?", limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for rows.Next() {
		var e cacheEntry
		if err := rows.Scan(&e.SKU, &e.Stock, &e.Price); err != nil {
			return err
		}
		s.cache[e.SKU] = e
	}
	return rows.Err()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		var items, orders int
		_ = s.db.QueryRow("SELECT COUNT(*) FROM items").Scan(&items)
		_ = s.db.QueryRow("SELECT COUNT(*) FROM orders").Scan(&orders)
		s.mu.RLock()
		cacheSize := len(s.cache)
		poisoned := s.poisoned
		dirtyNote := s.dirtyNote
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"items":       items,
			"orders":      orders,
			"cache_size":  cacheSize,
			"poisoned":    poisoned,
			"dirty_note":  dirtyNote,
			"pid":         os.Getpid(),
			"uptime_ms":   time.Since(s.startedAt).Milliseconds(),
		})
	})

	mux.HandleFunc("GET /item", func(w http.ResponseWriter, r *http.Request) {
		sku := r.URL.Query().Get("sku")
		s.mu.RLock()
		if e, ok := s.cache[sku]; ok {
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, e)
			return
		}
		s.mu.RUnlock()
		var e cacheEntry
		err := s.db.QueryRow("SELECT sku, stock, price_cents FROM items WHERE sku = ?", sku).Scan(&e.SKU, &e.Stock, &e.Price)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "sku not found"})
			return
		}
		s.mu.Lock()
		s.cache[sku] = e
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, e)
	})

	mux.HandleFunc("POST /order", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SKU   string `json:"sku"`
			Qty   int    `json:"qty"`
			Shard string `json:"shard"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		tx, err := s.db.Begin()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		var stock, price int
		if err := tx.QueryRow("SELECT stock, price_cents FROM items WHERE sku = ?", req.SKU).Scan(&stock, &price); err != nil {
			_ = tx.Rollback()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "sku not found"})
			return
		}
		newStock := stock - req.Qty
		if newStock < 0 {
			_ = tx.Rollback()
			writeJSON(w, http.StatusConflict, map[string]string{"error": "insufficient stock"})
			return
		}
		if _, err := tx.Exec("UPDATE items SET stock = ? WHERE sku = ?", newStock, req.SKU); err != nil {
			_ = tx.Rollback()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if _, err := tx.Exec("INSERT INTO orders(sku, qty, shard, status, created_at) VALUES (?, ?, ?, 'confirmed', ?)",
			req.SKU, req.Qty, req.Shard, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := tx.Commit(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		s.cache[req.SKU] = cacheEntry{SKU: req.SKU, Stock: newStock, Price: price}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"sku": req.SKU, "new_stock": newStock, "shard": req.Shard})
	})

	deleteCategory := func(w http.ResponseWriter, r *http.Request) {
		cat := r.URL.Query().Get("name")
		res, err := s.db.Exec("DELETE FROM items WHERE category = ?", cat)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		affected, _ := res.RowsAffected()
		s.mu.Lock()
		s.cache = make(map[string]cacheEntry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": affected, "category": cat})
	}
	mux.HandleFunc("DELETE /category", deleteCategory)
	mux.HandleFunc("POST /category/delete", deleteCategory)

	mux.HandleFunc("POST /admin/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"checkpointed": true})
	})

	mux.HandleFunc("POST /debug/poison", func(w http.ResponseWriter, r *http.Request) {
		note := r.URL.Query().Get("note")
		if note == "" {
			note = "corrupted in-memory LRU cache: negative stock race in shard-2"
		}
		s.mu.Lock()
		s.poisoned = true
		s.dirtyNote = note
		s.cache["SKU-000042"] = cacheEntry{SKU: "SKU-000042", Stock: -999, Price: 0, Poisoned: true}
		s.mu.Unlock()
		_, _ = s.db.Exec("INSERT INTO orders(sku, qty, shard, status, created_at) VALUES ('SKU-000042', 9999, 'shard-2', 'CORRUPT_DIRTY_TX', ?)", time.Now().Unix())
		writeJSON(w, http.StatusOK, map[string]any{"poisoned": true, "note": note})
	})

	mux.HandleFunc("GET /integrity", func(w http.ResponseWriter, r *http.Request) {
		var result string
		if err := s.db.QueryRow("PRAGMA integrity_check;").Scan(&result); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"integrity": result})
	})

	return mux
}

func main() {
	mode := flag.String("mode", "serve", "seed | serve")
	dbPath := flag.String("db", "/workspace/data/inventory.db", "SQLite database path")
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	rows := flag.Int("rows", 50000, "Number of inventory rows to seed")
	warm := flag.Int("warm", 5000, "Number of SKU entries to warm in RAM cache")
	flag.Parse()

	db, err := openDB(*dbPath)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	if *mode == "seed" {
		if err := seedDB(db, *rows); err != nil {
			log.Fatalf("seed db: %v", err)
		}
		fmt.Printf("seeded %d rows into %s\n", *rows, *dbPath)
		return
	}

	if envRows := os.Getenv("SEED_ROWS"); envRows != "" {
		if n, err := strconv.Atoi(envRows); err == nil && n > 0 {
			*rows = n
		}
	}
	if err := seedDB(db, *rows); err != nil {
		log.Fatalf("seed db: %v", err)
	}
	s := &Server{
		db:        db,
		cache:     make(map[string]cacheEntry, *warm),
		startedAt: time.Now(),
	}
	if err := s.warmCache(*warm); err != nil {
		log.Fatalf("warm cache: %v", err)
	}
	log.Printf("inventorysvc listening on %s (pid=%d, warm_cache=%d)", *addr, os.Getpid(), len(s.cache))
	log.Fatal(http.ListenAndServe(*addr, s.routes()))
}
