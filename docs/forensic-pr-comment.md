### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_95541a74fb83d034a9a2 → pnt_348ae4d2486d67432bb6**

Diff: `pnt_95541a74fb83d034a9a2` → `pnt_348ae4d2486d67432bb6` · Failure Point: `pnt_348ae4d2486d67432bb6` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_348ae4d2486d67432bb6
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 28 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 15 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 16 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 11 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512 (ERESTARTSYS)

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
