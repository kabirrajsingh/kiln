### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_5407a6e1d96e2a34bd81 → pnt_93f50e110dce7d415038**

Diff: `pnt_5407a6e1d96e2a34bd81` → `pnt_93f50e110dce7d415038` · Failure Point: `pnt_93f50e110dce7d415038` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_93f50e110dce7d415038
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 36 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 15 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 16 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 11 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512 (ERESTARTSYS)

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
