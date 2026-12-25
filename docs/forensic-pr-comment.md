### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_8673571e3483713e44a1 → pnt_865e1e154e4b6e72bffc**

Diff: `pnt_8673571e3483713e44a1` → `pnt_865e1e154e4b6e72bffc` · Failure Point: `pnt_865e1e154e4b6e72bffc` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_865e1e154e4b6e72bffc
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 38 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 15 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 16 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 10 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
