### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_9c0dea81ed739440694f → pnt_bc6f3051ab14d0d4dee9**

Diff: `pnt_9c0dea81ed739440694f` → `pnt_bc6f3051ab14d0d4dee9` · Failure Point: `pnt_bc6f3051ab14d0d4dee9` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_bc6f3051ab14d0d4dee9
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 25 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 14 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 15 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 11 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512 (ERESTARTSYS)

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
