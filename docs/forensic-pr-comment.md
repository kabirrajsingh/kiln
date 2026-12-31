### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_1d5ccd93b026adb8d5f7 → pnt_494e47ed45fbfa6a6e28**

Diff: `pnt_1d5ccd93b026adb8d5f7` → `pnt_494e47ed45fbfa6a6e28` · Failure Point: `pnt_494e47ed45fbfa6a6e28` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_494e47ed45fbfa6a6e28
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 35 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 16 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 17 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 11 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512 (ERESTARTSYS)

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
