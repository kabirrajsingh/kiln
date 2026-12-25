### kiln Forensic Report — FROZEN · FAILURE POINT

**kiln Forensic Diff: pnt_ad8b61cbdcd0407f5f4f → pnt_7419e932e48dfdb9fb7c**

Diff: `pnt_ad8b61cbdcd0407f5f4f` → `pnt_7419e932e48dfdb9fb7c` · Failure Point: `pnt_7419e932e48dfdb9fb7c` · Kernel: `6.18.66`

Attach to the immutable failure point:

```bash
kiln attach <run-id> --shard <N>  # point pnt_7419e932e48dfdb9fb7c
```

| Metric | Value |
| :--- | :--- |
| File changes | 1 total (1 added, 0 modified, 0 removed) |
| eBPF status | active (progs: 2, 3, 4 · 27 events · 0 dropped) |
| Blocked connects | 1 |
| Fatal signals | 2 |

**Top anomalies:**

- seq 15 · KILL · sh (pid 81) received SIGABRT targeting —
- seq 16 · SIGNAL · sh (pid 81) received SIGABRT targeting —
- seq 12 · CONNECT_RESULT · wget (pid 78) → 1.1.1.1:80 returned -512 (ERESTARTSYS)

> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.
