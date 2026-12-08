# Architecture

```
                         ┌──────────────┐
                         │  cli/main.c  │  commands, interactive menu
                         └──────┬───────┘
        ┌───────────┬───────────┼────────────┬──────────────┬─────────────┐
        ▼           ▼           ▼            ▼              ▼             ▼
  modules/monitor  engine/walk  modules/hunt  modules/netwatch  modules/integrity  modules/quarantine
   (guard, USB,     (traversal)  (processes,   (TCP table +      (baseline/verify)  (reversible move,
    canary)             │         persistence,   process owner)                         restore)
        │               │         hosts, Defender)     │                │
        └──────┬────────┘               │              │                │
               ▼                        ▼              ▼                ▼
        core/queue.c  ──────►  engine/scanner.c ◄──────┴────────────────┘  (wd_scan_file / wd_scan_text)
        (bounded queue +              │   └── engine/hash.c  (SHA-256, blocklist)
         background workers)          ▼
                              report/report.c  (console + XML)
        core/util.c   console, UTF-8, throttle, priority, XML helpers
        core/config.c watchdogs.xml parser
```

## Data flow

1. **Producers** (`walk`, `monitor`, `hunt`) decide *which* file or object to inspect.
2. **Workers** (`queue.c`) pull paths from a bounded queue at background priority and call `wd_scan_file`.
3. The **scanner** builds a `WD_RESULT`: weighted reasons, a 0-100 score, SHA-256.
4. Modules may add context with `wd_result_add` (for example "impersonating svchost.exe") and call `wd_result_finalize`.
5. **Report** prints the finding and appends it to the XML report. HOSTILE starts at score 70, SUSPECT at `minScore`.

## Scoring

Reasons carry points; the sum is capped at 100. Files under Windows or Program Files receive a 15 point discount (never when the total is already 100). A hash match or the EICAR signature scores 100 immediately.

## Extending

* **Add a signature:** append a `SIG` entry (all non-NULL patterns must match, lowercase) in `src/engine/scanner.c`.
* **Add a blocklist hash:** one line in `config/hashlist.txt`.
* **Add a module:** new `include/watchdogs/<name>.h` and `src/modules/<name>.c`, register the command in `src/cli/main.c`. The Makefile picks up new `.c` files automatically.
