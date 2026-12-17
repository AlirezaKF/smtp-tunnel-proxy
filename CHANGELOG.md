# Changelog

All notable changes in this fork are documented here. Application and installer versions are separate. Historical entries summarize the corresponding changes, not a claim that each older version remains supported.

## 1.3.3 — 2026-12-16

### Application
- Reverse FC1 fair frame scheduler: 16 KiB DATA quanta, bounded admission, per-channel ordering, round-robin service, bounded control burst and cancellation/close handling.
- Optional per-reverse-socket TCP_NOTSENT_LOWAT (default 256 KiB) and congestion-control selection (default system); no global TCP setting changes.
- Experimental load-aware placement available but disabled by default after mixed-load regressions.
- Full TLS/auth connection accounting, cleanup of canceled channel reservations and concise TCP interval/scheduler metrics with verbose logging off.
- Normal-mode and negotiated FC1 wire compatibility preserved.

### Release preparation
- Installer 1.4.2: opt-in reverse throughput profile 4–8 adaptive sessions (fixed fallback 8); existing explicit settings and normal defaults retained. Port preflight supports both address families; reverse-dial install skips unnecessary inbound tunnel firewall opening.
- Reorganized English/Persian documentation; IPv4 and IPv6 setup, update, rollback, troubleshooting, limitations and security guidance.
- Added IPv4/IPv6 loopback regression coverage, isolated installer tests and CI. Added anonymized benchmark methodology and observations; no universal speed or packet-loss claim.

## 1.3.2 — 2026-12-16
- Negotiated FC1 reverse per-channel flow control, bounded credit, independent receive workers and ordered CLOSE.
- Demand-based adaptive expansion, warm/least-occupancy selection and additional Linux TCP diagnostics.
- A closed channel no longer marks its otherwise healthy session unhealthy. Legacy fallback retained.

## 1.3.1 — 2026-12-16
- Bounded independent reverse CONNECT tasks, pending cancellation, ordered early DATA, failure-aware writes and cleanup.
- Normal TLS verifies with system CA by default; explicit insecure opt-out only. TCP metrics and OS autotuning defaults.
- Staged code-only updater from this fork with validation, backup and startup-health rollback.

## 1.3.0
- Earlier baseline of this fork with normal/reverse TCP transport and adaptive session management.
