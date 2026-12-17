# SMTP Tunnel Proxy 1.3.3

Latency-oriented reverse transport release; compatible with IPv4 and IPv6. Normal mode remains available and the negotiated FC1 wire protocol is unchanged.

## Highlights

- Bounded, fair reverse FC1 frame scheduling with per-channel FIFO, 16 KiB DATA chunks and bounded control priority.
- Per-reverse-socket TCP_NOTSENT_LOWAT (256 KiB default) and optional congestion-control selection; no global TCP changes.
- Concise TCP interval and scheduler diagnostics even with verbose metrics disabled.
- Experimental load-aware placement remains disabled by default.
- Installer 1.4.2: opt-in 4–8 adaptive reverse profile, address-family-aware port checks, and no unnecessary inbound tunnel firewall opening on a reverse Exit.
- Updated bilingual documentation, IPv4/IPv6 loopback regression coverage and automated CI.

## Verification

Local checks: 32 Python tests, isolated installer tests and staged updater/rollback tests. Earlier candidate evaluation included 50 concurrent channels with byte-integrity verification and mixed-version peers in both orders. GitHub CI is configured for subsequent runs; local relay tests do not simulate actual kernel packet loss.

In one anonymized deployment, 20 MB single-flow Access goodput averaged 47.25 Mbps (two runs), four concurrent flows reached 81.15 Mbps aggregate, and one completed end-user browser test measured 21.4 Mbps download / 14.1 Mbps upload. Network and sampling conditions varied; these are observations, not universal speed or reliability guarantees. See [benchmark notes](https://github.com/AlirezaKF/smtp-tunnel-proxy/blob/v1.3.3/docs/BENCHMARKS.md).

## Upgrade

Existing live settings are preserved by the code-only updater. Use the same pinned release on both peers, and expect active channels to be interrupted during the update. Users already running the evaluated 1.3.3 application code need not reinstall merely for the release documentation and installer changes.

Read [installation and rollback instructions](https://github.com/AlirezaKF/smtp-tunnel-proxy/blob/v1.3.3/README.md), [Persian guide](https://github.com/AlirezaKF/smtp-tunnel-proxy/blob/v1.3.3/README-fa.md), and [security policy](https://github.com/AlirezaKF/smtp-tunnel-proxy/blob/v1.3.3/SECURITY.md).

## Limitations

TCP only (no UDP ASSOCIATE), no TCP half-close extension in FC1, no cross-session striping or flow migration, no mTLS, no independent security audit, and TCP-level head-of-line blocking remains. IPv4 and IPv6 loopback are tested; field performance across every IP family and path is not established.
