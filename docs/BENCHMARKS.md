# 1.3.3 benchmark and verification notes

Only aggregated results are published. Deployment IPs, domains, credentials, host identifiers, provider details, screenshots and raw operational logs are intentionally omitted.

## Anonymized real-world observations

One two-node deployment used authenticated reverse FC1 over IPv6, BBR on outer sockets, an adaptive pool of 4–8 sessions, and normal background traffic. Both releases were evaluated at different times on a variable network; this was not a randomized controlled A/B test. The public project also supports IPv4; these field measurements do not establish IPv4 WAN performance.

The same HTTPS endpoint was downloaded with curl via SOCKS5, forcing HTTP/1.1. Each size was run twice per version and location. The figures are arithmetic means of individual curl goodput (decimal Mbps, including setup and first-byte latency), not a pooled throughput estimate.

| Transfer size | Access v1.3.2 | Access v1.3.3 | End-user device v1.3.2 | End-user device v1.3.3 |
|---|---:|---:|---:|---:|
| 100 KB | 0.73 | 0.97 | 0.42 | 0.65 |
| 1 MB | 3.42 | 9.51 | 1.39 | 4.27 |
| 20 MB | 21.53 | 47.25 | 15.09 | 22.34 |

All 24 listed transfers completed with the requested byte count and HTTP 200. Four additional concurrent 20 MB downloads through the Access completed in 7.887 seconds total, or **81.15 Mbps aggregate** (80,000,000 bytes × 8 / 7.887 seconds). This is aggregate goodput, not a per-user guarantee. In one completed browser test of v1.3.3, download/upload were 21.4/14.1 Mbps, latency 277 ms and jitter 70.4 ms. Packet loss was not reported. The earlier browser test did not complete; no direct browser speed multiplier is claimed.

In an earlier v1.3.2 sample with 16 sessions, retransmitted-byte fraction was 13.63% (lifetime counters). In v1.3.3 at 8 sessions, matching-socket interval counters over 13 intervals yielded 2.74% (3.88 MB / 141.41 MB); a final separate `ss` lifetime sample yielded 2.66% (7.14 MB / 268.07 MB). Different session counts, time windows, network conditions and sampling methods prevent attributing that reduction solely to code. These ratios are not packet-loss percentages. Up to 74 active channels were observed in one v1.3.3 sample, and no session failure/disconnect was reported in the sampled post-upgrade interval. This is not a long-duration reliability test. Scheduler high-water marks still recorded roughly 2.95 s of queue wait and 7.98 s of write/drain in that process lifetime.

## Local comparative benchmark (previous candidate evaluation)

Independent processes, real authenticated TLS and SOCKS5, IPv6 loopback outer links, deterministic local destination, 190 ms simulated propagation (95 ms each way), shared 40 Mbps download / 10 Mbps upload relay cap, and optional 350 ms ordered stalls. The application-level relay terminates TCP; its stalls are **not actual kernel packet loss**. The local kernel did not support netem or CUBIC in that environment. No claims about BBR versus CUBIC or real 1/3/5% loss follow from these tests.

Selected four-session stalled-load results (one run per configuration):

| Metric | v1.3.2 | v1.3.3 default |
|---|---:|---:|
| Median short-probe completion | 1412 ms | 758 ms |
| Maximum observed short-probe completion | 2448 ms | 2528 ms |
| Single 20 MB goodput | 14.77 Mbps | 14.24 Mbps |
| Mixed concurrent download | 21.21 Mbps | 21.50 Mbps |
| Concurrent upload | 6.06 Mbps | 6.35 Mbps |

Eight-session trials showed broadly similar throughput, not a uniform speed gain. Experimental load-aware selection worsened worst-case delay and mixed upload/download throughput; therefore it remains disabled. The 50-channel local echo stress test transferred 25,600,400 bytes in each direction with all checksums passing. Mixed 1.3.2/1.3.3 peers in both orders and legacy fallback were checked in the prior candidate tests. The small number of probes is insufficient for a robust P95 estimate. Memory figures from a local run are not VPS worst-case bounds.

## Reproduce locally

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_update.sh
bash tests/test_installer.sh
```

For comparative tests, check out separate source trees of the releases and use the current tree's `tests/benchmark_mixed.py`:

```bash
python tests/benchmark_mixed.py --access-repo /path/to/v132 --exit-repo /path/to/v132 --sessions 4 --idle 42 --stall-ms 350
python tests/benchmark_mixed.py --access-repo /path/to/v133 --exit-repo /path/to/v133 --sessions 4 --idle 42 --stall-ms 350 --use-defaults
python tests/benchmark_mixed.py --access-repo /path/to/v133 --exit-repo /path/to/v133 --sessions 8 --delay-ms 95 --down-mbps 40 --up-mbps 20 --stress --use-defaults
```

Use the same workload, settings, endpoints and session count for comparisons. Record errors and partial downloads, goodput, TTFB, tail latency under load, TCP counter coverage and resource usage. A local relay is not a real WAN network emulator. Test both relevant IP families and the actual end-user application before tuning a production deployment; do not make repeated intrusive tests on shared networks without permission.
