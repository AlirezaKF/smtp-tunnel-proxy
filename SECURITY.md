# Security policy

## Supported version

The recommended release in this fork is 1.3.3. Older releases are historical; no guaranteed maintenance schedule or independently audited security certification is offered.

## Reporting a suspected vulnerability

Use the repository's Security tab / private vulnerability reporting if enabled: https://github.com/AlirezaKF/smtp-tunnel-proxy/security. If private reporting is unavailable, open a minimal public issue asking for a private reporting channel **without** exploit details or identifying deployment data. No response-time SLA is promised.

Describe the affected version, impact, minimal sanitized reproduction, and whether a workaround exists. Do not include production credentials, keys, endpoint addresses, customer data, or complete raw logs. Allow time for remediation before publicly disclosing details.

## Deployment guidance

- Keep Python, OS, OpenSSL and dependencies supported and patched; verify release source before executing as root.
- Verify TLS identity and certificate validity. Never disable verification as a performance fix. Fingerprint pinning requires trusted out-of-band verification and rotation planning.
- Generate a strong unique shared secret, store it in a restricted file, and rotate if exposed. Timestamp-based HMAC authentication is not a guarantee against every replay scenario.
- Restrict source IPs and listening ports where possible. The local SOCKS5 listener has no user authentication; bind it to loopback or tightly controlled interfaces.
- Do not publish actual configuration, certificate private keys, client packages, raw logs, system identifiers or user data. `log_destinations: false` redacts destination fields, not all metadata.
- This tool transports TCP streams, not UDP or a full VPN, and does not guarantee resistance to network monitoring, blocking or traffic analysis. Traffic leaving the Exit relies on the application's own security.
- Do not assume a successful service start is proof of a secure or fully functional deployment. Check role, certificate, peer connectivity and actual workload.
