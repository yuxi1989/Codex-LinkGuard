# Read-only network diagnostics

This directory contains executable DNS, path, transport, history and report tools. The DNS probe performs one sampling run, keeps complete local DNS evidence, does not retry, and never changes DNS, hosts, proxy, TUN, routes, or account settings.

For Windows hosts without Python, see [Windows PowerShell 5.1+ DNS diagnostics](windows/README.md). The standalone tool now uses A/AAAA, conservative source and consecutive-sample evidence rules, secure optional JSON, and direct TCP/TLS/HTTPS probes. It does not verify application WebSockets; the Windows CI fixture suite covers the independent implementation.

## Requirements

- Python 3.10 or newer
- Network access to the configured DoH endpoints
- No third-party Python packages

## Version and exit codes

Use `python3 tools/dns_probe.py --version` (the history and export entry points expose the same version). Current contract: 0 = clean, 1 = observed anomaly, 4 = insufficient evidence including the application-only route, 2 = invalid CLI input; runtime/environment errors are not a successful diagnosis. The local application route uses:

    python3 tools/dns_probe.py --symptom stream_disconnect
    python3 tools/dns_probe.py --symptom websocket_failure --websocket-stack node

No DNS or external egress probe is sent by default for these symptoms. Add `--link-probe` specifically for standalone transport checks. On macOS/Linux, only counts of matching current-user candidate-process sockets and allowlisted Rust log events are collected; raw logs, arguments and peer IPs are not returned by this route. Other platforms degrade to unknown and use the manual playbook.

## Output

The default output is a compact summary for Agent context:

    python3 tools/dns_probe.py --domain chatgpt.com --symptom network_retry --output summary

Use Markdown or JSON when detailed local evidence is needed:

    python3 tools/dns_probe.py --domain chatgpt.com --output markdown
    python3 tools/dns_probe.py --domain chatgpt.com --output json

The default DoH sources are `doh.pub` and `dns.alidns.com` (wireformat `/dns-query` endpoints), reachable from mainland China. Cloudflare and Google are often unreachable there and are no longer defaults. Add any source explicitly:

    python3 tools/dns_probe.py --domain chatgpt.com --doh https://cloudflare-dns.com/dns-query --output json

Note: the Alibaba JSON API endpoint `/resolve` does not accept `application/dns-message` POST. Always use `/dns-query`.

Use a confirmed plain HTTP proxy without credentials for the DoH sources (authenticated proxy URLs are rejected rather than copied into reports):

    python3 tools/dns_probe.py --domain chatgpt.com --proxy http://127.0.0.1:7897 --output json

Generated reports can contain full local domains, IPs, CNAMEs and TTLs. Keep them private; report_export defaults to the ignored reports/generated/latest.md (POSIX 0600), not the tracked template. Never include Token, Cookie, Authorization, API Key or proxy passwords.

## Interpretation

The tool can identify clean agreement, insufficient evidence, answer mismatch, suspected pollution (divergent plaintext answers plus a differing DoH answer), blocked-after-DNS (DNS agrees but transport fails), resolver errors and local Fake-IP signals. With `--link-probe`, it records TCP, TLS, HTTPS, and the Codex WebSocket handshake at `/backend-api/wham/remote/control/`, including whether the connection remains open for the observation window. HTTP 401/403 responses are not treated as transport failures. Override the path with `--websocket-path` when a different endpoint is observed. In proxy mode, HTTPS/WebSocket use explicit HTTP CONNECT and are evaluated separately from the direct TCP/TLS observations. A direct-path failure does not imply a proxy-path failure. An HTTP 101 with missing upgrade headers or an early close is not successful WebSocket verification. Reports also include local proxy, environment proxy, Clash/Mihomo process, TUN interface, configured DNS server queries, observed DoH path evidence, and an optional direct/proxy public egress observation (explicit `--egress`; omitted by default). The path collector never writes proxy credentials. They do not prove the remote proxy node or a gateway's upstream DoH transport. It does not automatically label an answer mismatch as DNS pollution. Repeated samples, independent paths, Clash/TUN checks, hosts checks, and TCP/TLS verification remain necessary.

## Repeated sampling and history

P2 repeated sampling stores complete local reports in SQLite and can write a standalone snapshot:

    python3 tools/history_probe.py --domain chatgpt.com --symptom network_retry --samples 3 --link-probe --proxy http://127.0.0.1:7897 --state state/linkguard.sqlite --snapshot reports/snapshot.json

The history command does not retry a failed sample. Timeout or invalid output is saved as an insufficient-evidence sample and the remaining samples continue. Use `--sample-timeout` for the whole child process deadline. A single suspected-pollution observation or a tie is not promoted; a strict majority in at least three samples is needed for a pollution conclusion. Keep the SQLite file and snapshot private.

## Local tests

Run the offline verdict tests without making network requests:

    python3 -m unittest discover -s tests -v

When a standalone probe succeeds but desktop model streaming or Rust WebSocket still fails, see [Rust WebSocket proxy bypass](../diagnosis/rust-websocket-proxy.md); for NodeService/durable/Dot control failures, see [Node WebSocket proxy bypass](../diagnosis/node-websocket-proxy.md). A standalone probe cannot prove the desktop process uses the same proxy or complete an authenticated conversation.
