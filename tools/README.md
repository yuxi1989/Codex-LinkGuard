# Read-only network diagnostics

This directory contains executable DNS, path, transport, history and report tools. The DNS probe performs one sampling run, keeps complete local DNS evidence, does not retry, and never changes DNS, hosts, proxy, TUN, routes, or account settings.

For Windows hosts without Python, see `tools/windows/` for a standalone PowerShell 5.1+ script that applies the same verdict rules.

## Requirements

- Python 3.10 or newer
- Network access to the configured DoH endpoints
- No third-party Python packages

## Output

The default output is a compact summary for Agent context:

    python3 tools/dns_probe.py --domain chatgpt.com --symptom network_retry --output summary

Use Markdown or JSON when detailed local evidence is needed:

    python3 tools/dns_probe.py --domain chatgpt.com --output markdown
    python3 tools/dns_probe.py --domain chatgpt.com --output json

The default DoH sources are `doh.pub` and `dns.alidns.com` (wireformat `/dns-query` endpoints), reachable from mainland China. Cloudflare and Google are often unreachable there and are no longer defaults. Add any source explicitly:

    python3 tools/dns_probe.py --domain chatgpt.com --doh https://cloudflare-dns.com/dns-query --output json

Note: the Alibaba JSON API endpoint `/resolve` does not accept `application/dns-message` POST. Always use `/dns-query`.

Use a proxy for the DoH sources:

    python3 tools/dns_probe.py --domain chatgpt.com --proxy http://127.0.0.1:7897 --output json

Generated reports can contain full local domains, IPs, CNAMEs and TTLs. Keep them private. Never include Token, Cookie, Authorization, API Key or proxy passwords.

## Interpretation

The tool can identify clean agreement, insufficient evidence, answer mismatch, suspected pollution (divergent plaintext answers plus a differing DoH answer), blocked-after-DNS (DNS agrees but transport fails), resolver errors and local Fake-IP signals. With `--link-probe`, it records TCP, TLS, HTTPS, and the Codex WebSocket handshake at `/backend-api/wham/remote/control/`, including whether the connection remains open for the observation window. HTTP 401/403 responses are not treated as transport failures. Override the path with `--websocket-path` when a different endpoint is observed. In proxy mode, HTTPS uses the explicit proxy; TCP/TLS remain direct observations unless a future CONNECT probe is enabled. Reports also include local proxy, environment proxy, Clash/Mihomo process, TUN interface, configured DNS server queries, observed DoH path evidence, and a direct/proxy public egress observation. The path collector never writes proxy credentials. They do not prove the remote proxy node or a gateway's upstream DoH transport. It does not automatically label an answer mismatch as DNS pollution. Repeated samples, independent paths, Clash/TUN checks, hosts checks, and TCP/TLS verification remain necessary.

## Repeated sampling and history

P2 repeated sampling stores complete local reports in SQLite and can write a standalone snapshot:

    python3 tools/history_probe.py --domain chatgpt.com --symptom network_retry --samples 3 --link-probe --proxy http://127.0.0.1:7897 --state state/linkguard.sqlite --snapshot reports/snapshot.json

The history command does not retry a failed sample. It schedules separate samples and records verdict drift. Keep the SQLite file and snapshot private.

## Local tests

Run the offline verdict tests without making network requests:

    python3 -m unittest discover -s tests -v

When a standalone probe succeeds but desktop model streaming or Rust WebSocket still fails, see [Rust WebSocket proxy bypass](../diagnosis/rust-websocket-proxy.md); for NodeService/durable/Dot control failures, see [Node WebSocket proxy bypass](../diagnosis/node-websocket-proxy.md). A standalone probe cannot prove the desktop process uses the same proxy or complete an authenticated conversation.
