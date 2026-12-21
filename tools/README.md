# Read-only DNS probe

This directory contains the executable P0 probe. It performs one sampling run, keeps complete local DNS evidence, does not retry, and never changes DNS, hosts, proxy, TUN, routes, or account settings.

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

Use a proxy for the DoH sources:

    python3 tools/dns_probe.py --domain chatgpt.com --proxy http://127.0.0.1:7897 --output json

Generated reports can contain full local domains, IPs, CNAMEs and TTLs. Keep them private. Never include Token, Cookie, Authorization, API Key or proxy passwords.

## Interpretation

The tool can identify clean agreement, insufficient evidence, answer mismatch, resolver errors and local Fake-IP signals. With `--link-probe`, it records TCP, TLS, HTTPS, and the Codex WebSocket handshake at `/backend-api/wham/remote/control/`, including whether the connection remains open for the observation window. Override the path with `--websocket-path` when a different endpoint is observed. In proxy mode, HTTPS uses the explicit proxy; TCP/TLS remain direct observations unless a future CONNECT probe is enabled. Reports also include local proxy, environment proxy, Clash/Mihomo process, TUN interface, configured DNS server queries, observed DoH path evidence, and a direct/proxy public egress observation. The path collector never writes proxy credentials. They do not prove the remote proxy node or a gateway's upstream DoH transport. It does not automatically label an answer mismatch as DNS pollution. Repeated samples, independent paths, Clash/TUN checks, hosts checks, and TCP/TLS verification remain necessary.

## Repeated sampling and history

P2 repeated sampling stores complete local reports in SQLite and can write a standalone snapshot:

    python3 tools/history_probe.py --domain chatgpt.com --symptom network_retry --samples 3 --link-probe --proxy http://127.0.0.1:7897 --state state/linkguard.sqlite --snapshot reports/snapshot.json

The history command does not retry a failed sample. It schedules separate samples and records verdict drift. Keep the SQLite file and snapshot private.

## Local tests

Run the offline verdict tests without making network requests:

    python3 -m unittest discover -s tests -v
