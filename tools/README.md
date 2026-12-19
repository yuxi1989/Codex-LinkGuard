# Read-only DNS probe

This directory contains the first executable P0 probe. It performs one sampling run, does not retry, and never changes DNS, hosts, proxy, TUN, routes, or account settings.

## Requirements

- Python 3.10 or newer
- Network access to the configured DoH endpoints
- No third-party Python packages

## Examples

Markdown report:

    python3 tools/dns_probe.py --domain chatgpt.com

JSON report:

    python3 tools/dns_probe.py --domain chatgpt.com --output json

Use a proxy for the DoH sources:

    python3 tools/dns_probe.py --domain chatgpt.com --proxy http://127.0.0.1:7897 --output json

Allow raw local output only when explicitly needed:

    python3 tools/dns_probe.py --domain chatgpt.com --unredacted

## Interpretation

The tool can identify clean agreement, insufficient evidence, and answer mismatch. It does not automatically label an answer mismatch as DNS pollution. Repeated samples, independent paths, Clash/TUN checks, Fake-IP checks, hosts checks, and TCP/TLS verification remain necessary.

## Local tests

Run the offline verdict tests without making network requests:

    python3 tests/test_dns_probe.py
