#!/usr/bin/env python3
"""Read-only multi-source DNS probe for Codex-LinkGuard.

No retries and no system/network configuration changes are performed.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import socket
import struct
import sys
import time
import urllib.request
from dataclasses import dataclass, asdict
from typing import Any


DEFAULT_DOHS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
]


@dataclass
class Answer:
    name: str
    record_type: str
    value: str
    ttl: int


@dataclass
class Result:
    source_id: str
    resolver_operator: str
    transport: str
    path: str
    direct_or_proxy: str
    source_group: str
    target_hash: str
    record_type: str
    status: str
    rcode: str | None
    answers: list[str]
    cname_chain: list[str]
    ttl: int | None
    elapsed_ms: float | None
    observed_at: str


def domain_hash(domain: str) -> str:
    return hashlib.sha256(domain.lower().encode()).hexdigest()[:16]


def redact_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return hashlib.sha256(value.encode()).hexdigest()[:16]
    if ip.version == 4:
        parts = value.split(".")
        return ".".join(parts[:3] + ["x"])
    return ":".join(value.split(":")[:4]) + "::"


def encode_qname(domain: str) -> bytes:
    output = bytearray()
    for label in domain.rstrip(".").split("."):
        raw = label.encode("idna")
        if len(raw) > 63:
            raise ValueError("DNS label exceeds 63 bytes")
        output.append(len(raw))
        output.extend(raw)
    output.append(0)
    return bytes(output)


def build_query(domain: str, record_type: str) -> tuple[int, bytes]:
    qid = int.from_bytes(hashlib.sha256(f"{domain}:{record_type}:{time.time_ns()}".encode()).digest()[:2], "big")
    qtype = {"A": 1, "AAAA": 28}.get(record_type)
    if qtype is None:
        raise ValueError(f"unsupported record type: {record_type}")
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = encode_qname(domain) + struct.pack("!HH", qtype, 1)
    return qid, header + question


def skip_name(data: bytes, offset: int) -> int:
    seen = set()
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        if offset in seen:
            raise ValueError("DNS name pointer loop")
        seen.add(offset)
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            return offset + 2
        offset += 1 + length


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    jumped = False
    end_offset = offset
    seen = set()
    while True:
        if cursor >= len(data):
            raise ValueError("truncated DNS name")
        if cursor in seen:
            raise ValueError("DNS name pointer loop")
        seen.add(cursor)
        length = data[cursor]
        if length == 0:
            if not jumped:
                end_offset = cursor + 1
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[cursor + 1]
            if not jumped:
                end_offset = cursor + 2
            cursor = pointer
            jumped = True
            continue
        cursor += 1
        if cursor + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[cursor:cursor + length].decode("idna", errors="replace"))
        cursor += length
    return ".".join(labels), end_offset


def parse_dns_response(data: bytes, query_id: int, record_type: str) -> tuple[str, list[Answer]]:
    if len(data) < 12:
        raise ValueError("DNS response is too short")
    response_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if response_id != query_id:
        raise ValueError("DNS response ID does not match request")
    rcode = flags & 0x000F
    rcode_name = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(rcode, f"RCODE_{rcode}")
    offset = 12
    for _ in range(qdcount):
        offset = skip_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("truncated DNS question")
        offset += 4
    records: list[Answer] = []
    for _ in range(ancount + nscount + arcount):
        name, offset = read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS resource record")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata_start = offset
        offset += rdlength
        if offset > len(data):
            raise ValueError("truncated DNS rdata")
        if rclass != 1:
            continue
        if rtype == 1 and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, data[rdata_start:offset])
            records.append(Answer(name, "A", value, ttl))
        elif rtype == 28 and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, data[rdata_start:offset])
            records.append(Answer(name, "AAAA", value, ttl))
        elif rtype == 5:
            value, _ = read_name(data, rdata_start)
            records.append(Answer(name, "CNAME", value, ttl))
    wanted = [r for r in records if r.record_type == record_type]
    return rcode_name, wanted + [r for r in records if r.record_type == "CNAME"]


def query_doh(endpoint: str, domain: str, record_type: str, timeout: float, proxy: str | None) -> tuple[str, list[Answer], float]:
    query_id, payload = build_query(domain, record_type)
    request = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
    )
    if proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    started = time.perf_counter()
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP_{response.status}")
        content_type = response.headers.get("Content-Type", "")
        if "dns-message" not in content_type:
            raise RuntimeError("invalid_content_type")
        body = response.read()
    elapsed = (time.perf_counter() - started) * 1000
    rcode, answers = parse_dns_response(body, query_id, record_type)
    return rcode, answers, elapsed


def query_system(domain: str, record_type: str, timeout: float) -> tuple[str, list[Answer], float]:
    family = socket.AF_INET if record_type == "A" else socket.AF_INET6
    started = time.perf_counter()
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        values = socket.getaddrinfo(domain, None, family, socket.SOCK_STREAM)
    finally:
        socket.setdefaulttimeout(old_timeout)
    elapsed = (time.perf_counter() - started) * 1000
    unique = []
    for item in values:
        value = item[4][0]
        if value not in unique:
            unique.append(value)
    return "NOERROR", [Answer(domain, record_type, value, 0) for value in unique], elapsed


def make_result(
    source_id: str,
    operator: str,
    transport: str,
    path: str,
    direct_or_proxy: str,
    group: str,
    domain: str,
    record_type: str,
    status: str,
    rcode: str | None,
    answers: list[Answer],
    elapsed_ms: float | None,
    observed_at: str,
    unredacted: bool,
) -> Result:
    ips = [a.value if unredacted else redact_ip(a.value) for a in answers if a.record_type == record_type]
    cnames = [a.value if unredacted else hashlib.sha256(a.value.encode()).hexdigest()[:16] for a in answers if a.record_type == "CNAME"]
    ttls = [a.ttl for a in answers if a.record_type == record_type and a.ttl > 0]
    return Result(
        source_id=source_id,
        resolver_operator=operator,
        transport=transport,
        path=path,
        direct_or_proxy=direct_or_proxy,
        source_group=group,
        target_hash=domain if unredacted else domain_hash(domain),
        record_type=record_type,
        status=status,
        rcode=rcode,
        answers=ips,
        cname_chain=cnames,
        ttl=min(ttls) if ttls else None,
        elapsed_ms=round(elapsed_ms, 2) if elapsed_ms is not None else None,
        observed_at=observed_at,
    )


def verdict(results: list[Result]) -> tuple[str, float, list[str]]:
    # Fake-IP ranges are a local interception signal. They do not by themselves
    # prove upstream pollution, so the verdict remains a suspected local state.
    for item in results:
        if item.status != "success":
            continue
        if any(answer.startswith("198.18.") for answer in item.answers):
            return "fake_ip_suspected", 0.90, [
                "answer_in_configured_fake_ip_range",
                "local_interception_possible",
                "pollution_not_proven",
            ]

    by_type: dict[str, list[Result]] = {}
    for item in results:
        if item.status == "success":
            by_type.setdefault(item.record_type, []).append(item)
    comparable: list[tuple[str, list[Result]]] = []
    for record_type, items in by_type.items():
        operators = {item.resolver_operator for item in items}
        if len(items) >= 2 and len(operators) >= 2:
            comparable.append((record_type, items))
    if not comparable:
        return "insufficient_evidence", 0.35, ["fewer_than_two_independent_successful_sources"]
    for record_type, items in comparable:
        answer_sets = {tuple(sorted(item.answers)) for item in items}
        if len(answer_sets) > 1:
            return "answer_mismatch", 0.45, [
                f"{record_type}_answer_sets_differ",
                "pollution_not_proven",
            ]
    sample_count = min(len(items) for _, items in comparable)
    return "clean", min(0.80 + 0.05 * (sample_count - 2), 0.95), [
        "independent_sources_agree",
        "record_types_compared_separately",
    ]


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Codex-LinkGuard DNS Probe Report",
        "",
        "> Generated by a read-only probe. This report does not prove GFW pollution by itself.",
        "",
        f"- observed_at: {report['observed_at']}",
        f"- verdict: {report['verdict']}",
        f"- confidence: {report['confidence']}",
        f"- privacy_mode: {report['privacy_mode']}",
        "",
        "## DNS results",
        "",
        "| source | operator | transport | path | record | status | rcode | answers | ttl |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for item in report["dns_results"]:
        lines.append(
            f"| {item['source_id']} | {item['resolver_operator']} | {item['transport']} | "
            f"{item['path']} | {item['record_type']} | {item['status']} | {item['rcode']} | "
            f"{', '.join(item['answers']) or '-'} | {item['ttl'] or '-'} |"
        )
    lines.extend(["", "## Reason codes", ""])
    lines.extend(f"- {code}" for code in report["reason_codes"])
    return "\n".join(lines) + "\n"


def render_summary(report: dict[str, Any]) -> str:
    """Render the minimum evidence needed for an Agent decision.

    Full DNS answers remain available in JSON/Markdown modes. Summary mode
    avoids repeating addresses and resolver details in chat context.
    """
    statuses: dict[str, int] = {}
    sources: set[str] = set()
    for item in report["dns_results"]:
        sources.add(item["source_id"])
        statuses[item["status"]] = statuses.get(item["status"], 0) + 1
    status_text = ", ".join(f"{key}={value}" for key, value in sorted(statuses.items())) or "none"
    lines = [
        f"verdict={report['verdict']}",
        f"confidence={report['confidence']}",
        f"sources={len(sources)} results={len(report['dns_results'])} statuses={status_text}",
        f"reasons={','.join(report['reason_codes']) or 'none'}",
        f"action={report['recommended_action']}",
        "details=use --output markdown or --output json for full redacted evidence",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only multi-source DNS probe")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--record-type", choices=["A", "AAAA"], action="append", dest="record_types")
    parser.add_argument("--doh", action="append", help="DoH endpoint, repeatable")
    parser.add_argument("--proxy", help="HTTP proxy used for DoH sources")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--output", choices=["summary", "json", "markdown"], default="summary", help="summary is compact; json/markdown include full redacted results")
    parser.add_argument("--unredacted", action="store_true", help="Allow raw domain and IP in local output")
    parser.add_argument("--verbose-errors", action="store_true", help="Print detailed resolver errors to stderr")
    args = parser.parse_args()

    record_types = args.record_types or ["A", "AAAA"]
    endpoints = args.doh or DEFAULT_DOHS
    observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results: list[Result] = []

    for record_type in record_types:
        try:
            rcode, answers, elapsed = query_system(args.domain, record_type, args.timeout)
            results.append(make_result("system", "system_resolver", "system", "unknown", "unknown", "local", args.domain, record_type, "success", rcode, answers, elapsed, observed_at, args.unredacted))
        except Exception as exc:
            results.append(make_result("system", "system_resolver", "system", "unknown", "unknown", "local", args.domain, record_type, "resolver_error", None, [], None, observed_at, args.unredacted))
            if args.verbose_errors:
                print(f"system {record_type}: {exc}", file=sys.stderr)
            else:
                print(f"system {record_type}: resolver_error", file=sys.stderr)

        for index, endpoint in enumerate(endpoints, start=1):
            try:
                rcode, answers, elapsed = query_doh(endpoint, args.domain, record_type, args.timeout, args.proxy)
                path = "proxy" if args.proxy else "direct"
                results.append(make_result(f"doh-{index}", endpoint.split('/')[2], "doh", path, path, f"doh-{index}", args.domain, record_type, "success", rcode, answers, elapsed, observed_at, args.unredacted))
            except Exception as exc:
                results.append(make_result(f"doh-{index}", endpoint.split('/')[2], "doh", "proxy" if args.proxy else "direct", "proxy" if args.proxy else "direct", f"doh-{index}", args.domain, record_type, "resolver_error", None, [], None, observed_at, args.unredacted))
                if args.verbose_errors:
                    print(f"DoH source {index} {record_type}: {exc}", file=sys.stderr)
                else:
                    print(f"DoH source {index} {record_type}: resolver_error", file=sys.stderr)

    final_verdict, confidence, reasons = verdict(results)
    remediation = {
        "clean": "继续观察，不修改 DNS。",
        "answer_mismatch": "先排除 CDN、IPv4/IPv6、代理路径和缓存，再连续采样。",
        "fake_ip_suspected": "检查 Clash/代理的 Fake-IP、TUN 和 DNS 劫持状态，不要把地址写入 hosts。",
        "insufficient_evidence": "增加独立 DNS 源和连续采样，暂不修改系统配置。",
    }.get(final_verdict, "检查对应诊断手册，获得授权前不修改网络配置。")
    report = {
        "schema_version": 1,
        "observed_at": observed_at,
        "tool_version": "0.1.1",
        "privacy_mode": "local_unredacted" if args.unredacted else "redacted",
        "verdict": final_verdict,
        "recommended_action": remediation,
        "confidence": confidence,
        "reason_codes": reasons,
        "dns_results": [asdict(item) for item in results],
        "confirmed_facts": [],
        "uncertainties": ["This probe does not prove GFW pollution without repeated independent samples and exclusion checks."],
    }
    if args.output == "json":
        output = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.output == "markdown":
        output = render_markdown(report)
    else:
        output = render_summary(report)
    print(output)
    return 0 if final_verdict == "clean" else 4 if final_verdict == "insufficient_evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
