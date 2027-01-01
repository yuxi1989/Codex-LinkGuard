#!/usr/bin/env python3
"""Read-only multi-source DNS probe for Codex-LinkGuard.

No retries and no system/network configuration changes are performed.
"""

from __future__ import annotations

import argparse
import ipaddress
import math
import re
import secrets
import json
import socket
import struct
import sys
import time
import urllib.request
from urllib.parse import urlsplit

try:
    from path_probe import collect_path_evidence, dns_servers, safe_proxy_url, validate_proxy_url, probe_opener
    from report_privacy import sanitize_report
    from app_probe import collect_application_evidence, diagnosis_route
    from version import TOOL_VERSION, KNOWLEDGE_BASE_VERSION, SCHEMA_VERSION, exit_code
    from link_probe import probe_link
except ModuleNotFoundError:
    from tools.path_probe import collect_path_evidence, dns_servers, safe_proxy_url, validate_proxy_url, probe_opener
    from tools.report_privacy import sanitize_report
    from tools.app_probe import collect_application_evidence, diagnosis_route
    from tools.version import TOOL_VERSION, KNOWLEDGE_BASE_VERSION, SCHEMA_VERSION, exit_code
    from tools.link_probe import probe_link
from dataclasses import dataclass, asdict
from typing import Any


# Use domestically reachable DoH endpoints by default. Cloudflare and Google
# are often unreachable from mainland China, which made every run end in
# insufficient_evidence. Add them with repeatable --doh flags when reachable.
# Note: /resolve (JSON API) does not accept application/dns-message POST;
# always use the /dns-query wireformat endpoint here.
DEFAULT_DOHS = [
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
]

# Observed injection ranges for OpenAI-related domains. These are weighted
# signals only: a prefix hit never proves pollution and never sets a verdict
# on its own. Keep the list conservative to avoid CDN false positives.
KNOWN_INJECTION_PREFIXES = (
    "157.240.",  # Facebook
    "31.13.",    # Facebook
    "173.252.",  # Facebook
    "199.59.",   # Twitter
    "199.16.",   # Twitter
    "162.125.",  # Dropbox
)

POLLUTION_MIN_PLAIN_SETS = 4

# Known operator aliases. Different endpoints of the same provider are not
# independent. Unknown configured resolver addresses remain unverified.
RESOLVER_ALIASES = {
    "1.1.1.1": "cloudflare", "1.0.0.1": "cloudflare", "2606:4700:4700::1111": "cloudflare",
    "cloudflare-dns.com": "cloudflare",
    "8.8.8.8": "google", "8.8.4.4": "google", "2001:4860:4860::8888": "google", "dns.google": "google",
    "223.5.5.5": "alidns", "223.6.6.6": "alidns", "dns.alidns.com": "alidns",
    "119.29.29.29": "tencent", "doh.pub": "tencent",
    "114.114.114.114": "114dns", "114.114.115.115": "114dns",
}


def resolver_identity(operator: str) -> str:
    key = operator.lower().rstrip(".")
    if key in RESOLVER_ALIASES:
        return RESOLVER_ALIASES[key]
    try:
        ipaddress.ip_address(key)
    except ValueError:
        return key
    # Unknown resolver IPs alone do not establish distinct operators.
    return "unknown_configured_dns"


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
    target: str
    record_type: str
    status: str
    rcode: str | None
    answers: list[str]
    cname_chain: list[str]
    ttl: int | None
    elapsed_ms: float | None
    observed_at: str
    resolution_path: str = "unknown"
    transport_verified: bool = False
    proxy_verified: bool = False
    doh_verified: bool = False
    evidence_level: str = "observed"


def encode_qname(domain: str) -> bytes:
    output = bytearray()
    for label in domain.rstrip(".").split("."):
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS label length")
        output.append(len(raw))
        output.extend(raw)
    output.append(0)
    if len(output) > 255:
        raise ValueError("DNS name exceeds 255 bytes")
    return bytes(output)


def build_query(domain: str, record_type: str) -> tuple[int, bytes]:
    qid = secrets.randbits(16)
    qtype = {"A": 1, "AAAA": 28}.get(record_type)
    if qtype is None:
        raise ValueError(f"unsupported record type: {record_type}")
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = encode_qname(domain) + struct.pack("!HH", qtype, 1)
    return qid, header + question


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
        if length & 0xC0:
            raise ValueError("invalid DNS label type")
        cursor += 1
        if cursor + length > len(data):
            raise ValueError("truncated DNS label")
        raw_label = data[cursor:cursor + length]
        # DNS wire labels are ASCII/punycode. Decode IDNA only after the
        # byte-to-text conversion. The idna codec does not support the
        # ``errors`` argument on all supported Python versions.
        ascii_label = raw_label.decode("ascii", errors="replace")
        try:
            label = ascii_label.encode("ascii").decode("idna")
        except (UnicodeError, LookupError):
            label = ascii_label
        labels.append(label)
        cursor += length
    return ".".join(labels), end_offset


def parse_dns_response(
    data: bytes, query_id: int, record_type: str, domain: str | None = None
) -> tuple[str, list[Answer]]:
    """Validate reply header/question and retain only the queried answer chain."""
    if len(data) < 12:
        raise ValueError("DNS response is too short")
    response_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if response_id != query_id:
        raise ValueError("DNS response ID does not match request")
    if not flags & 0x8000 or flags & 0x7800 or flags & 0x0200 or qdcount != 1:
        raise ValueError("invalid or truncated DNS response header")
    question, offset = read_name(data, 12)
    if offset + 4 > len(data):
        raise ValueError("truncated DNS question")
    qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
    expected_type = {"A": 1, "AAAA": 28}[record_type]
    canonical = lambda name: name.rstrip(".").encode("idna").decode("ascii").lower()
    if qtype != expected_type or qclass != 1 or (domain is not None and canonical(question) != canonical(domain)):
        raise ValueError("DNS response question does not match request")
    offset += 4
    rcode = flags & 0x000F
    rcode_name = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(rcode, f"RCODE_{rcode}")
    records: list[Answer] = []
    for index in range(ancount + nscount + arcount):
        name, offset = read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS resource record")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        rdata_start = offset + 10
        offset = rdata_start + rdlength
        if offset > len(data):
            raise ValueError("truncated DNS rdata")
        # Authority/additional records may be glue, never target answers.
        if index >= ancount or rclass != 1:
            continue
        if rtype == expected_type:
            expected_length = 4 if rtype == 1 else 16
            if rdlength != expected_length:
                raise ValueError("invalid DNS address record")
            family = socket.AF_INET if rtype == 1 else socket.AF_INET6
            records.append(Answer(name, record_type, socket.inet_ntop(family, data[rdata_start:offset]), ttl))
        elif rtype == 5:
            value, cname_end = read_name(data, rdata_start)
            if cname_end != offset:
                raise ValueError("invalid DNS CNAME length")
            records.append(Answer(name, "CNAME", value, ttl))
    if rcode != 0:
        return rcode_name, []
    # Follow CNAMEs from the original question, never unrelated answer owners.
    owner = canonical(question)
    visited = set()
    chain: list[Answer] = []
    while owner not in visited:
        visited.add(owner)
        matching = [a for a in records if canonical(a.name) == owner]
        aliases = [a for a in matching if a.record_type == "CNAME"]
        if not aliases:
            return rcode_name, [a for a in matching if a.record_type == record_type] + chain
        targets = {canonical(a.value) for a in aliases}
        if len(targets) != 1:
            raise ValueError("ambiguous DNS CNAME chain")
        chain.append(aliases[0])
        owner = next(iter(targets))
    raise ValueError("DNS CNAME loop")


def query_udp_server(server: str, domain: str, record_type: str, timeout: float) -> tuple[str, list[Answer], float]:
    query_id, payload = build_query(domain, record_type)
    started = time.perf_counter()
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        # Connected UDP accepts replies only from the requested endpoint.
        sock.connect((server, 53))
        sock.send(payload)
        body = sock.recv(65535)
    elapsed = (time.perf_counter() - started) * 1000
    rcode, answers = parse_dns_response(body, query_id, record_type, domain)
    return rcode, answers, elapsed



def query_doh(endpoint: str, domain: str, record_type: str, timeout: float, proxy: str | None) -> tuple[str, list[Answer], float]:
    query_id, payload = build_query(domain, record_type)
    request = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
    )
    opener = probe_opener(proxy)
    started = time.perf_counter()
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP_{response.status}")
        content_type = response.headers.get("Content-Type", "")
        if "dns-message" not in content_type:
            raise RuntimeError("invalid_content_type")
        body = response.read(65536)
        if len(body) > 65535:
            raise ValueError("oversized DNS response")
    elapsed = (time.perf_counter() - started) * 1000
    rcode, answers = parse_dns_response(body, query_id, record_type, domain)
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
) -> Result:
    # Keep complete local evidence. The repository is intended for private
    # machine diagnosis. Do not include credentials in any result.
    ips = [a.value for a in answers if a.record_type == record_type]
    cnames = [a.value for a in answers if a.record_type == "CNAME"]
    ttls = [a.ttl for a in answers if a.record_type == record_type and a.ttl > 0]
    return Result(
        source_id=source_id,
        resolver_operator=operator,
        transport=transport,
        path=path,
        direct_or_proxy=direct_or_proxy,
        source_group=group,
        target=domain,
        record_type=record_type,
        status=status,
        rcode=rcode,
        answers=ips,
        cname_chain=cnames,
        ttl=min(ttls) if ttls else None,
        elapsed_ms=round(elapsed_ms, 2) if elapsed_ms is not None else None,
        observed_at=observed_at,
        resolution_path=path,
        transport_verified=(rcode is not None),
        # Intended routing is not proof of the actual connection path.
        proxy_verified=False,
        doh_verified=(transport == "doh" and rcode is not None),
        evidence_level="observed",
    )


def valid_answer_set(item: Result) -> tuple[str, ...]:
    expected = {"A": 4, "AAAA": 6}.get(item.record_type)
    addresses: set[str] = set()
    for answer in item.answers:
        try:
            address = ipaddress.ip_address(answer)
        except ValueError:
            continue
        if address.version == expected:
            addresses.add(str(address))
    return tuple(sorted(addresses))


def answer_sets_of(items: list[Result]) -> set[tuple[str, ...]]:
    return {addresses for item in items if item.status == "success" and (addresses := valid_answer_set(item))}


def known_prefix_hits(items: list[Result]) -> list[str]:
    """Weighted evidence only. A prefix hit alone never sets a verdict."""
    hits: set[str] = set()
    for item in items:
        if item.status != "success":
            continue
        for address in item.answers:
            for prefix in KNOWN_INJECTION_PREFIXES:
                if address.startswith(prefix):
                    hits.add(prefix)
    return sorted(hits)


def answer_set_hits_known_prefix(answer_set: tuple[str, ...]) -> bool:
    return any(
        address.startswith(prefix)
        for address in answer_set
        for prefix in KNOWN_INJECTION_PREFIXES
    )


def pollution_fingerprint(items: list[Result]) -> tuple[str, float, list[str]] | None:
    """Detect the observed injection pattern: many distinct plaintext answers,
    with at least one DoH answer that differs from every plaintext answer.

    Confidence reflects evidence completeness, NOT how severe the pollution is.
    A differing DoH answer that does not hit a known injection prefix acts as a
    clean reference and is the strongest signal. When every DoH answer is also
    injected there is no clean baseline: pollution may be just as severe, but
    the verdict is less reliable because the correct value cannot be observed.
    """
    plaintext = [i for i in items if i.status == "success" and i.transport in ("system", "udp53") and valid_answer_set(i)]
    doh = [i for i in items if i.status == "success" and i.transport == "doh" and valid_answer_set(i)]
    plain_sets = answer_sets_of(plaintext)
    doh_sets = answer_sets_of(doh)
    # A provider returning multiple CDN sets is not multiple independent
    # sources. Count only unambiguous sets from distinct resolver identities
    # and non-shared source groups toward the four-set fingerprint.
    sets_by_operator: dict[str, set[tuple[str, ...]]] = {}
    operators_by_group: dict[str, set[str]] = {}
    for item in plaintext:
        operator = resolver_identity(item.resolver_operator)
        sets_by_operator.setdefault(operator, set()).add(valid_answer_set(item))
        operators_by_group.setdefault(item.source_group, set()).add(operator)
    independent_plain_sets = {
        next(iter(sets_by_operator[resolver_identity(item.resolver_operator)]))
        for item in plaintext
        if len(sets_by_operator[resolver_identity(item.resolver_operator)]) == 1
        and len(operators_by_group[item.source_group]) == 1
    }
    if len(independent_plain_sets) < POLLUTION_MIN_PLAIN_SETS or not doh_sets:
        return None
    differing_doh = [s for s in doh_sets if s not in plain_sets]
    if not differing_doh:
        return None
    plain_paths = {(i.path, i.direct_or_proxy) for i in plaintext}
    doh_paths = {(i.path, i.direct_or_proxy) for i in doh}
    if not (doh_paths - plain_paths):
        return None

    plain_hits = known_prefix_hits(plaintext)
    doh_hits = known_prefix_hits(doh)
    clean_references = [s for s in differing_doh if not answer_set_hits_known_prefix(s)]

    reasons = [
        "plaintext_answers_highly_divergent",
        "doh_answer_differs_from_all_plaintext_answers",
        "pollution_fingerprint_matched",
        "pollution_not_proven",
    ]
    if plain_hits:
        reasons.append("known_injection_prefix_hit")
    if doh_hits:
        reasons.append("doh_known_injection_prefix_hit")
    if clean_references:
        reasons.append("clean_reference_available")
        confidence = 0.90 if plain_hits else 0.84
    else:
        reasons.append("no_clean_reference")
        confidence = 0.76 if plain_hits else 0.72
    return "suspected_pollution", confidence, reasons


def link_stage_failed(item: dict[str, Any]) -> bool:
    if item.get("layer") not in ("tcp", "tls", "https", "websocket"):
        return False
    status = item.get("status")
    if item.get("status_code") == 407:
        return True
    if status in {
        "timeout", "connection_error", "certificate_error", "dns_failed",
        "proxy_connect_error", "proxy_auth_required", "proxy_auth_error", "closed_early",
        "invalid_response", "protocol_error", "invalid_proxy", "invalid_path",
        "invalid_handshake", "invalid_http_response", "websocket_protocol_error",
        "hold_unverified", "invalid_host", "invalid_hold",
    }:
        return True
    # A valid HTTP 401/403 response reaches the endpoint but does not establish WS.
    return status == "handshake_error" and item.get("status_code") in (None, 101)


def link_transport_failed(link_results: list[dict[str, Any]]) -> bool:
    """A direct-path failure cannot invalidate a separate explicit proxy path."""
    proxy_results = [item for item in link_results if item.get("path") == "proxy"]
    return any(link_stage_failed(item) for item in (proxy_results or link_results))


def verdict(results: list[Result], link_results: list[dict[str, Any]] | None = None) -> tuple[str, float, list[str]]:
    fake_range = ipaddress.ip_network("198.18.0.0/15")
    for item in results:
        if item.status == "success" and any(ipaddress.ip_address(a) in fake_range for a in valid_answer_set(item)):
            return "fake_ip_suspected", 0.90, [
                "answer_in_configured_fake_ip_range", "local_interception_possible", "pollution_not_proven",
            ]

    # Track attempted record types including failed/empty results.
    by_type: dict[str, list[Result]] = {}
    for item in results:
        by_type.setdefault(item.record_type, [])
        if item.status == "success" and valid_answer_set(item):
            by_type[item.record_type].append(item)
    comparable = [(record_type, items) for record_type, items in by_type.items() if source_is_independent(items)]
    insufficient = sorted(set(by_type) - {record_type for record_type, _ in comparable})
    if not comparable:
        return "insufficient_evidence", 0.35, ["fewer_than_two_independent_successful_sources"]
    # Evaluate all families: do not hide a stronger IPv6 fault behind IPv4 mismatch.
    mismatch = None
    for record_type, items in comparable:
        if len(answer_sets_of(items)) <= 1:
            continue
        fingerprint = pollution_fingerprint(items)
        if fingerprint:
            result, confidence, reasons = fingerprint
            return result, confidence, reasons + [f"{rtype}_insufficient_evidence" for rtype in insufficient]
        reasons = [f"{record_type}_answer_sets_differ", "pollution_not_proven"]
        if known_prefix_hits(items):
            reasons.append("known_injection_prefix_hit")
        mismatch = ("answer_mismatch", 0.45, reasons)
    if mismatch:
        result, confidence, reasons = mismatch
        return result, confidence, reasons + [f"{rtype}_insufficient_evidence" for rtype in insufficient]
    if insufficient:
        return "insufficient_evidence", 0.35, [
            "partial_record_type_coverage", *[f"{rtype}_insufficient_evidence" for rtype in insufficient],
        ]
    links = link_results or []
    if link_transport_failed(links):
        return "blocked_after_dns", 0.80, ["dns_sources_agree", "link_transport_failed", "pollution_not_supported"]
    sample_count = min(min(
        len({resolver_identity(i.resolver_operator) for i in items}),
        len({i.source_group for i in items}),
    ) for _, items in comparable)
    reasons = ["independent_sources_agree", "record_types_compared_separately"]
    if any(item.get("path") == "proxy" for item in links) and any(
        item.get("path") == "direct" and link_stage_failed(item) for item in links
    ):
        reasons.append("direct_path_failed_proxy_path_not_failed")
    return "clean", min(0.80 + 0.05 * (sample_count - 2), 0.95), reasons


def render_markdown(report: dict[str, Any]) -> str:
    report = sanitize_report(report)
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
    if report.get("application_evidence"):
        lines.extend(["", "## Application evidence (aggregate, not a business test)", "",
                      f"- route: {report.get('diagnosis_route', 'both')}",
                      f"- status: {report['application_evidence'].get('status', 'unknown')}",
                      f"- stacks: {json.dumps(report['application_evidence'].get('stacks', {}), ensure_ascii=False)}",
                      f"- rust_logs: {json.dumps(report['application_evidence'].get('rust_logs', {}), ensure_ascii=False)}",
                      f"- limit: {report['application_evidence'].get('evidence_limit', '')}"])
    lines.extend(["", "## Reason codes", ""])
    lines.extend(f"- {code}" for code in report["reason_codes"])
    return "\n".join(lines) + "\n"


def status_from_rcode(rcode: str, answers: list[Answer]) -> str:
    if rcode == "NOERROR":
        return "success" if any(a.record_type in ("A", "AAAA") for a in answers) else "empty_answer"
    if rcode == "NXDOMAIN":
        return "nxdomain"
    if rcode == "SERVFAIL":
        return "servfail"
    return "resolver_error"


def source_is_independent(items: list[Result]) -> bool:
    """Require distinct operator, group, path and proxy route."""
    # A shared proxy/TUN route is one observation path even when it reaches
    # different resolver operators. Direct endpoints remain distinct groups.
    for index, left in enumerate(items):
        for right in items[index + 1:]:
            if left.source_group == right.source_group:
                continue
            if resolver_identity(left.resolver_operator) == resolver_identity(right.resolver_operator):
                continue
            if left.direct_or_proxy == right.direct_or_proxy == "proxy":
                continue
            if left.path == right.path == "unknown":
                continue
            if {left.transport, right.transport} == {"system", "udp53"}:
                # The system resolver may use exactly this configured DNS.
                continue
            return True
    return False



SYMPTOM_PLANS: dict[str, list[str]] = {
    "model_busy": ["dns", "tcp", "tls", "https", "account_or_service_boundary"],
    "network_retry": ["dns", "proxy", "tcp", "tls", "https"],
    "stream_disconnect": ["application_process", "proxy", "websocket", "business_verification"],
    "websocket_failure": ["application_process", "proxy", "websocket", "business_verification"],
    "request_timeout": ["dns", "proxy", "tcp", "tls"],
    "connection_failed": ["dns", "proxy", "tcp", "tls"],
    "account_suspicion": ["dns", "proxy", "tcp", "tls", "https", "account_or_service_boundary"],
    "unspecified": ["dns", "proxy", "tcp", "tls", "https"],
}


def symptom_plan(symptom: str) -> list[str]:
    return SYMPTOM_PLANS.get(symptom, SYMPTOM_PLANS["unspecified"])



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
        f"symptom={report.get('symptom', 'unspecified')}",
        f"next_layers={','.join(report.get('next_layers', []))}",
        f"verdict={report['verdict']}",
        f"confidence={report['confidence']}",
        f"sources={len(sources)} results={len(report['dns_results'])} statuses={status_text}",
        f"reasons={','.join(report['reason_codes']) or 'none'}",
        f"action={report['recommended_action']}",
        "details=use --output markdown or --output json for full local evidence",
    ]
    if report.get("diagnosis_route"):
        evidence = report.get("application_evidence", {})
        lines.extend([f"diagnosis_route={report['diagnosis_route']}",
                      f"application_status={evidence.get('status', 'unknown')}",
                      f"application_sockets={json.dumps(evidence.get('stacks', {}), separators=(',', ':'))}",
                      f"rust_log_counts={json.dumps(evidence.get('rust_logs', {}), separators=(',', ':'))}"])
    return "\n".join(lines) + "\n"


def render_output(report: dict[str, Any], mode: str) -> None:
    report = sanitize_report(report)
    if mode == "json":
        output = json.dumps(report, ensure_ascii=False, indent=2)
    elif mode == "markdown":
        output = render_markdown(report)
    else:
        output = render_summary(report)
    print(output)


def websocket_diagnosis(args: argparse.Namespace, observed_at: str) -> dict[str, Any]:
    # The app route is deliberately local-only by default. Standalone probes
    # are separate evidence and never establish an authenticated app session.
    paths = collect_path_evidence(probe_path="not_sampled", transport="application", doh_success=False,
                                  proxy=args.proxy, include_egress=False)
    evidence = collect_application_evidence(paths, args.proxy)
    route = diagnosis_route(args.symptom, args.websocket_stack, evidence)
    actions = {
        "rust": "读取 diagnosis/rust-websocket-proxy.md；核对当前内置 CLI、实际故障进程及同版本 doctor A/B。",
        "node": "读取 diagnosis/node-websocket-proxy.md；核对实际 NodeService、socket 与 durable 功能。",
        "both": "先定位实际故障日志 target 和进程；在 Rust 与 Node 专项间选择，不先改 DNS。",
    }
    links = probe_link(args.domain, args.timeout, args.proxy, args.websocket_path) if args.link_probe else []
    return {
        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "observed_at": observed_at, "privacy_mode": "local", "symptom": args.symptom, "next_layers": symptom_plan(args.symptom),
        "verdict": "insufficient_evidence", "confidence": 0.35, "diagnosis_route": route,
        "reason_codes": ["application_diagnosis_selected", "dns_not_sampled", "business_verification_required"],
        "recommended_action": actions[route], "dns_results": [], "link_results": links,
        "path_evidence": paths, "application_evidence": evidence, "confirmed_facts": [],
        "uncertainties": ["Socket and log aggregates are observations; no authenticated business test was performed."],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only multi-source DNS probe")
    parser.add_argument("--domain", default="chatgpt.com")
    parser.add_argument("--version", action="version", version=f"Codex-LinkGuard {TOOL_VERSION}")
    parser.add_argument("--symptom", choices=sorted(SYMPTOM_PLANS), default="unspecified", help="Observed user symptom")
    parser.add_argument("--record-type", choices=["A", "AAAA"], action="append", dest="record_types")
    parser.add_argument("--doh", action="append", help="DoH endpoint, repeatable")
    parser.add_argument("--gateway", action="append", help="Gateway DNS IP, repeatable; defaults to system DNS servers")
    parser.add_argument("--proxy", help="HTTP proxy used for DoH sources")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--output", choices=["summary", "json", "markdown"], default="summary", help="summary is compact; json/markdown include full local results")
    parser.add_argument("--verbose-errors", action="store_true", help="Print detailed resolver errors to stderr")
    parser.add_argument("--link-probe", action="store_true", help="Run standalone TCP/TLS/HTTPS/WebSocket probes")
    parser.add_argument("--websocket-stack", choices=("auto", "rust", "node"), default="auto",
                        help="Select app stack diagnostic route for WebSocket symptoms")
    parser.add_argument("--egress", action="store_true", help="Explicitly allow optional public-IP endpoint probe for DNS mode")
    parser.add_argument("--websocket-path", default="/backend-api/wham/remote/control/", help="Codex WebSocket path")
    args = parser.parse_args()
    try:
        encode_qname(args.domain)
        if not all(re.fullmatch(r"[A-Za-z0-9_\-]+", label.encode("idna").decode("ascii")) for label in args.domain.rstrip(".").split(".")):
            raise ValueError("invalid DNS name")
        if args.timeout <= 0 or not math.isfinite(args.timeout):
            raise ValueError("timeout must be finite and positive")
        if args.proxy:
            validate_proxy_url(args.proxy)
        for gateway in args.gateway or []:
            ipaddress.ip_address(gateway)
        for endpoint in args.doh or DEFAULT_DOHS:
            parsed = urlsplit(endpoint)
            if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
                raise ValueError("DoH endpoint must be an HTTPS URL without credentials or query")
    except (ValueError, UnicodeError):
        parser.error("invalid domain, timeout, DoH endpoint or proxy; credentials are not accepted or echoed")

    record_types = list(dict.fromkeys(args.record_types or ["A", "AAAA"]))
    endpoints = args.doh or DEFAULT_DOHS
    observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if args.symptom in ("stream_disconnect", "websocket_failure"):
        report = websocket_diagnosis(args, observed_at)
        render_output(report, args.output)
        return exit_code(report["verdict"])
    results: list[Result] = []
    gateway_servers = args.gateway or dns_servers()

    for record_type in record_types:
        try:
            rcode, answers, elapsed = query_system(args.domain, record_type, args.timeout)
            results.append(make_result("system", "system_resolver", "system", "unknown", "unknown", "system", args.domain, record_type, status_from_rcode(rcode, answers), rcode, answers, elapsed, observed_at))
        except Exception as exc:
            results.append(make_result("system", "system_resolver", "system", "unknown", "unknown", "local", args.domain, record_type, "resolver_error", None, [], None, observed_at))
            if args.verbose_errors:
                print(f"system {record_type}: {type(exc).__name__}", file=sys.stderr)
            else:
                print(f"system {record_type}: resolver_error", file=sys.stderr)

        for gateway_index, gateway in enumerate(gateway_servers, start=1):
            try:
                rcode, answers, elapsed = query_udp_server(gateway, args.domain, record_type, args.timeout)
                status = status_from_rcode(rcode, answers)
                results.append(make_result(f"gateway-{gateway_index}", gateway, "udp53", "gateway", "direct", f"gateway:{gateway}", args.domain, record_type, status, rcode, answers, elapsed, observed_at))
            except Exception as exc:
                results.append(make_result(f"gateway-{gateway_index}", gateway, "udp53", "gateway", "direct", f"gateway:{gateway}", args.domain, record_type, "resolver_error", None, [], None, observed_at))
                if args.verbose_errors:
                    print(f"Gateway {gateway_index} {record_type}: {type(exc).__name__}", file=sys.stderr)
                else:
                    print(f"Gateway {gateway_index} {record_type}: resolver_error", file=sys.stderr)

        for index, endpoint in enumerate(endpoints, start=1):
            try:
                rcode, answers, elapsed = query_doh(endpoint, args.domain, record_type, args.timeout, args.proxy)
                path = "proxy" if args.proxy else "direct"
                host = urlsplit(endpoint).hostname or "unknown"
                group = f"proxy:{safe_proxy_url(args.proxy)}" if args.proxy else host
                status = status_from_rcode(rcode, answers)
                results.append(make_result(f"doh-{index}", host, "doh", path, path, group, args.domain, record_type, status, rcode, answers, elapsed, observed_at))
            except Exception as exc:
                results.append(make_result(f"doh-{index}", urlsplit(endpoint).hostname or "unknown", "doh", "proxy" if args.proxy else "direct", "proxy" if args.proxy else "direct", f"proxy:{safe_proxy_url(args.proxy)}" if args.proxy else (urlsplit(endpoint).hostname or "unknown"), args.domain, record_type, "resolver_error", None, [], None, observed_at))
                if args.verbose_errors:
                    print(f"DoH source {index} {record_type}: {type(exc).__name__}", file=sys.stderr)
                else:
                    print(f"DoH source {index} {record_type}: resolver_error", file=sys.stderr)

    link_results = probe_link(args.domain, args.timeout, args.proxy, args.websocket_path) if args.link_probe else []
    final_verdict, confidence, reasons = verdict(results, link_results)
    remediation = {
        "clean": "继续观察，不修改 DNS。",
        "answer_mismatch": "先排除 CDN、IPv4/IPv6、代理路径和缓存，再连续采样。",
        "fake_ip_suspected": "检查 Clash/代理的 Fake-IP、TUN 和 DNS 劫持状态，不要把地址写入 hosts。",
        "insufficient_evidence": "增加独立 DNS 源和连续采样，暂不修改系统配置。",
        "suspected_pollution": "连续三次采样复核，检查 DoH 路径与已知注入段；修复前备份配置并取得授权。",
        "blocked_after_dns": "DNS 一致但链路阻断，优先检查代理出口、TCP/TLS，不要改 DNS。",
    }.get(final_verdict, "检查对应诊断手册，获得授权前不修改网络配置。")
    if "direct_path_failed_proxy_path_not_failed" in reasons:
        remediation = "DNS 证据一致；直连失败、显式代理路径未见传输失败。检查实际应用是否绕过代理，不修改 DNS。"
    report = {
        "schema_version": SCHEMA_VERSION,
        "observed_at": observed_at,
        "tool_version": TOOL_VERSION,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "privacy_mode": "local",
        "symptom": args.symptom,
        "next_layers": symptom_plan(args.symptom),
        "verdict": final_verdict,
        "recommended_action": remediation,
        "confidence": confidence,
        "reason_codes": reasons,
        "dns_results": [asdict(item) for item in results],
        "confirmed_facts": [],
        "uncertainties": [
            "This probe does not prove GFW pollution without repeated independent samples and exclusion checks.",
            "Source independence is inferred from resolver operator and configured route; shared upstream or transparent interception is not proven absent.",
        ],
    }
    successful_doh = any(item.doh_verified for item in results)
    report["link_results"] = link_results
    report["path_evidence"] = collect_path_evidence(
        probe_path="proxy" if args.proxy else "direct",
        transport="doh",
        doh_success=successful_doh,
        proxy=args.proxy,
        include_egress=args.egress,
    )
    render_output(report, args.output)
    return exit_code(final_verdict)


if __name__ == "__main__":
    raise SystemExit(main())
