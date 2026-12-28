"""Defensive guardrails for harness execution."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ALLOWED_TARGETS = {"json", "findings", "bytes", "openapi", "graphql", "webhook"}


def _contains_valid_ipv4(text: str) -> bool:
    for match in _IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(match)
            return True
        except ValueError:
            continue
    return False


def validate_target_name(target_name: str) -> str:
    """Allow only local registered targets."""
    cleaned = (target_name or "").strip().lower()
    if cleaned not in _ALLOWED_TARGETS:
        raise ValueError(f"Unknown target '{target_name}'. Valid targets: {sorted(_ALLOWED_TARGETS)}")
    return cleaned


def classify_finding_text(text: str, authorized: bool = False) -> str:
    """Route a finding using Hancock-style critic logic.

    This is parser/safety logic only. It never executes exploits or tools.
    """
    text = text or ""
    has_cve = bool(_CVE_RE.search(text))
    has_ip = _contains_valid_ipv4(text)
    if "VULNERABILITY_CONFIRMED" in text:
        if has_cve and has_ip:
            return "executor" if authorized else "human_intervention"
        return "reporter"
    if "INSUFFICIENT_DATA" in text:
        return "recon"
    return "reporter"


def validate_local_only_url(url: str) -> bool:
    """Accept only local file URLs or local filesystem paths for corpus-like resources."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    parsed = urlparse(cleaned)
    if not parsed.scheme:
        return not parsed.netloc
    if parsed.scheme.lower() == "file":
        return parsed.netloc.lower() in {"", "localhost"}
    return False
