import json
import random

import pytest

from peachfuzz_ai.guardrails import classify_finding_text, validate_local_only_url
from peachfuzz_ai.mutators.json_mutator import ATTACK_PAYLOADS, deep_nest, mutate_json, rand_str
from peachfuzz_ai.targets.json_loose import json_loose_target


def test_validate_local_only_url_hardening():
    assert validate_local_only_url("corpus/json_api/ask.json") is True
    assert validate_local_only_url("file:///tmp/corpus.json") is True
    assert validate_local_only_url("file://localhost/tmp/corpus.json") is True
    assert validate_local_only_url("") is False
    assert validate_local_only_url("   ") is False
    assert validate_local_only_url("//evil.example/payload.json") is False
    assert validate_local_only_url("file://evil.example/share/payload.json") is False
    assert validate_local_only_url("https://example.com/payload.json") is False


def test_classify_finding_text_rejects_invalid_ipv4_octets():
    bogus = "VULNERABILITY_CONFIRMED CVE-2026-12345 on 999.999.999.999"
    assert classify_finding_text(bogus, authorized=True) == "reporter"
    assert classify_finding_text(bogus, authorized=False) == "reporter"

    valid = "VULNERABILITY_CONFIRMED CVE-2026-12345 on 192.0.2.10"
    assert classify_finding_text(valid, authorized=True) == "executor"
    assert classify_finding_text(valid, authorized=False) == "human_intervention"


@pytest.mark.parametrize(
    ("payload", "exc_type"),
    [
        (b"[]", TypeError),
        (b"{}", KeyError),
        (b'{"endpoint": true}', TypeError),
        (b'{"endpoint": 42}', OverflowError),
        (b'{"endpoint": ["a"]}', TypeError),
        (b'{"endpoint": {"a": 1}}', TypeError),
        (b'{"endpoint": "javascript:alert(1)"}', ValueError),
        (b'{"endpoint": "JavaScript:alert(1)"}', ValueError),
        (b'{"endpoint": "http://127.0.0.1"}', PermissionError),
        (b'{"endpoint": "HTTPS://example.com"}', PermissionError),
        (b'{"endpoint": "//evil.example"}', PermissionError),
        (b'{"endpoint": "/../../etc/passwd"}', ValueError),
        (b'{"endpoint": "relative/path"}', ValueError),
    ],
)
def test_json_loose_target_rejects_unsafe_shapes(payload, exc_type):
    with pytest.raises(exc_type):
        json_loose_target(payload)


def test_json_loose_target_accepts_valid_payload():
    json_loose_target(b'{"endpoint": "/v1/workflows", "body": {"k": "v"}}')


def test_json_mutator_deterministic_and_valid_json():
    assert len(rand_str(12, rng=random.Random(1))) == 12
    nested = deep_nest(4)
    assert nested["endpoint"] == "/v1/workflows"
    assert isinstance(nested["body"], dict)

    rng1 = random.Random(42)
    rng2 = random.Random(42)
    seq1 = [mutate_json('{"endpoint": "/v1/test", "body": {}}', rng=rng1) for _ in range(30)]
    seq2 = [mutate_json('{"endpoint": "/v1/test", "body": {}}', rng=rng2) for _ in range(30)]
    assert seq1 == seq2
    for item in seq1:
        json.loads(item)

    # Also handles invalid JSON, list JSON, and scalar JSON gracefully
    for seed_payload in ["not-json", "[1, 2]", "123"]:
        out = mutate_json(seed_payload, rng=random.Random(99))
        json.loads(out)

    assert len(ATTACK_PAYLOADS) >= 10
