"""Structured JSON mutator for loose-target fuzzing."""
from __future__ import annotations

import json
import random
import string

ATTACK_PAYLOADS = [
    {"endpoint": "../../etc/passwd"},
    {"endpoint": "//evil.example"},
    {"endpoint": "http://127.0.0.1"},
    {"endpoint": "javascript:alert(1)"},
    {"endpoint": ""},
    {"endpoint": None},
    {"endpoint": 123},
    {"endpoint": True},
    {"endpoint": ["nested", "list"]},
    {"endpoint": {"deep": "object"}},
]


def rand_str(length: int = 8, rng: random.Random | None = None) -> str:
    chooser = rng or random
    return "".join(chooser.choices(string.ascii_letters + string.digits + "/._-", k=length))


def deep_nest(depth: int = 10) -> dict[str, object]:
    root: dict[str, object] = {"endpoint": "/v1/workflows"}
    cur: dict[str, object] = root
    for i in range(depth):
        child: dict[str, object] = {"level": i}
        cur["body"] = child
        cur = child
    return root


def mutate_json(payload: str, rng: random.Random | None = None) -> str:
    chooser = rng or random
    try:
        data = json.loads(payload)
    except (json.JSONDecodeError, TypeError):
        data = {"endpoint": (payload[:32] if isinstance(payload, str) else "") or "/v1/workflows"}

    roll = chooser.random()

    # Inject known boundary/attack payloads
    if roll < 0.25:
        return json.dumps(chooser.choice(ATTACK_PAYLOADS))

    # Deep nesting (parser stress)
    if roll < 0.45:
        return json.dumps(deep_nest(chooser.randint(5, 20)))

    # Structured mutation
    if isinstance(data, dict):
        data[rand_str(rng=chooser)] = rand_str(rng=chooser)

        if "endpoint" in data:
            data["endpoint"] = chooser.choice(
                [
                    rand_str(rng=chooser),
                    "",
                    None,
                    123,
                    True,
                    ["bad"],
                    {"bad": "shape"},
                ]
            )

        for k in list(data.keys()):
            if chooser.random() < 0.2:
                data[k] = chooser.choice([rand_str(rng=chooser), None, 0, [], {}, True])

    elif isinstance(data, list):
        data.append(chooser.choice([rand_str(rng=chooser), None, 0, {}, []]))

    else:
        data = {"endpoint": data}

    return json.dumps(data)
