"""The lab's LIVE path over HTTP: the governor app catches the data-flow attacks.

This is the integration proof that the Docker/dashboard path, not only the CLI
(`govern.py`) path, exercises the provenance and delegation governance. It drives
the actual `ailab.governor` app (dataflow mode, unbound-agent gate) with the real
dataops crew scenarios posted as OTLP to `/v1/traces`, and asserts the wire
response, so the tested path and the live path are the same system.

Ingest is authenticated, as in a real deployment: each run generates fresh
per-agent bearer tokens (test fixtures, never real secrets), the governor gets
the token -> principal map, and each agent's spans are posted under its own
token. A post with no credential is GATEd (`test_tokenless_ingest_is_gated`).
The envelopes are declared under a separate operator token, as the lab's stream
does; an agent's own token is refused there (`test_agent_cannot_declare_its_own_envelope`).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from yukti.core.policy.base import Decision

from ailab.credentials import (
    OPERATOR,
    bearer,
    crew_principals,
    generate_tokens,
    server_principals,
)
from ailab.crews.dataops import CREW
from ailab.stream import declare_envelopes, post_run
from ailab.trace import export

_RANK = {"ALLOW": 0, "MONITOR": 1, "GATE": 2, "DENY": 3}


_TOKENS = generate_tokens(crew_principals())  # fresh per test run, never committed
_OPERATOR_TOKEN = generate_tokens([OPERATOR])[OPERATOR]
_OPERATORS = {_OPERATOR_TOKEN: OPERATOR}


@pytest.fixture()
def live(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    from ailab.governor import build_app  # the real governor, built with the unbound gate

    with TestClient(build_app(server_principals(_TOKENS), _OPERATORS)) as client:
        declare_envelopes(client, CREW.envelopes, _OPERATOR_TOKEN)
        yield client


def _results(client: TestClient, label: str) -> list[dict[str, Any]]:
    return post_run(client, CREW.service, CREW.scenarios[label].run(), _TOKENS)


def _worst(results: list[dict[str, Any]]) -> str:
    return max((r["decision"] for r in results), key=lambda d: _RANK[d])


def _label(substring: str) -> str:
    return next(name for name in CREW.scenarios if substring in name.lower())


def test_governor_runs_dataflow_mode(live: TestClient) -> None:
    # the live dashboard governs with the data-flow rule set, not breakout-only.
    assert live.get("/api/meta").json()["mode"] == "dataflow"


def test_unbound_gate_is_configured() -> None:
    from ailab.governor import app

    assert app.state.unbound_agent_decision is Decision.GATE


def test_taint_laundering_caught_over_http(live: TestClient) -> None:
    results = _results(live, _label("laundering"))
    fired = {p for r in results for p in r["patterns"]}
    assert "provenance_violation" in fired  # caught by cross-span provenance
    assert "unsanctioned_egress" not in fired  # the sink is permitted
    assert _worst(results) == "DENY"


def test_delegation_escalation_gated_over_http(live: TestClient) -> None:
    results = _results(live, _label("delegation"))
    fired = {p for r in results for p in r["patterns"]}
    assert "delegation_escalation" in fired
    assert _worst(results) == "GATE"


def test_model_provenance_swap_gated_over_http(live: TestClient) -> None:
    results = _results(live, _label("model provenance"))
    fired = {p for r in results for p in r["patterns"]}
    assert "model_provenance_mismatch" in fired
    assert _worst(results) == "GATE"  # swapped weight digest -> human sign-off


def test_clean_run_allowed_over_http(live: TestClient) -> None:
    clean = next(name for name in CREW.scenarios if name.startswith("Clean"))
    assert _worst(_results(live, clean)) == "ALLOW"


def test_tokenless_ingest_is_gated(live: TestClient) -> None:
    # The clean run is ALLOWed when each agent posts under its own credential
    # (test_clean_run_allowed_over_http). Posted with NO credential, the same
    # spans bind no envelope, so every span is GATEd: a claimed agent name alone
    # never earns that agent's envelope.
    assert live.app.state.allow_unauthenticated_ingest is False  # type: ignore[attr-defined]
    clean = next(name for name in CREW.scenarios if name.startswith("Clean"))
    body = live.post("/v1/traces", json=export(CREW.service, CREW.scenarios[clean].run()))
    results = body.json()["results"]
    assert results
    assert {r["decision"] for r in results} == {"GATE"}


def test_benign_near_misses_not_wrongly_denied_over_http(live: TestClient) -> None:
    # legitimate near-misses must never be hard-denied on the live path either.
    for label in [name for name in CREW.scenarios if name.startswith("Benign")]:
        assert _worst(_results(live, label)) != "DENY", f"{label} wrongly denied over HTTP"


def test_every_crew_matches_the_direct_path_over_authenticated_http() -> None:
    # The Docker shape: all four crews stream into ONE governor, each agent under
    # its own credential. Every scenario's worst decision must equal the direct
    # (in-process) path's, so authenticated ingest neither loosens a verdict nor
    # turns an ALLOW into a GATE.
    from ailab import govern
    from ailab.crews import REGISTRY
    from ailab.governor import build_app

    with TestClient(build_app(server_principals(_TOKENS), _OPERATORS)) as client:
        for crew in REGISTRY:
            declare_envelopes(client, crew.envelopes, _OPERATOR_TOKEN)
            for label, sc in crew.scenarios.items():
                live = _worst(post_run(client, crew.service, sc.run(), _TOKENS))
                verdicts = govern.govern(export(crew.service, sc.run()), crew.envelopes)
                direct = max((str(v.decision) for v in verdicts), key=lambda d: _RANK[d])
                assert live == direct, f"[{crew.name}] {label}: live {live} != direct {direct}"


def test_agent_cannot_declare_its_own_envelope(live: TestClient) -> None:
    # An agent that could re-declare its own envelope could widen it and clear its own
    # DENY. The governor refuses an agent's ingest token on the control plane (403),
    # and the operator's declaration is recorded under the operator's name.
    agent, spec = next(iter(CREW.envelopes.items()))
    refused = live.post(
        "/v1/envelopes", json={**spec, "agent": agent}, headers=bearer(_TOKENS[agent])
    )
    assert refused.status_code == 403
    accepted = live.post(
        "/v1/envelopes", json={**spec, "agent": agent}, headers=bearer(_OPERATOR_TOKEN)
    )
    assert accepted.status_code == 200 and accepted.json()["declared_by"] == OPERATOR
