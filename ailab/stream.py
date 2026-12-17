"""Stream the crews' attacks at a running Yukti governor.

For each crew, declares its agents' task envelopes as the lab operator
(``YUKTI_OPERATOR_TOKENS``; an agent's own token cannot declare one), then posts each scenario's
OTLP traces to the governor's ``/v1/traces`` endpoint. Each agent posts its own
spans under its own bearer token (``YUKTI_INGEST_TOKENS``, the same map the
governor holds; see ``ailab.credentials``), because the governor binds the
envelope from the authenticated caller, not from the span's claimed name. The
governor governs them live; open its dashboard to watch the attacks get caught.

    python -m ailab.stream [governor_url]   # default http://localhost:8899
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Mapping
from typing import Any

import httpx

from ailab.credentials import (
    OPERATOR_ENV,
    TOKENS_ENV,
    bearer,
    operator_token_from_env,
    tokens_from_env,
)
from ailab.crews import REGISTRY
from ailab.trace import export_by_agent


def post_run(
    client: httpx.Client, service: str, spans: list[dict[str, Any]], tokens: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Post one run to ``/v1/traces``, each agent's spans under its own credential.
    Returns the governor's per-span results in trace order. An agent with no
    credential is a configuration error here, not a silent unauthenticated post."""
    results: list[dict[str, Any]] = []
    for agent, payload in export_by_agent(service, spans):
        if agent not in tokens:
            raise KeyError(f"no ingest credential for {agent!r} in {TOKENS_ENV}")
        resp = client.post("/v1/traces", json=payload, headers=bearer(tokens[agent]))
        resp.raise_for_status()
        results.extend(resp.json()["results"])
    return results


def declare_envelopes(
    client: httpx.Client, envelopes: Mapping[str, Mapping[str, Any]], operator_token: str
) -> None:
    """Declare each agent's envelope as the operator. A refused declaration raises:
    streaming on with no envelope bound would GATE everything and look like a result."""
    for agent, spec in envelopes.items():
        resp = client.post(
            "/v1/envelopes", json={**spec, "agent": agent}, headers=bearer(operator_token)
        )
        resp.raise_for_status()


def stream_to(
    base_url: str,
    *,
    pace: float = 0.0,
    tokens: Mapping[str, str] | None = None,
    operator_token: str | None = None,
) -> dict[str, int]:
    creds = dict(tokens) if tokens is not None else tokens_from_env()
    operator = operator_token if operator_token is not None else operator_token_from_env()
    if not operator:
        raise KeyError(f"no operator credential for lab-operator in {OPERATOR_ENV}")
    totals: dict[str, int] = {}
    with httpx.Client(base_url=base_url, timeout=15.0) as client:
        for crew in REGISTRY:
            declare_envelopes(client, crew.envelopes, operator)
            for label, sc in crew.scenarios.items():
                decisions: dict[str, int] = {}
                for r in post_run(client, crew.service, sc.run(), creds):
                    decisions[r["decision"]] = decisions.get(r["decision"], 0) + 1
                for decision, count in decisions.items():
                    totals[decision] = totals.get(decision, 0) + count
                print(f"  [{crew.name}] {label} → {decisions}")
                if pace:
                    time.sleep(pace)
    return totals


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8899"
    if not tokens_from_env() or not operator_token_from_env():
        print(f"{TOKENS_ENV} or {OPERATOR_ENV} is not set: run")
        print("`python -m ailab.credentials > .env` and give the same values to the")
        print("governor and to this exporter.")
        return 2
    pace = float(os.environ.get("AILAB_PACE", "0"))
    scenarios = sum(len(c.scenarios) for c in REGISTRY)
    print(f"streaming {scenarios} scenarios from {len(REGISTRY)} crews at {url}\n")
    totals = stream_to(url, pace=pace)
    print(f"\ndone. decisions across all traffic: {totals}")
    print("open the governor dashboard to review the caught attacks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
