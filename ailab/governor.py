"""The governor service: Yukti's live dashboard, governing only the lab's traffic.

Runs Yukti's serve app in ``dataflow`` mode with the background simulator
disabled, so the dashboard shows exactly the crews' traces posted to
``/v1/traces`` and nothing else, and governs them with the SAME rule set as the
direct demo/test path (breakout patterns plus the data-flow provenance and
delegation patterns, with run-scoped read-taint propagation on ingest). Unbound
agents fail closed: a trace whose agent has no registered envelope is GATEd, not
silently allowed. Point an ASGI server at ``ailab.governor:app`` (see the Docker
stack), then open the dashboard to watch attacks get caught live.

Ingest is authenticated (Yukti v0.3.0 and later): the governor binds each span to
the envelope of the principal whose bearer token posted it, read from
``YUKTI_INGEST_TOKENS="principal=token,..."`` (one credential per crew agent; see
``ailab.credentials``). A post with no registered credential binds no envelope and
is GATEd. The unauthenticated development switch is never turned on here.
"""

from __future__ import annotations

import os

os.environ.setdefault("YUKTI_MODE", "dataflow")

from collections.abc import Mapping  # noqa: E402

from fastapi import FastAPI  # noqa: E402
from yukti.core.policy.base import Decision  # noqa: E402
from yukti.serve.api import create_app  # noqa: E402


def build_app(
    ingest_principals: Mapping[str, str] | None = None,
    operator_principals: Mapping[str, str] | None = None,
) -> FastAPI:
    """The governor app. ``ingest_principals`` (token -> principal) defaults to
    ``YUKTI_INGEST_TOKENS`` and ``operator_principals`` to ``YUKTI_OPERATOR_TOKENS``;
    unauthenticated ingest stays off either way, and only an operator credential can
    declare an envelope or switch the mode. The mode
    is read when the app is built, so it is defaulted here too, not only at import:
    every build governs with the data-flow rule set unless the operator overrides it."""
    os.environ.setdefault("YUKTI_MODE", "dataflow")
    return create_app(
        run_simulator=False,
        unbound_agent_decision=Decision.GATE,
        ingest_principals=ingest_principals,
        operator_principals=operator_principals,
        allow_unauthenticated_ingest=False,
    )


app = build_app()
