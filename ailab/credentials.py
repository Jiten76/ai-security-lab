"""Per-agent ingest credentials for the live governor path.

Yukti (since v0.3.0) takes ingest identity from the platform, not from the span:
``/v1/traces`` binds the envelope registered for the AUTHENTICATED principal, a
bearer token the operator maps to an agent identity with
``YUKTI_INGEST_TOKENS="principal=token,..."``. A span's own
``gen_ai.agent.name`` is only a claim. A request with no registered credential
binds no envelope and is GATEd; a claim that differs from the authenticated
principal is floored at GATE (``identity_mismatch``).

So the lab provisions one credential per agent, named exactly as the agent's
envelope is registered, gives the whole map to the governor, and has each
exporter send ``Authorization: Bearer <token>`` for the agent whose spans it is
posting. Tokens are generated fresh (``secrets``), never committed: the Docker
stack reads them from a gitignored ``.env`` that ``python -m ailab.credentials``
writes, and the tests generate their own per run.

Declaring an envelope is not an agent's job. Yukti (since v0.5.0) takes envelope
declarations and mode switches only from an operator credential
(``YUKTI_OPERATOR_TOKENS="principal=token"``), separate from every agent's ingest
token, so an agent cannot widen its own envelope. The lab provisions one operator,
``lab-operator``, alongside the per-agent tokens.

    python -m ailab.credentials > .env    # fresh tokens for every crew agent + the operator
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterable, Mapping

TOKENS_ENV = "YUKTI_INGEST_TOKENS"
OPERATOR_ENV = "YUKTI_OPERATOR_TOKENS"
#: The one operator identity the lab declares its crews' envelopes as.
OPERATOR = "lab-operator"


def crew_principals() -> list[str]:
    """Every agent identity a crew registers an envelope for, in a stable order."""
    from ailab.crews import REGISTRY

    return sorted({agent for crew in REGISTRY for agent in crew.envelopes})


def generate_tokens(principals: Iterable[str]) -> dict[str, str]:
    """A fresh random bearer token per principal (``principal -> token``)."""
    return {p: secrets.token_urlsafe(32) for p in principals}


def format_tokens(tokens: Mapping[str, str]) -> str:
    """Render ``principal -> token`` in Yukti's ``YUKTI_INGEST_TOKENS`` syntax."""
    return ",".join(f"{p}={t}" for p, t in tokens.items())


def parse_tokens(raw: str) -> dict[str, str]:
    """Parse ``principal=token,...`` into ``principal -> token``. Split on the first
    ``=`` so a token may contain one, matching how the governor parses it."""
    out: dict[str, str] = {}
    for entry in raw.split(","):
        principal, sep, token = entry.strip().partition("=")
        if sep and principal.strip() and token.strip():
            out[principal.strip()] = token.strip()
    return out


def tokens_from_env() -> dict[str, str]:
    """The exporter's credentials, from ``YUKTI_INGEST_TOKENS`` (empty if unset)."""
    return parse_tokens(os.environ.get(TOKENS_ENV, ""))


def operator_token_from_env() -> str | None:
    """The lab operator's token, from ``YUKTI_OPERATOR_TOKENS`` (None if unset)."""
    return parse_tokens(os.environ.get(OPERATOR_ENV, "")).get(OPERATOR)


def server_principals(tokens: Mapping[str, str]) -> dict[str, str]:
    """The governor's side of the same map: ``token -> principal``."""
    return {t: p for p, t in tokens.items()}


def bearer(token: str) -> dict[str, str]:
    """The ``Authorization`` header an exporter sends for one principal."""
    return {"Authorization": f"Bearer {token}"}


def main() -> int:
    print(f"{TOKENS_ENV}={format_tokens(generate_tokens(crew_principals()))}")
    print(f"{OPERATOR_ENV}={format_tokens(generate_tokens([OPERATOR]))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
