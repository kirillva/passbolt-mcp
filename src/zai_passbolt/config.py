from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from zai_passbolt.secrets import require_private_file

SCOPES = frozenset({"passbolt:read", "passbolt:write", "passbolt:use"})


@dataclass(frozen=True)
class ServiceConfig:
    state_path: Path
    secret_path: Path
    bindings: Mapping[str, str] = field(default_factory=dict)
    account_id: str = "default"
    principal_id: str = "local-operator"
    public_key: str = ""
    issuer: str = "passbolt-operator"
    audience: str = "passbolt-mcp"
    local_scopes: frozenset[str] = frozenset({"passbolt:read"})
    passbolt_write_enabled: bool = False
    # "operator" (default): every write waits for passbolt-approval.
    # "auto": the operator pre-authorised writes, so the server records a standing
    # approval bound to the same digest and applies the write in one call.
    passbolt_write_approval: str = "operator"
    # Which layout passbolt_create_resource writes: "v5" (typed, encrypted metadata) or "v4"
    # (plaintext fields, no metadata keys needed — what this vault's own UI produces).
    passbolt_create_layout: str = "v5"
    passbolt_share_elicitation: str = "auto"
    passbolt_use_enabled: bool = False
    # Read-only posture for sinks. Off (default): the registry is trusted as
    # before and the pg sink keeps its SQL filters. On: use_secret refuses sinks
    # not marked read_only in the registry, and pg jobs are held to SELECT-only
    # with a read-only transaction.
    sink_read_only: bool = False
    passbolt_selection_ttl_seconds: int = 600
    enabled: bool = True
    # Requests per sliding 60s window; 0 disables the local quota (cooldown still applies).
    rate_limit: int = 10
    # Our own backoff after a provider timeout/transport failure (a 429 keeps the vault's own
    # Retry-After). Off by default: a slow request must not block the next one. Metadata reads stay
    # exempt when the operator lifted their quota.
    passbolt_failure_cooldown_seconds: int = 0
    max_concurrency: int = 1
    # Operator opt-in: metadata-only vault reads skip the sliding per-minute request quota.
    rate_limit_exempt_read_only: bool = False

    def __post_init__(self):
        if not all(
            isinstance(v, str) and 1 <= len(v) <= 256
            for v in (self.account_id, self.principal_id, self.issuer, self.audience)
        ):
            raise ValueError("bounded identity fields required")
        if not self.local_scopes <= SCOPES:
            raise ValueError("unknown scope")
        if (
            isinstance(self.rate_limit, bool)
            or not isinstance(self.rate_limit, int)
            or not 0 <= self.rate_limit <= 10
        ):
            raise ValueError("policy exceeds original default ceiling")
        for value, minimum, maximum in (
            (self.max_concurrency, 1, 1),
            (self.passbolt_selection_ttl_seconds, 60, 600),
            (self.passbolt_failure_cooldown_seconds, 0, 3_600),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError("policy exceeds original default ceiling")
        if not all(
            isinstance(v, bool)
            for v in (
                self.enabled,
                self.passbolt_write_enabled,
                self.passbolt_use_enabled,
                self.rate_limit_exempt_read_only,
            )
        ):
            raise ValueError("boolean runtime policy required")
        if self.passbolt_share_elicitation not in {"auto", "required", "off"}:
            # Fail at startup, not on the first approved share.
            raise ValueError("PASSBOLT_SHARE_ELICITATION must be auto, required or off")
        if self.passbolt_write_approval not in {"operator", "auto"}:
            raise ValueError("PASSBOLT_WRITE_APPROVAL must be operator or auto")
        if self.passbolt_create_layout not in {"v4", "v5"}:
            raise ValueError("PASSBOLT_CREATE_LAYOUT must be v4 or v5")
        copied = dict(self.bindings)
        if any(
            not isinstance(actor, str)
            or not 1 <= len(actor) <= 256
            or not isinstance(label, str)
            or re.fullmatch(r"[a-z][a-z0-9_]{0,31}", label) is None
            for actor, label in copied.items()
        ):
            raise ValueError("invalid server-owned vault binding")
        object.__setattr__(self, "bindings", MappingProxyType(copied))

    @classmethod
    def from_env(cls):
        secret = Path(os.environ.get("PASSBOLT_SECRET_FILE", ""))
        require_private_file(secret)
        binding_path = Path(os.environ.get("PASSBOLT_BINDINGS_FILE", ""))
        require_private_file(binding_path)
        bindings = json.loads(binding_path.read_text(encoding="utf-8"))
        if not isinstance(bindings, dict):
            raise ValueError("binding map required")
        public = os.environ.get("PASSBOLT_MCP_PUBLIC_KEY_FILE", "")

        def flag(name, default="false"):
            value = os.environ.get(name, default)
            if value not in {"true", "false"}:
                raise ValueError("boolean policy must be true or false")
            return value == "true"

        return cls(
            state_path=Path(os.environ.get("PASSBOLT_STATE_PATH", "state/passbolt.sqlite")),
            secret_path=secret,
            bindings=bindings,
            account_id=os.environ.get("PASSBOLT_ACCOUNT_ID", "default"),
            principal_id=os.environ.get("PASSBOLT_LOCAL_PRINCIPAL", "local-operator"),
            public_key=Path(public).read_text(encoding="utf-8") if public else "",
            issuer=os.environ.get("PASSBOLT_MCP_ISSUER", "passbolt-operator"),
            audience=os.environ.get("PASSBOLT_MCP_AUDIENCE", "passbolt-mcp"),
            local_scopes=frozenset(os.environ.get("PASSBOLT_LOCAL_SCOPES", "passbolt:read").split()),
            passbolt_write_enabled=flag("PASSBOLT_WRITE_ENABLED"),
            passbolt_write_approval=os.environ.get("PASSBOLT_WRITE_APPROVAL", "operator").strip().lower(),
            passbolt_create_layout=os.environ.get("PASSBOLT_CREATE_LAYOUT", "v5").strip().lower(),
            passbolt_share_elicitation=os.environ.get("PASSBOLT_SHARE_ELICITATION", "auto").strip().lower(),
            passbolt_use_enabled=flag("PASSBOLT_USE_ENABLED"),
            sink_read_only=flag("PASSBOLT_SINK_READ_ONLY"),
            enabled=flag("PASSBOLT_ENABLED", "true"),
            rate_limit=int(os.environ.get("PASSBOLT_RATE_LIMIT", "10")),
            passbolt_failure_cooldown_seconds=int(os.environ.get("PASSBOLT_FAILURE_COOLDOWN", "0")),
            rate_limit_exempt_read_only=flag("PASSBOLT_RATE_LIMIT_EXEMPT_READ_ONLY"),
            passbolt_selection_ttl_seconds=int(os.environ.get("PASSBOLT_SELECTION_TTL", "600")),
        )
