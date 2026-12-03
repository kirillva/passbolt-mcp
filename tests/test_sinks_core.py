from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from zai_passbolt import adapter as adapter_module
from zai_passbolt.adapter import PassboltSinkDispatcher, _sink_target, parse_connection_note
from zai_passbolt.errors import safe_provider_error
from zai_passbolt.transport import ProviderConfigurationError, ProviderError

ROOT = Path(__file__).resolve().parents[1]
SINKS = ROOT / "examples" / "sinks"
sys.path.insert(0, str(SINKS))

from passbolt_sinkkit import runtime  # noqa: E402
from passbolt_sinkkit.envelope import parse_target  # noqa: E402
from passbolt_sinkkit.errors import (  # noqa: E402
    Denied,
    InputError,
    JobError,
    SinkError,
    exit_code_for,
)
from passbolt_sinkkit.executors import web as web_exec  # noqa: E402
from passbolt_sinkkit.guards import android as android_guard  # noqa: E402
from passbolt_sinkkit.guards import ssh as ssh_guard  # noqa: E402
from passbolt_sinkkit.guards import web as web_guard  # noqa: E402
from passbolt_sinkkit.guards.sql import validate_pg_job  # noqa: E402

PG_SCHEMES = frozenset({"postgresql", "postgres"})
WEB_SCHEMES = frozenset({"https"})


def require_symlinks(directory: Path) -> None:
    """Skip a test where the platform cannot create symlinks.

    Windows grants SeCreateSymbolicLinkPrivilege only to administrators or in
    Developer Mode; the symlink guards stay covered by the POSIX runs.
    """
    target = directory / ".symlink-probe-target"
    link = directory / ".symlink-probe-link"
    try:
        target.write_text("probe", encoding="utf-8")
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks are unavailable here: {exc}")
    finally:
        link.unlink(missing_ok=True)
        target.unlink(missing_ok=True)


def pg_target(uri: str, **kwargs: Any) -> dict[str, Any]:
    return _sink_target(
        uri, default_port=5432, default_database="postgres", schemes=PG_SCHEMES, **kwargs
    )


def ssh_target(uri: str, **kwargs: Any) -> dict[str, Any]:
    return _sink_target(
        uri, default_port=22, default_database=None, schemes=frozenset({"ssh"}), **kwargs
    )


def test_sink_target_defaults_and_explicit_port() -> None:
    assert _sink_target(
        "postgresql://db.example",
        default_port=5432,
        default_database="postgres",
        schemes=PG_SCHEMES,
    ) == {
        "uri": "postgresql://db.example",
        "scheme": "postgresql",
        "host": "db.example",
        "port": 5432,
        "path": "/",
        "database": "postgres",
    }
    explicit = _sink_target(
        "postgresql://db.example:6543/app",
        default_port=5432,
        default_database="postgres",
        schemes=PG_SCHEMES,
    )
    assert explicit["port"] == 6543 and explicit["database"] == "app"
    web = _sink_target(
        "https://portal.example/login", default_port=443, default_database=None, schemes=WEB_SCHEMES
    )
    assert web["port"] == 443 and web["path"] == "/login" and web["database"] is None


def test_sink_schemes_and_bare_host_are_per_sink() -> None:
    """postgres:// and ssh:// say the protocol; http(s) is only for the web sink."""
    with pytest.raises(ProviderConfigurationError, match="schemes"):
        pg_target("https://db.example:5432/app")
    with pytest.raises(ProviderConfigurationError, match="no scheme"):
        pg_target("db.example:5432/app")

    bare = pg_target("db.example:6543/app", allow_bare_host=True)
    assert (bare["host"], bare["port"], bare["database"]) == ("db.example", 6543, "app")
    bare_default = pg_target("dev-ws-v-07:443", allow_bare_host=True)
    assert bare_default["port"] == 443 and bare_default["database"] == "postgres"

    ssh = ssh_target("ssh://bastion.example")
    assert ssh["port"] == 22
    with pytest.raises(ProviderConfigurationError, match="path"):
        ssh_target("ssh://bastion.example/home")
    with pytest.raises(ProviderConfigurationError, match="credentials"):
        pg_target("user:pw@db.example:5432/app", allow_bare_host=True)


def test_connection_note_resolves_a_custom_record() -> None:
    target = parse_connection_note(
        """
        # lab database, address lives here instead of the URI
        scheme = postgresql
        host = dev-ws-v-02
        port = 6543
        database = app
        """,
        resource_uri="custom://lab",
        schemes=PG_SCHEMES,
        default_port=5432,
        default_database="postgres",
    )
    assert target == {
        "uri": "custom://lab",
        "scheme": "postgresql",
        "host": "dev-ws-v-02",
        "port": 6543,
        "path": "/",
        "database": "app",
        "source": "note",
    }

    web = parse_connection_note(
        "scheme=https\nhost=portal.example\npath=/login",
        resource_uri="custom://portal",
        schemes=WEB_SCHEMES,
        default_port=443,
        default_database=None,
    )
    assert (web["port"], web["path"], web["database"]) == (443, "/login", None)

    ssh = parse_connection_note(
        "scheme=ssh\nhost=bastion.example",
        resource_uri="custom://bastion",
        schemes=frozenset({"ssh"}),
        default_port=22,
        default_database=None,
    )
    assert ssh["port"] == 22 and ssh["path"] == "/"


@pytest.mark.parametrize(
    ("note", "database", "message"),
    [
        ("   ", None, "no connection note"),
        ("host=db", None, "scheme must be"),
        ("scheme=postgresql", "postgres", "no usable host"),
        ("scheme=postgresql\nhost=db\npassword=x", "postgres", "credentials stay"),
        ("scheme=postgresql\nhost=db\nsslmode=require", "postgres", "unknown key"),
        ("scheme=postgresql\nhost=db\nport=0", "postgres", "out of range"),
        ("scheme=postgresql\nhost=db\ndatabase=bad name", "postgres", "database name"),
        ("scheme=postgresql\nhost=db\npath=/x", "postgres", "expects database"),
        ("scheme=https\nhost=web\nscheme=https", None, "repeats scheme"),
        ("scheme=https\nhost=web\ndatabase=app", None, "expects path"),
        ("scheme=https\nhost=web\npath=../etc", None, "path is invalid"),
        ("scheme=ssh\nhost=b\npath=/home", None, "path for ssh"),
        ("scheme=https\nhost=web\n#" + "x" * 9000, None, "too large"),
    ],
)
def test_connection_note_rejects_unsafe_or_unclear_input(
    note: str, database: str | None, message: str
) -> None:
    with pytest.raises(ProviderConfigurationError, match=message):
        parse_connection_note(
            note,
            resource_uri="custom://x",
            schemes=WEB_SCHEMES | PG_SCHEMES | {"ssh"},
            default_port=443,
            default_database=database,
        )


def test_custom_uri_is_not_resolved_from_the_uri_itself() -> None:
    with pytest.raises(ProviderConfigurationError, match="note"):
        _sink_target("custom://lab", default_port=443, default_database=None, schemes=WEB_SCHEMES)


def test_dispatcher_resolves_a_custom_note(tmp_path: Path) -> None:
    registry = tmp_path / "sinks.json"
    python = str(Path(sys.executable).resolve())
    _registry(
        registry,
        {
            "pg_ro": {
                "kind": "secure_fill",
                "command": [python, "-c", "pass"],
                "executable_sha256": _sha256(Path(python)),
                "default_port": 5432,
                "default_database": "postgres",
                "uri_schemes": ["postgresql", "postgres"],
            }
        },
    )
    target = PassboltSinkDispatcher(registry).target_from_note(
        "pg_ro",
        "scheme=postgresql\nhost=dev-ws-v-02\nport=6543\ndatabase=app",
        "custom://lab",
    )
    assert (target["host"], target["port"], target["database"], target["source"]) == (
        "dev-ws-v-02",
        6543,
        "app",
        "note",
    )


def test_uri_schemes_default_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PASSBOLT_ALLOW_INSECURE_HTTP", raising=False)
    assert PassboltSinkDispatcher.uri_schemes({}) == frozenset({"https"})
    monkeypatch.setenv("PASSBOLT_ALLOW_INSECURE_HTTP", "1")
    assert PassboltSinkDispatcher.uri_schemes({}) == frozenset({"https", "http"})
    assert PassboltSinkDispatcher.uri_schemes({"uri_schemes": ["postgresql", "postgres"]}) == PG_SCHEMES
    for invalid in ([], ["ftp"], "https", [7]):
        with pytest.raises(ProviderError):
            PassboltSinkDispatcher.uri_schemes({"uri_schemes": invalid})
    assert PassboltSinkDispatcher.allow_bare_host({}) is False
    assert PassboltSinkDispatcher.allow_bare_host({"allow_bare_host": True}) is True
    with pytest.raises(ProviderError):
        PassboltSinkDispatcher.allow_bare_host({"allow_bare_host": "yes"})


def test_configuration_error_carries_an_actionable_hint() -> None:
    """Only our own configuration text reaches the caller; provider errors stay opaque."""
    error = safe_provider_error(
        "passbolt",
        ProviderConfigurationError(
            'Passbolt resource URI uses plain HTTP; store HTTPS or set "allow_insecure_uri": true'
        ),
    )
    assert error.error_code == "provider_configuration_invalid"
    assert "allow_insecure_uri" in error.envelope["hint"]

    opaque = safe_provider_error("passbolt", ProviderError("vault said: secret-token"))
    assert "hint" not in opaque.envelope
    assert "secret-token" not in str(opaque)


@pytest.mark.parametrize("uri", [None, "", "https://", "https://db.example?x=1", "https://db.example#f"])
def test_sink_target_rejects_unusable_uri(uri: str | None) -> None:
    with pytest.raises(ProviderError):
        _sink_target(uri, default_port=5432, default_database="postgres")


def test_envelope_parses_target_and_falls_back_to_url() -> None:
    target = parse_target(
        {"target": {"host": "DB.Example", "port": 5432, "path": "/app", "database": "app"}},
        default_port=5432,
        default_database="postgres",
    )
    assert target["host"] == "db.example" and target["database"] == "app"
    fallback = parse_target(
        {"target_url": "https://db.example:443/app"},
        default_port=5432,
        default_database="postgres",
    )
    assert fallback["port"] == 443 and fallback["database"] == "app"
    # A web record on plain HTTP keeps its own port instead of the sink default.
    lab = parse_target({"target_url": "http://lab.example/app"}, default_port=443, default_database=None)
    assert lab["host"] == "lab.example" and lab["port"] == 80
    with pytest.raises(SinkError):
        parse_target(
            {"target_url": "http://user:pass@lab.example/app"}, default_port=443, default_database=None
        )


def _registry(path: Path, sinks: dict[str, Any]) -> None:
    path.write_text(json.dumps({"version": 3, "sinks": sinks}), encoding="utf-8")
    path.chmod(0o600)


def _job_sink(tmp_path: Path, *, max_bytes: int = 4096) -> tuple[Path, Path]:
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    registry = tmp_path / "sinks.json"
    _registry(
        registry,
        {
            "pg_ro": {
                "kind": "secure_fill",
                "command": [sys.executable, "-c", "pass"],
                "executable_sha256": "0" * 64,
                "requires_job": True,
                "job_dir": str(jobs),
                "max_job_bytes": max_bytes,
            }
        },
    )
    return registry, jobs


def test_job_is_loaded_and_archived(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path)
    path = jobs / "abc123.json"
    path.write_text(json.dumps({"version": 1, "sink": "pg_ro", "sql": "select 1"}), encoding="utf-8")
    path.chmod(0o600)
    dispatcher = PassboltSinkDispatcher(registry)
    payload, digest = dispatcher.load_job("pg_ro", "abc123")
    assert payload["sql"] == "select 1" and len(digest) == 64
    dispatcher.archive_job("pg_ro", "abc123")
    assert not path.exists()
    assert list((jobs / "archive").iterdir())


def test_job_for_another_sink_is_rejected(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path)
    foreign = jobs / "foreign.json"
    foreign.write_text(json.dumps({"version": 1, "sink": "ssh_ops", "sql": "select 1"}), encoding="utf-8")
    foreign.chmod(0o600)
    with pytest.raises(PermissionError):
        PassboltSinkDispatcher(registry).load_job("pg_ro", "foreign")


def test_job_symlink_is_rejected(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path)
    target = tmp_path / "real.json"
    target.write_text(json.dumps({"version": 1, "sink": "pg_ro", "sql": "select 1"}), encoding="utf-8")
    require_symlinks(tmp_path)
    link = jobs / "linked.json"
    link.symlink_to(target)
    with pytest.raises(PermissionError):
        PassboltSinkDispatcher(registry).load_job("pg_ro", "linked")


def test_job_size_is_bounded(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path, max_bytes=16)
    big = jobs / "big.json"
    big.write_text(json.dumps({"sql": "select 1"}), encoding="utf-8")  # 20 bytes > max_bytes
    big.chmod(0o600)  # isolate the size rule from the POSIX mode rule
    with pytest.raises(PermissionError):
        PassboltSinkDispatcher(registry).load_job("pg_ro", "big")


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not exist on Windows")
def test_job_posix_permissions_are_bounded(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path)
    readable = jobs / "readable.json"
    readable.write_text(json.dumps({"sql": "select 1"}), encoding="utf-8")
    readable.chmod(0o644)
    with pytest.raises(PermissionError):
        PassboltSinkDispatcher(registry).load_job("pg_ro", "readable")


def test_job_mode_gate_is_skipped_off_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A group/other-readable job file is rejected on POSIX, allowed where ACLs are custody.

    ``_private_mode`` is the seam: it returns True on Windows, so the load must not
    depend on the 0o077 bits there.
    """
    registry, jobs = _job_sink(tmp_path)
    path = jobs / "abc123.json"
    path.write_text(json.dumps({"version": 1, "sink": "pg_ro", "sql": "select 1"}), encoding="utf-8")
    path.chmod(0o644)
    dispatcher = PassboltSinkDispatcher(registry)

    if os.name != "nt":
        with pytest.raises(PermissionError, match="permissions are unsafe"):
            dispatcher.load_job("pg_ro", "abc123")

    monkeypatch.setattr(adapter_module, "_private_mode", lambda mode: True)
    payload, digest = dispatcher.load_job("pg_ro", "abc123")
    assert payload["sql"] == "select 1" and len(digest) == 64


def test_sink_read_only_flag_comes_from_the_registry(tmp_path: Path) -> None:
    """A sink without a capability is treated as exec: an old registry cannot widen it."""
    registry = tmp_path / "sinks.json"
    _registry(
        registry,
        {
            "pg_ro": {
                "kind": "secure_fill",
                "command": [sys.executable, "-c", "pass"],
                "executable_sha256": "0" * 64,
                "capability": "query",
            },
            "pg_rw": {
                "kind": "secure_fill",
                "command": [sys.executable, "-c", "pass"],
                "executable_sha256": "0" * 64,
                "capability": "write",
            },
            "ssh_ops": {
                "kind": "secure_fill",
                "command": [sys.executable, "-c", "pass"],
                "executable_sha256": "0" * 64,
            },
        },
    )
    dispatcher = PassboltSinkDispatcher(registry)
    assert dispatcher.capability("pg_ro") == "query"
    assert dispatcher.capability("pg_rw") == "write"
    assert dispatcher.capability("ssh_ops") == "exec"  # absent: fail closed
    assert {item["sink_ref"]: item["capability"] for item in dispatcher.summary()} == {
        "pg_ro": "query",
        "pg_rw": "write",
        "ssh_ops": "exec",
    }


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes do not exist on Windows")
def test_job_requires_configured_private_directory(tmp_path: Path) -> None:
    registry, jobs = _job_sink(tmp_path)
    jobs.chmod(0o755)
    path = jobs / "abc123.json"
    path.write_text(json.dumps({"sql": "select 1"}), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(ProviderError):
        PassboltSinkDispatcher(registry).load_job("pg_ro", "abc123")


@pytest.mark.asyncio
async def test_delivery_envelope_is_derived_from_the_record_uri(tmp_path: Path) -> None:
    output = tmp_path / "envelope.json"
    registry = tmp_path / "sinks.json"
    python = str(Path(sys.executable).resolve())  # noqa: ASYNC240
    _registry(
        registry,
        {
            "pg_ro": {
                "kind": "secure_fill",
                "command": [
                    python,
                    "-c",
                    "import sys;open(sys.argv[1],'w').write(sys.stdin.read())",
                    str(output),
                ],
                "executable_sha256": _sha256(Path(python)),
                "default_port": 5432,
                "default_database": "postgres",
            }
        },
    )
    delivered = await PassboltSinkDispatcher(registry).deliver(
        "pg_ro",
        resource_id="33333333-3333-4333-8333-333333333333",
        username="operator",
        password="sink-only-value",
        target_url="https://db.example:443/app",
        job={"version": 1, "sql": "select 1"},
        job_sha256="a" * 64,
    )
    assert delivered is True
    envelope = json.loads(output.read_text(encoding="utf-8"))
    assert envelope["target"] == {
        "uri": "https://db.example:443/app",
        "scheme": "https",
        "host": "db.example",
        "port": 443,
        "path": "/app",
        "database": "app",
    }
    assert envelope["job_sha256"] == "a" * 64
    assert envelope["password"] == "sink-only-value"


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_pg_job_only_blocks_shell_escapes() -> None:
    """SQL text is not filtered, but psql and PostgreSQL shell escapes are refused."""
    for sql in (
        "select 1",
        "set role postgres",
        "select 1; drop table t",
        "copy (select 1) to stdout",
        "copy t to '/tmp/x'",
        "select 'copy (select 1) to program ''id''' as literal",
        "select $$copy (select 1) to program 'id'$$ as literal",
        "do $$ begin perform 1; end $$",
        "with x as (delete from t returning *) select * from x",
        "select * into new_table from t",
    ):
        assert validate_pg_job({"version": 1, "sink": "pg_ro", "sql": sql})["sql"] == sql

    for sql in ("\\! whoami", "  \\! whoami", "\\copy (select 1) to '/tmp/x'"):
        with pytest.raises(JobError, match="meta-commands"):
            validate_pg_job({"version": 1, "sink": "pg_ro", "sql": sql})
        with pytest.raises(JobError, match="meta-commands"):
            validate_pg_job({"version": 1, "sink": "pg_rw", "sql": sql}, sink_name="pg_rw")

    for sql in (
        "copy (select 1) to program 'id'",
        "copy t from program 'id'",
        "select 1; copy t to program 'id'",
        "copy t to /* comment */ program 'id'",
    ):
        with pytest.raises(JobError, match="COPY ... PROGRAM"):
            validate_pg_job({"version": 1, "sink": "pg_ro", "sql": sql})
        with pytest.raises(JobError, match="COPY ... PROGRAM"):
            validate_pg_job({"version": 1, "sink": "pg_rw", "sql": sql}, sink_name="pg_rw")


def test_pg_job_limits() -> None:
    job = validate_pg_job({"version": 1, "sink": "pg_ro", "sql": "select 1"})
    assert job["max_rows"] == 200 and job["statement_timeout_ms"] == 15_000
    with pytest.raises(JobError):
        validate_pg_job({"version": 1, "sink": "pg_ro", "sql": "select 1", "max_rows": 5000})
    with pytest.raises(JobError):
        validate_pg_job({"version": 1, "sink": "ssh_ops", "sql": "select 1"})


PROFILES = {
    "deploy": {
        "commands": [["systemctl", "status", "nginx"]],
        "upload_dirs": ["/opt/deploy"],
        "allow_overwrite": False,
        "allow_sudo": False,
        "max_bytes": 1024,
    }
}


def test_ssh_job_profile_allowlist() -> None:
    job = ssh_guard.validate_ssh_job(
        {
            "version": 1,
            "sink": "ssh_ops",
            "profile": "deploy",
            "commands": [["systemctl", "status", "nginx"]],
            "uploads": [{"local": "app.tgz", "remote": "/opt/deploy/app.tgz"}],
        },
        adhoc=False,
        profiles=PROFILES,
    )
    assert job["allow_overwrite"] is False and job["max_bytes"] == 1024
    with pytest.raises(SinkError):
        ssh_guard.validate_ssh_job(
            {
                "version": 1,
                "sink": "ssh_ops",
                "profile": "deploy",
                "commands": [["rm", "-rf", "/"]],
            },
            adhoc=False,
            profiles=PROFILES,
        )
    with pytest.raises(SinkError):
        ssh_guard.validate_ssh_job(
            {
                "version": 1,
                "sink": "ssh_ops",
                "profile": "deploy",
                "commands": [["systemctl", "status", "nginx"]],
                "uploads": [{"local": "app.tgz", "remote": "/etc/passwd"}],
            },
            adhoc=False,
            profiles=PROFILES,
        )
    with pytest.raises(SinkError):
        ssh_guard.validate_ssh_job(
            {
                "version": 1,
                "sink": "ssh_ops",
                "profile": "deploy",
                "commands": [["sudo", "systemctl", "restart", "nginx"]],
            },
            adhoc=False,
            profiles=PROFILES,
        )


def test_ssh_adhoc_allows_other_commands_but_requires_matching_sink() -> None:
    job = ssh_guard.validate_ssh_job(
        {"version": 1, "sink": "ssh_adhoc", "commands": [["uptime"]]},
        adhoc=True,
        profiles=None,
    )
    assert job["commands"] == [["uptime"]]
    with pytest.raises(JobError):
        ssh_guard.validate_ssh_job(
            {"version": 1, "sink": "ssh_ops", "commands": [["uptime"]]},
            adhoc=True,
            profiles=None,
        )
    with pytest.raises(SinkError):
        ssh_guard.validate_ssh_job(
            {"version": 1, "sink": "ssh_adhoc", "uploads": [{"local": "x", "remote": "/opt/x"}]},
            adhoc=True,
            profiles=None,
        )


def test_ssh_upload_root_containment(tmp_path: Path) -> None:
    root = tmp_path / "upload"
    root.mkdir(mode=0o700)
    inside = root / "app.tgz"
    inside.write_bytes(b"payload")
    assert ssh_guard.local_path("app.tgz", root) == inside
    outside = tmp_path / "secret"
    outside.write_bytes(b"payload")
    with pytest.raises(Denied):
        ssh_guard.local_path(str(outside), root)
    require_symlinks(root)
    link = root / "link"
    link.symlink_to(outside)
    with pytest.raises(Denied):
        ssh_guard.local_path("link", root)


def test_web_guard_is_data_driven() -> None:
    target = {"host": "a.example", "port": 443, "path": "/login"}
    assert web_guard.build_plan({}, target) == {"mode": "heuristic"}
    document = {
        "profiles": {
            "a": {
                "match": {"host": "a.example", "path_prefix": "/login"},
                "steps": [
                    {"action": "fill", "selector": "#user", "value_ref": "username"},
                    {"action": "press", "key": "Enter"},
                ],
            }
        }
    }
    plan = web_guard.build_plan(document, target)
    assert plan["mode"] == "profile" and plan["steps"][0]["selector"] == "#user"
    with pytest.raises(InputError):
        web_guard.validate_step({"action": "eval", "selector": "x"})
    with pytest.raises(InputError):
        web_guard.validate_step(
            {"action": "fill", "selector": "javascript:alert(1)", "value_ref": "username"}
        )
    with pytest.raises(InputError):
        web_guard.validate_step({"action": "press", "key": "F12"})
    with pytest.raises(InputError):
        web_guard.validate_step({"action": "fill", "selector": "#x", "value_ref": "secret"})


def test_login_outcome_requires_the_whole_login_pair_to_disappear() -> None:
    """Success is the login pair leaving the screen, not one field or a route change."""
    assert web_exec.login_outcome({"pwLeft": 0, "loginLeft": 0, "url": "https://a/app"}) == (
        "logged_in",
        "",
    )
    # A routing change with the form still on screen proves nothing.
    assert web_exec.login_outcome({"pwLeft": 1, "loginLeft": 1, "url": "https://a/app"})[0] == (
        "unconfirmed"
    )
    # The password hidden behind an overlay while the login field stays is not a sign-in.
    assert web_exec.login_outcome({"pwLeft": 0, "loginLeft": 1, "url": "https://a/#home"})[0] == (
        "unconfirmed"
    )
    assert "login field" in web_exec.login_outcome({"pwLeft": 0, "loginLeft": 1})[1]
    # The profile's own selector wins over the generic count (a filter named "User"
    # is not a login field, and vice versa).
    assert web_exec.login_outcome({"pwLeft": 0, "loginLeft": 3}, 0) == ("logged_in", "")
    assert web_exec.login_outcome({"pwLeft": 0, "loginLeft": 0}, 1)[0] == "unconfirmed"

    refused = web_exec.login_outcome(
        {
            "pwLeft": 1,
            "loginLeft": 1,
            "url": "https://a/#home",
            "dialog": "Ошибка авторизации Неверный логин или пароль OK",
        }
    )
    assert refused[0] == "rejected" and "Неверный логин" in refused[1]

    # A dialog that carries no refusal wording is not evidence of a rejection.
    assert web_exec.login_outcome({"pwLeft": 1, "loginLeft": 1, "dialog": "Сессия продлена"})[0] == (
        "unconfirmed"
    )
    # On the real stand the login window is listed before its message box, so reading the
    # first dialog only would miss the refusal entirely.
    ordered = web_exec.login_outcome(
        {
            "pwLeft": 1,
            "loginLeft": 1,
            "url": "http://demo/#home",
            "dialog": "Авторизация Логин: Пароль: Войти",
            "dialogs": [
                "Авторизация\nЛогин:\t\nПароль:\t\nВойти",
                "Ошибка авторизации\nНеверный логин или пароль\nOK",
            ],
        }
    )
    assert ordered[0] == "rejected" and "Неверный логин или пароль" in ordered[1]
    # An explicit alert counts even without auth wording; a challenge outranks both.
    assert web_exec.login_outcome({"pwLeft": 1, "loginLeft": 1, "alert": "server said no"})[0] == (
        "rejected"
    )
    assert web_exec.login_outcome({"pwLeft": 1, "loginLeft": 1, "mfa": True})[0] == "mfa"
    assert exit_code_for("rejected") == 8 and exit_code_for("unconfirmed") == 8


def test_build_plan_accepts_a_bounded_settle_window() -> None:
    def plan_with(settle: Any) -> dict[str, Any]:
        profile: dict[str, Any] = {
            "match": {"host": "a.example"},
            "steps": [{"action": "fill", "selector": "input[name=username]", "value_ref": "username"}],
        }
        if settle is not None:
            profile["settle_ms"] = settle
        return web_guard.build_plan({"profiles": {"a": profile}}, {"host": "a.example", "path": "/x"})

    assert plan_with(None).get("settle_ms") is None
    assert plan_with(12_000)["settle_ms"] == 12_000
    for rejected in (500, 90_000, "12000", True):
        with pytest.raises(InputError):
            plan_with(rejected)


def test_web_guard_requires_exactly_one_tab() -> None:
    target = {"host": "a.example", "port": 443, "path": "/login"}
    page = {"type": "page", "url": "https://a.example/login", "webSocketDebuggerUrl": "ws://x"}
    assert web_guard.pick_page([page], target) == page
    assert web_guard.pick_page([], target) is None
    other_port = {"type": "page", "url": "https://a.example:8443/login"}
    assert web_guard.pick_page([page, other_port], target) == page
    duplicate = {"type": "page", "url": "https://a.example/login?step=2"}
    with pytest.raises(web_guard.TargetError):
        web_guard.pick_page([page, duplicate], target)


def test_web_guard_follows_a_browser_upgrade_between_80_and_443() -> None:
    """A record stored as http can legitimately face a tab the browser upgraded."""
    http_target = {"host": "a.example", "port": 80, "path": "/login"}
    upgraded = {"type": "page", "url": "https://a.example/login", "webSocketDebuggerUrl": "ws://x"}
    assert web_guard.pick_page([upgraded], http_target) == upgraded
    https_target = {"host": "a.example", "port": 443, "path": "/login"}
    plain = {"type": "page", "url": "http://a.example/login", "webSocketDebuggerUrl": "ws://x"}
    assert web_guard.pick_page([plain], https_target) == plain
    exact_first = {"type": "page", "url": "http://a.example/login", "webSocketDebuggerUrl": "ws://p"}
    assert web_guard.pick_page([exact_first, upgraded], http_target) == exact_first
    # Any other port is a different target, never an upgrade.
    elsewhere = {"type": "page", "url": "https://a.example:8443/x"}
    assert web_guard.pick_page([elsewhere], http_target) is None


def test_web_guard_selects_a_tab_by_marker() -> None:
    target = {"host": "a.example", "port": 443, "path": "/app"}
    first = {
        "type": "page",
        "url": "https://a.example/app/?pb=u-one#/auth",
        "webSocketDebuggerUrl": "ws://one",
    }
    second = {
        "type": "page",
        "url": "https://a.example/app/?pb=u-two#/auth",
        "webSocketDebuggerUrl": "ws://two",
    }
    assert web_guard.pick_page([first, second], target, "u-one") == first
    assert web_guard.pick_page([first, second], target, "u-two") == second
    with pytest.raises(web_guard.TargetError):
        web_guard.pick_page([first, second], target, "u-three")
    with pytest.raises(web_guard.TargetError):
        web_guard.pick_page([first, second], target)


def test_web_executor_parses_cdp_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sink attaches to any local browser, so --cdp names candidates, not one URL."""
    monkeypatch.delenv(web_exec.CDP_PORTS_ENV, raising=False)
    scanned = web_exec.parse_endpoints(None)
    assert scanned[0] == "http://127.0.0.1:9222"
    assert scanned[-1] == "http://127.0.0.1:9232" and len(scanned) == 11
    assert web_exec.parse_endpoints("  ") == scanned
    assert web_exec.parse_endpoints("AUTO") == scanned
    assert web_exec.parse_endpoints("9322") == ["http://127.0.0.1:9322"]
    assert web_exec.parse_endpoints("localhost:9333, http://127.0.0.1:9222/") == [
        "http://localhost:9333",
        "http://127.0.0.1:9222",
    ]
    monkeypatch.setenv(web_exec.CDP_PORTS_ENV, "9400 9401")
    assert web_exec.parse_endpoints(None) == [
        "http://127.0.0.1:9400",
        "http://127.0.0.1:9401",
    ]
    with pytest.raises(InputError):
        web_exec.parse_endpoints(",")
    with pytest.raises(InputError):
        web_exec.parse_endpoints(",".join(str(9000 + index) for index in range(40)))


def test_web_executor_attaches_to_whichever_browser_holds_the_tab(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = {"host": "a.example", "port": 443, "path": "/login"}
    catalog = {
        "http://127.0.0.1:9222": [
            {"type": "page", "url": "https://other.example/", "webSocketDebuggerUrl": "ws://other"}
        ],
        "http://127.0.0.1:9322": [
            {
                "type": "page",
                "url": "https://a.example/login",
                "webSocketDebuggerUrl": "ws://wanted",
            }
        ],
    }

    def fake_list(endpoint: str) -> list[Any]:
        if endpoint not in catalog:
            raise urllib.error.URLError("connection refused")
        return catalog[endpoint]

    monkeypatch.setattr(web_exec, "_target_list", fake_list)
    endpoint, page = web_exec.attach(
        target, ["http://127.0.0.1:9222", "http://127.0.0.1:9322"]
    )
    assert endpoint == "http://127.0.0.1:9322"
    assert page["webSocketDebuggerUrl"] == "ws://wanted"


def test_web_executor_names_the_browsers_it_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    target = {"host": "a.example", "port": 443, "path": "/login"}

    def only_the_first_answers(endpoint: str) -> list[Any]:
        if endpoint.endswith("9222"):
            return [{"type": "page", "url": "https://other.example/"}]
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(web_exec, "_target_list", only_the_first_answers)
    with pytest.raises(web_exec.TargetError) as missing:
        web_exec.attach(target, ["http://127.0.0.1:9222", "http://127.0.0.1:9322"])
    message = str(missing.value)
    assert "9222" in message and "9322" not in message

    def nothing_answers(endpoint: str) -> list[Any]:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(web_exec, "_target_list", nothing_answers)
    with pytest.raises(SinkError) as unavailable:
        web_exec.attach(target, ["http://127.0.0.1:9322"])
    assert "9322" in str(unavailable.value)


def _install(tmp_path: Path, only: str = "login_fill,pg_ro") -> tuple[Path, Path, Path]:
    dest = tmp_path / "sinks"
    config = tmp_path / "sinks.json"
    state = tmp_path / "state"
    config.write_text(json.dumps({"sinks": {}, "policies": {"default": {}}}), encoding="utf-8")
    config.chmod(0o600)
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "install_sinks.py"),
            "--dest",
            str(dest),
            "--config",
            str(config),
            "--state",
            str(state),
            "--only",
            only,
            "--python",
            f"login_fill={sys.executable}",
            "--python",
            f"pg_ro={sys.executable}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return dest, config, state


def _install_once(
    tmp_path: Path, config: Path, dest: Path, *extra: str, only: str = "login_fill"
) -> dict[str, Any]:
    state = tmp_path / "state"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "install_sinks.py"),
            "--dest",
            str(dest),
            "--config",
            str(config),
            "--state",
            str(state),
            "--only",
            only,
            "--python",
            f"login_fill={sys.executable}",
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(config.read_text(encoding="utf-8"))


def test_install_sinks_pins_the_cdp_endpoint(tmp_path: Path) -> None:
    dest = tmp_path / "sinks"
    config = tmp_path / "sinks.json"
    config.write_text(json.dumps({"sinks": {}, "policies": {"default": {}}}), encoding="utf-8")
    config.chmod(0o600)

    document = _install_once(tmp_path, config, dest, "--cdp", "9322")
    assert document["sinks"]["login_fill"]["command"][-2:] == ["--cdp", "9322"]

    # A reinstall for an unrelated reason must not drop the pin: rebuilding the
    # command from defaults silently returned the sink to scanning 9222-9232.
    document = _install_once(tmp_path, config, dest)
    assert document["sinks"]["login_fill"]["command"][-2:] == ["--cdp", "9322"]

    # A different endpoint replaces it, and "auto" is how the pin is removed.
    document = _install_once(tmp_path, config, dest, "--cdp", "9223")
    assert document["sinks"]["login_fill"]["command"][-2:] == ["--cdp", "9223"]
    document = _install_once(tmp_path, config, dest, "--cdp", "auto")
    assert "--cdp" not in document["sinks"]["login_fill"]["command"]

    # Without any pin the sink keeps its own default: attach to whatever local
    # browser holds the tab, so a pinned port never becomes a hidden requirement.
    (tmp_path / "plain").mkdir()
    document = _install_once(
        tmp_path / "plain", tmp_path / "plain" / "sinks.json", tmp_path / "plain" / "sinks"
    )
    assert "--cdp" not in document["sinks"]["login_fill"]["command"]


def test_install_sinks_pins_entrypoint_and_bundle(tmp_path: Path) -> None:
    dest, config, state = _install(tmp_path)
    document = json.loads(config.read_text(encoding="utf-8"))
    assert document["version"] == 3
    for name, script in (("login_fill", "login_fill.py"), ("pg_ro", "pg_query.py")):
        sink = document["sinks"][name]
        assert sink["executable_sha256"] == _sha256(dest / script)
        assert len(sink["bundle_sha256"]) == 64
        # Cross-platform command: the interpreter comes first, the pinned script second.
        assert sink["command"][0] == sys.executable
        assert sink["command"][1] == str(dest / script)
        assert sink["executable_index"] == 1
    if os.name != "nt":
        # POSIX only: Windows has no mode bits, custody there is the profile ACL.
        assert stat.S_IMODE((dest / "login_fill.py").stat().st_mode) == 0o700
    assert (dest / "login_fill.py").read_text(encoding="utf-8").startswith(f"#!{sys.executable}")
    if os.name != "nt":
        assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert (state / "jobs").is_dir() and os.access(state / "upload", os.W_OK)


def test_bundle_hash_detects_package_tampering(tmp_path: Path) -> None:
    dest, config, _ = _install(tmp_path)
    document = json.loads(config.read_text(encoding="utf-8"))
    dispatcher = PassboltSinkDispatcher(config)
    dispatcher._command(document["sinks"]["login_fill"])
    (dest / "passbolt_sinkkit" / "guards" / "sql.py").write_text("# tampered\n", encoding="utf-8")
    with pytest.raises(ProviderError, match="bundle hash"):
        dispatcher._command(document["sinks"]["login_fill"])


def test_cli_reports_invalid_job_without_dependencies(tmp_path: Path) -> None:
    result_dir = tmp_path / "results"
    envelope = {
        "resource_id": "x",
        "username": "u",
        "password": "p",
        "target": {"host": "db", "port": 5432, "database": "postgres"},
        "job": {"version": 1, "sink": "pg_ro", "sql": "  "},
    }
    completed = subprocess.run(
        [sys.executable, str(SINKS / "pg_query.py"), "--result-dir", str(result_dir)],
        input=json.dumps(envelope),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 2
    payload = json.loads((result_dir / "pg_ro-last.json").read_text(encoding="utf-8"))
    assert payload["status"] == "invalid_job" and payload["exit_code"] == 2


def test_cli_read_entry_does_not_filter_sql(tmp_path: Path) -> None:
    """The read sink sends the text too; PostgreSQL's read-only transaction refuses it."""
    result_dir = tmp_path / "results"
    envelope = {
        "resource_id": "x",
        "username": "u",
        "password": "p",
        "target": {"host": "db", "port": 5432, "database": "postgres"},
        "job": {"version": 1, "sink": "pg_ro", "sql": "set role postgres"},
    }
    completed = subprocess.run(
        [sys.executable, str(SINKS / "pg_query.py"), "--result-dir", str(result_dir)],
        input=json.dumps(envelope),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 3
    payload = json.loads((result_dir / "pg_ro-last.json").read_text(encoding="utf-8"))
    assert payload["status"] != "invalid_job" and payload["sink"] == "pg_ro"


def test_cli_write_entry_accepts_the_same_job(tmp_path: Path) -> None:
    """The write sink is a separate entry (--write) with its own job name."""
    result_dir = tmp_path / "results"
    envelope = {
        "resource_id": "x",
        "username": "u",
        "password": "p",
        "target": {"host": "db", "port": 5432, "database": "postgres"},
        "job": {"version": 1, "sink": "pg_rw", "sql": "set role postgres"},
    }
    completed = subprocess.run(
        [sys.executable, str(SINKS / "pg_query.py"), "--result-dir", str(result_dir), "--write"],
        input=json.dumps(envelope),
        capture_output=True,
        text=True,
        check=False,
    )
    # The guard no longer refuses it; the (unreachable) database does.
    assert completed.returncode == 3
    payload = json.loads((result_dir / "pg_rw-last.json").read_text(encoding="utf-8"))
    assert payload["status"] != "invalid_job" and payload["sink"] == "pg_rw"


def test_cli_web_requires_a_matching_tab(tmp_path: Path) -> None:
    result_dir = tmp_path / "results"
    envelope = {
        "resource_id": "x",
        "username": "u",
        "password": "p",
        "target": {"host": "no-such-host.invalid", "port": 443, "path": "/"},
    }
    completed = subprocess.run(
        [sys.executable, str(SINKS / "login_fill.py"), "--result-dir", str(result_dir)],
        input=json.dumps(envelope),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode in {3, 9}
    payload = json.loads((result_dir / "login_fill-last.json").read_text(encoding="utf-8"))
    assert "password" not in json.dumps(payload)


def test_cli_composes_guard_executor_and_result(tmp_path: Path, monkeypatch) -> None:
    from passbolt_sinkkit import cli

    seen: dict[str, Any] = {}

    def fake_run(target, plan, values, **kwargs):
        seen.update(target=target, plan=plan, values=values)
        return {"status": "logged_in", "url": "https://a.example/home"}

    monkeypatch.setattr(cli.web_executor, "run", fake_run)
    monkeypatch.setattr(sys, "argv", [str(tmp_path / "login_fill.py")])
    envelope = {
        "username": "operator",
        "password": "sink-only-value",
        "target": {"host": "a.example", "port": 443, "path": "/login"},
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(envelope)))
    code = cli.main("web", ["--result-dir", str(tmp_path / "results")])
    assert code == 0
    assert seen["target"]["host"] == "a.example" and seen["values"]["username"] == "operator"
    payload = json.loads((tmp_path / "results" / "login_fill-last.json").read_text(encoding="utf-8"))
    assert payload["status"] == "logged_in" and payload["exit_code"] == 0
    assert "sink-only-value" not in json.dumps(payload)


def test_sink_package_has_no_import_side_effect_dependencies() -> None:
    module = importlib.util.find_spec("passbolt_sinkkit")
    assert module is not None


def test_command_pins_the_script_that_follows_the_interpreter(tmp_path: Path) -> None:
    python = str(Path(sys.executable).resolve())
    script = tmp_path / "sink.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    script.chmod(0o755)
    registry = tmp_path / "sinks.json"
    _registry(
        registry,
        {
            "shell": {
                "kind": "secure_fill",
                "command": [python, str(script)],
                "executable_index": 1,
                "executable_sha256": _sha256(script),
            }
        },
    )
    config = json.loads(registry.read_text(encoding="utf-8"))["sinks"]["shell"]
    assert PassboltSinkDispatcher(registry)._command(config) == [python, str(script)]

    broken = {**config, "executable_index": 5}
    with pytest.raises(ProviderError, match="executable index"):
        PassboltSinkDispatcher(registry)._command(broken)


@pytest.mark.parametrize("guard", ["web", "ssh", "android"])
def test_posix_mode_gates_do_not_apply_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: str
) -> None:
    module = {"web": web_guard, "ssh": ssh_guard, "android": android_guard}[guard]
    path = tmp_path / f"{guard}-profiles.json"
    path.write_text('{"profiles": {}}', encoding="utf-8")
    path.chmod(0o644)
    monkeypatch.setattr(runtime, "posix_mode_gate", lambda: True)
    with pytest.raises(Denied):
        module.load_profiles(str(path))
    monkeypatch.setattr(runtime, "posix_mode_gate", lambda: False)
    assert module.load_profiles(str(path)) == {}


def test_web_lock_falls_back_to_msvcrt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, int]] = []
    fake = type(
        "FakeMsvcrt",
        (),
        {
            "LK_LOCK": 2,
            "LK_UNLCK": 0,
            "locking": staticmethod(lambda fd, mode, count: calls.append((mode, count))),
        },
    )
    monkeypatch.setattr(runtime, "fcntl", None)
    monkeypatch.setattr(runtime, "msvcrt", fake)
    with open(tmp_path / "lock", "a+", encoding="utf-8") as handle:
        web_exec._lock(handle)
        web_exec._unlock(handle)
    assert [mode for mode, _ in calls] == [fake.LK_LOCK, fake.LK_UNLCK]
