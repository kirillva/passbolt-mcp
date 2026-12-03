from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SINKS = ROOT / "examples" / "sinks"
sys.path.insert(0, str(SINKS))

from passbolt_sinkkit import runtime  # noqa: E402
from passbolt_sinkkit.errors import JobError, RemoteFailure, SinkError, TargetError  # noqa: E402
from passbolt_sinkkit.executors import psql  # noqa: E402
from passbolt_sinkkit.guards.sql import (  # noqa: E402
    is_row_statement,
    statement_text,
    validate_pg_job,
    wrap_readonly_query,
)

TARGET = {"host": "db.example", "port": 5432, "path": "/", "database": "postgres", "scheme": "postgresql"}
PASSWORD = "s3cr:et\\pw"


class _FakeProcess:
    """Just enough of Popen for the executor: pipe handles plus kill/wait."""

    def __init__(self, stdout: bytes, stderr: bytes, code: int) -> None:
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode = code
        self.killed = False

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


class FakePsql:
    """A psql stand-in that records argv/env/passfile and replays canned output.

    It replaces the subprocess layer instead of executing a script: a POSIX
    shebang script is not a runnable image on Windows (CreateProcess answers
    WinError 193), and the executor logic under test is platform independent.
    """

    def __init__(
        self,
        *,
        rows: list[dict[str, Any]],
        code: int,
        stderr: str,
        huge: bool,
    ) -> None:
        self.rows, self.code, self.stderr, self.huge = rows, code, stderr, huge
        self.calls: list[dict[str, Any]] = []
        self.binary: Path | None = None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = types.SimpleNamespace(
            DEVNULL=subprocess.DEVNULL,
            PIPE=subprocess.PIPE,
            SubprocessError=subprocess.SubprocessError,
            TimeoutExpired=subprocess.TimeoutExpired,
            run=self.run,
            Popen=self.popen,
        )
        monkeypatch.setattr(psql, "subprocess", fake)

    def run(self, argv: list[str], **kwargs: Any) -> Any:
        if "--version" in argv:
            return types.SimpleNamespace(
                stdout="psql (PostgreSQL) 18.6 (fake)", stderr="", returncode=0
            )
        # The column probe only matters when the query returned no rows.
        return types.SimpleNamespace(stdout=b"", stderr=b"", returncode=1)

    def popen(self, argv: list[str], *, env: dict[str, str] | None = None, **kwargs: Any) -> _FakeProcess:
        environment = env or {}
        entry: dict[str, Any] = {"argv": list(argv)}
        for key in ("PGPASSFILE", "PGOPTIONS", "PGSSLMODE", "PGPASSWORD", "PGCONNECT_TIMEOUT", "PGAPPNAME"):
            entry[key] = environment.get(key)
        path = environment.get("PGPASSFILE")
        if path:
            entry["passfile_mode"] = stat.S_IMODE(os.stat(path).st_mode)
            entry["passfile"] = Path(path).read_text(encoding="utf-8")
            entry["passfile_path"] = path
        self.calls.append(entry)
        if self.code:
            return _FakeProcess(b"", self.stderr.encode("utf-8"), self.code)
        if self.huge:
            return _FakeProcess(b'{"blob":"' + b"x" * (2 * 1024 * 1024) + b'"}\n', b"", 0)
        payload = b"".join((json.dumps(row) + "\n").encode("utf-8") for row in self.rows)
        return _FakeProcess(payload, b"", 0)


def fake_psql(
    tmp_path: Path,
    *,
    rows: list[dict[str, Any]] | None = None,
    code: int = 0,
    huge: bool = False,
    stderr: str = "",
    monkeypatch: pytest.MonkeyPatch,
) -> FakePsql:
    """Create an executable path for psql_path() and install the recording fake."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    binary = tmp_path / "psql"
    binary.write_text("", encoding="utf-8")
    binary.chmod(0o700)
    fake = FakePsql(rows=rows or [], code=code, stderr=stderr, huge=huge)
    fake.install(monkeypatch)
    fake.binary = binary
    return fake


def test_query_keeps_the_password_off_argv_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_psql(
        tmp_path,
        rows=[{"id": 1, "name": "one"}, {"id": 2, "name": None}],
        monkeypatch=monkeypatch,
    )

    result = psql.query(
        TARGET,
        "postgres",
        PASSWORD,
        "select id, name from t",
        max_rows=10,
        statement_timeout_ms=5000,
        sslmode="require",
        psql=str(fake.binary),
    )

    assert result["columns"] == ["id", "name"]
    assert result["rows"] == [[1, "one"], [2, None]]
    assert result["row_count"] == 2 and result["truncated"] is False
    assert result["format"] == "json-rows" and "18.6" in result["psql_version"]

    [entry] = fake.calls
    argv = entry["argv"]
    assert PASSWORD not in " ".join(argv)
    for flag in ("-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-A", "-t"):
        assert flag in argv
    assert argv[argv.index("-h") + 1] == "db.example"
    assert argv[argv.index("-p") + 1] == "5432"
    assert argv[argv.index("-U") + 1] == "postgres"
    assert argv[argv.index("-d") + 1] == "postgres"
    wrapped = argv[argv.index("-c") + 1]
    assert wrapped.startswith('SELECT row_to_json("_pb")::text FROM (select id, name from t)')
    assert wrapped.endswith("LIMIT 11")

    assert entry["PGPASSWORD"] is None
    assert "default_transaction_read_only=on" in entry["PGOPTIONS"]
    assert "statement_timeout=5000" in entry["PGOPTIONS"]
    assert entry["PGSSLMODE"] == "require"
    assert entry["PGAPPNAME"] == "passbolt-mcp-pg_ro"

    # One line, this connection only, and gone after the call.
    if runtime.posix_mode_gate():
        # Windows reports 0666 for every file; custody there is the profile ACL.
        assert entry["passfile_mode"] == 0o600
    assert entry["passfile"].strip() == "db.example:5432:postgres:postgres:s3cr\\:et\\\\pw"
    assert not Path(entry["passfile_path"]).exists()
    assert not Path(entry["passfile_path"]).parent.exists()


def run_query(
    binary: Path | None, sql: str = "select 1", *, max_rows: int = 10, read_only: bool = True
) -> dict[str, Any]:
    return psql.query(
        TARGET,
        "postgres",
        PASSWORD,
        sql,
        max_rows=max_rows,
        statement_timeout_ms=1000,
        psql=str(binary),
        read_only=read_only,
    )


def test_query_maps_psql_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for code, expected in ((2, TargetError), (3, RemoteFailure), (1, SinkError)):
        fake = fake_psql(tmp_path / f"code-{code}", code=code, monkeypatch=monkeypatch)
        with pytest.raises(expected):
            run_query(fake.binary)

    wrapper = fake_psql(
        tmp_path / "wrapper",
        code=1,
        stderr="Error: You must install at least one postgresql-client-<version> package\n",
        monkeypatch=monkeypatch,
    )
    with pytest.raises(RemoteFailure, match="versioned client"):
        run_query(wrapper.binary)

    # psql 18 reports a server-side SQL error (read-only refusal, timeout) as exit 1.
    refused = fake_psql(
        tmp_path / "refused",
        code=1,
        stderr="ERROR:  cannot execute UPDATE in a read-only transaction\n",
        monkeypatch=monkeypatch,
    )
    with pytest.raises(RemoteFailure, match="query failed"):
        run_query(refused.binary, "update t set n = 1")


def test_query_bounds_rows_and_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_psql(
        tmp_path / "rows", rows=[{"n": 1}, {"n": 2}, {"n": 3}], monkeypatch=monkeypatch
    )
    result = run_query(fake.binary, "select n", max_rows=2)
    assert result["row_count"] == 2 and result["truncated"] is True

    huge_fake = fake_psql(tmp_path / "huge", huge=True, monkeypatch=monkeypatch)
    huge = run_query(huge_fake.binary, "select n", max_rows=2)
    assert huge["truncated"] is True and huge["row_count"] <= 2


def test_query_skips_the_read_only_filters_in_write_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The write sink runs the statement as given; the read sink is a different entry."""
    fake = fake_psql(tmp_path, monkeypatch=monkeypatch)

    result = run_query(fake.binary, "update t set n = 1", read_only=False)

    [entry] = fake.calls
    assert entry["argv"][entry["argv"].index("-c") + 1] == "update t set n = 1"
    assert "default_transaction_read_only" not in entry["PGOPTIONS"]
    assert "statement_timeout=1000" in entry["PGOPTIONS"]
    assert result["read_only"] is False


def test_query_passes_non_row_sql_in_read_only_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read-only session is the gate; the executor does not rewrite the text."""
    fake = fake_psql(tmp_path, monkeypatch=monkeypatch)

    run_query(fake.binary, "update t set n = 1", read_only=True)

    [entry] = fake.calls
    assert entry["argv"][entry["argv"].index("-c") + 1] == "update t set n = 1"
    assert "default_transaction_read_only=on" in entry["PGOPTIONS"]


def test_query_wraps_a_select_even_in_write_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wrapper is the answer format here, not a safety gate."""
    fake = fake_psql(tmp_path, rows=[{"n": 1}], monkeypatch=monkeypatch)

    result = run_query(fake.binary, "select n from t", read_only=False)

    [entry] = fake.calls
    assert entry["argv"][entry["argv"].index("-c") + 1].startswith('SELECT row_to_json("_pb")')
    assert result["rows"] == [[1]] and result["read_only"] is False


def test_psql_path_refuses_unsafe_binaries(tmp_path: Path) -> None:
    if not runtime.posix_mode_gate():
        pytest.skip("POSIX mode bits and the exec bit do not exist on Windows")

    not_executable = tmp_path / "psql"
    not_executable.write_text("#!/bin/sh\n", encoding="utf-8")
    not_executable.chmod(0o600)
    with pytest.raises(RemoteFailure):
        psql.psql_path(str(not_executable))

    world_writable = tmp_path / "psql-world"
    world_writable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    world_writable.chmod(0o707)
    with pytest.raises(RemoteFailure, match="world-writable"):
        psql.psql_path(str(world_writable))

    with pytest.raises(RemoteFailure):
        psql.psql_path(str(tmp_path / "missing"))


def test_psql_path_mode_gate_follows_the_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "psql"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o707)

    monkeypatch.setattr(runtime, "posix_mode_gate", lambda: False)
    assert psql.psql_path(str(binary)) == str(binary.resolve())

    monkeypatch.setattr(runtime, "posix_mode_gate", lambda: True)
    with pytest.raises(RemoteFailure, match="world-writable"):
        psql.psql_path(str(binary))


def make_environment(tmp_path: Path) -> dict[str, str]:
    return psql._environment(
        passfile=tmp_path / "pgpass",
        statement_timeout_ms=1000,
        sslmode="require",
        sslrootcert=None,
        appname="passbolt-mcp-pg_ro",
    )


def test_environment_keeps_windows_system_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without SystemRoot/windir, libpq's name resolution fails on Windows and every
    # connection reads as "database connection failed"; the system paths are the one
    # part of the caller environment psql needs.
    monkeypatch.setattr(runtime, "is_windows", lambda: True)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("windir", r"C:\Windows")
    monkeypatch.setenv("TEMP", r"C:\Temp")
    monkeypatch.setenv("PGPASSWORD", "must-not-reach-psql")

    env = make_environment(tmp_path)
    assert env["SystemRoot"] == r"C:\Windows"
    assert env["windir"] == r"C:\Windows"
    assert env["TEMP"] == r"C:\Temp"
    assert "PGPASSWORD" not in env
    assert env["PGPASSFILE"] == str(tmp_path / "pgpass")


def test_environment_skips_windows_paths_elsewhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runtime, "is_windows", lambda: False)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")

    assert "SystemRoot" not in make_environment(tmp_path)


def test_psql_path_unwraps_the_distribution_wrapper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    version_dir = tmp_path / "postgresql" / "18" / "bin"
    version_dir.mkdir(parents=True)
    real = version_dir / "psql"
    real.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    real.chmod(0o755)

    wrapper = tmp_path / "pg_wrapper"
    wrapper.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    wrapper.chmod(0o755)
    probe = tmp_path / ".symlink-probe"
    try:
        probe.symlink_to(wrapper)
    except (OSError, NotImplementedError) as exc:
        # Windows grants SeCreateSymbolicLinkPrivilege only to administrators or in
        # Developer Mode; the wrapper branch stays covered by the POSIX runs.
        pytest.skip(f"symlinks are unavailable here: {exc}")
    finally:
        probe.unlink(missing_ok=True)
    link = tmp_path / "psql"
    link.symlink_to(wrapper)

    monkeypatch.setattr(psql, "_versioned_psql", lambda: real)
    assert psql.psql_path(str(link)) == str(real.resolve())

    monkeypatch.setattr(psql, "_versioned_psql", lambda: None)
    with pytest.raises(RemoteFailure, match="versioned client"):
        psql.psql_path(str(link))


def test_wrapper_bounds_a_row_statement_as_json() -> None:
    assert wrap_readonly_query("select 1;", 5) == (
        'SELECT row_to_json("_pb")::text FROM (select 1) AS "_pb" LIMIT 6'
    )
    # The wrapper has to stay valid for every shape row detection accepts.
    for body in ("select 1", "with x as (select 1) select * from x", "values (1)", "table pg_class"):
        wrapped = wrap_readonly_query(body, 10)
        assert wrapped.startswith('SELECT row_to_json("_pb")::text FROM (')
        assert wrapped.endswith("LIMIT 11")


def test_statement_text_drops_trailing_semicolons() -> None:
    assert statement_text("  select 1;  ") == "select 1"
    assert statement_text("select 1;;") == "select 1"


def test_pg_job_envelope_does_not_inspect_sql() -> None:
    """Both sinks accept SQL as written except the two shell escapes."""
    job = {
        "version": 1,
        "sink": "pg_ro",
        "sql": "update core.t set n = 1",
        "max_rows": 5,
        "statement_timeout_ms": 1000,
    }
    wide_open = (
        "update core.t set n = 1",
        "delete from t; delete from u",
        "set role postgres",
        "create function f() returns void as $$ begin perform 1; end $$ language plpgsql",
    )
    for sql in wide_open:
        assert validate_pg_job({**job, "sql": sql})["sql"] == sql
        assert (
            validate_pg_job({**job, "sql": sql, "sink": "pg_rw"}, sink_name="pg_rw")["sql"]
            == sql
        )

    for sql in ("\\! whoami", "  \\! whoami", "\\o /tmp/out"):
        with pytest.raises(JobError, match="meta-commands"):
            validate_pg_job({**job, "sql": sql})

    for sql in ("copy (select 1) to program 'id'", "copy t from program 'id'"):
        with pytest.raises(JobError, match="COPY ... PROGRAM"):
            validate_pg_job({**job, "sql": sql})

    # A job names the sink it was written for, so the two entries cannot be swapped.
    with pytest.raises(JobError, match="another sink"):
        validate_pg_job({**job, "sink": "pg_rw"})
    with pytest.raises(JobError, match="another sink"):
        validate_pg_job({**job, "sql": "select 1"}, sink_name="pg_rw")

    # The envelope is validated in both modes.
    with pytest.raises(JobError):
        validate_pg_job({**job, "sql": "  "})
    with pytest.raises(JobError):
        validate_pg_job({**job, "sql": "  ", "sink": "pg_rw"}, sink_name="pg_rw")


def test_row_format_detection_is_not_a_gate() -> None:
    assert is_row_statement("select 1")
    assert is_row_statement("-- note\nselect 1;")
    # Values are not statements: the literal must not disable the wrapper.
    assert is_row_statement("select ';' as mark")
    assert is_row_statement("select 'copy (select 1) to program' as text")
    assert not is_row_statement("select 1; delete from t")
    assert not is_row_statement("\\! whoami")
    assert not is_row_statement("update t set n = 1")
