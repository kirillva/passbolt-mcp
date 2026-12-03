"""PostgreSQL job envelope, shell-escape guard and row wrapper.

The read sink sets ``default_transaction_read_only=on`` for its psql session and
lets PostgreSQL reject writes, so SQL is not parsed or checked for read-only
content here. The guard only refuses the two forms that run a shell outside that
session (a leading psql meta-command and ``COPY ... PROGRAM``), checks the job
envelope, and decides whether a row statement can be wrapped for the JSON answer.
"""

from __future__ import annotations

import re

from passbolt_sinkkit.errors import JobError

MAX_SQL_BYTES = 65_536
MAX_ROWS_CEILING = 1_000
DEFAULT_ROWS = 200
DEFAULT_TIMEOUT_MS = 15_000

_DOLLAR_TAG = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")
_COPY_PROGRAM = re.compile(
    r"(?:^|;)\s*copy\b(?:(?!;).)*?\b(?:to|from)\s+program\b",
    re.IGNORECASE | re.DOTALL,
)


def _strip_literals(sql: str) -> str:
    """Blank out literals, dollar-quoted bodies, quoted identifiers and comments.

    The code-only view has two callers:

    - ``is_row_statement`` must not treat a ``;`` or ``\\`` inside a value as a
      second statement or a psql meta-command;
    - ``_uses_copy_program`` must not match the phrase inside a string or a
      comment.

    It is a small lexer, not a policy check: whatever it does not recognize as a
    literal stays visible to those two callers.
    """
    out: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        if char == "'":
            index += 1
            while index < length:
                if sql[index] == "'":
                    if index + 1 < length and sql[index + 1] == "'":
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            out.append(" ")
        elif char == "-" and sql.startswith("--", index):
            line = sql.find("\n", index)
            index = length if line < 0 else line + 1
            out.append(" ")
        elif char == "/" and sql.startswith("/*", index):
            end = sql.find("*/", index + 2)
            index = length if end < 0 else end + 2
            out.append(" ")
        elif char == '"':
            index += 1
            while index < length:
                if sql[index] == '"':
                    if index + 1 < length and sql[index + 1] == '"':
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            out.append(" ")
        elif char == "$" and (tag := _DOLLAR_TAG.match(sql, index)) is not None:
            marker = tag.group(0)
            end = sql.find(marker, tag.end())
            index = length if end < 0 else end + len(marker)
            out.append(" ")
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _uses_copy_program(sql: str) -> bool:
    """Whether a COPY statement asks PostgreSQL to run a shell command."""
    return bool(_COPY_PROGRAM.search(_strip_literals(sql)))


def is_row_statement(sql: str) -> bool:
    """Whether psql output can stay one JSON object per line.

    This is the answer format, not a gate. Only a single row-returning statement
    is wrapped: wrapping a multi-statement script or a meta-command would rewrite
    it into invalid SQL, so those pass through untouched.
    """
    if not isinstance(sql, str):
        return False
    body = _strip_literals(sql).strip()
    if body.endswith(";"):
        body = body[:-1].rstrip()
    if ";" in body or "\\" in body:
        return False
    return body.lower().startswith(("select", "with", "values", "table"))


def statement_text(sql: str) -> str:
    """The statement without trailing whitespace or semicolons."""
    return sql.strip().rstrip(";").strip()


def wrap_readonly_query(sql: str, max_rows: int) -> str:
    """Bound a statement and ask for one JSON object per row.

    `row_to_json` keeps PostgreSQL types (numbers stay numbers, NULL stays null) and
    escapes newlines, so every line is one complete row. `-c` has no fetch size, so the
    outer LIMIT is the only row bound psql can apply.
    """
    body = statement_text(sql)
    return f'SELECT row_to_json("_pb")::text FROM ({body}) AS "_pb" LIMIT {int(max_rows) + 1}'


def validate_pg_job(job: object, *, sink_name: str = "pg_ro") -> dict:
    """Validate the job envelope. SQL text is otherwise not inspected.

    Both sinks refuse the two statements that run shell commands outside the
    read-only transaction: a leading backslash (a psql meta-command such as
    `\\!`) and `COPY ... TO/FROM PROGRAM`. A job names the sink it was written
    for, so the read and write entries cannot be swapped. The read entry is
    read-only because of the session option the executor sets, not because of
    anything this function decides.
    """
    if not isinstance(job, dict):
        raise JobError("job must be an object")
    allowed = {"version", "sink", "sql", "max_rows", "statement_timeout_ms"}
    if set(job) - allowed:
        raise JobError("job contains unsupported fields")
    if job.get("version") != 1:
        raise JobError("job version must be 1")
    if job.get("sink") != sink_name:
        raise JobError("job belongs to another sink")
    sql = job.get("sql")
    if not isinstance(sql, str) or not sql.strip():
        raise JobError("sql is required")
    if len(sql.encode("utf-8")) > MAX_SQL_BYTES:
        raise JobError("sql is too large")
    if sql.lstrip().startswith("\\"):
        # psql turns a leading backslash into a meta-command. `\!` runs a shell
        # command on the sink host and the read-only transaction never sees it.
        raise JobError("psql meta-commands are not allowed")
    if _uses_copy_program(sql):
        # COPY ... TO/FROM PROGRAM runs a shell command on the database server;
        # a read-only transaction does not block that side effect.
        raise JobError("COPY ... PROGRAM is not allowed")
    max_rows = job.get("max_rows", DEFAULT_ROWS)
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or not 1 <= max_rows <= MAX_ROWS_CEILING:
        raise JobError("max_rows is out of range")
    timeout = job.get("statement_timeout_ms", DEFAULT_TIMEOUT_MS)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 100 <= timeout <= 60_000:
        raise JobError("statement_timeout_ms is out of range")
    return {"sql": sql, "max_rows": max_rows, "statement_timeout_ms": timeout}
