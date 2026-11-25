"""External anchor file primitives (docs/security-hardening/05-anchor-recovery.md).

The anchor is an append-only JSONL file on a volume the database never mounts. One
line per signed checkpoint. This module only touches files; every MUTATING function
must be called while the caller holds the audit advisory lock (app/audit/service.py),
which serialises all writers, recoveries and the verifier's snapshot phase across
processes and workers.

Write protocol for a checkpoint (inside the locked DB transaction):

  1. INTENT   ``<anchor>.intent`` is written to a temp file, fsynced, renamed into
              place and the directory fsynced. It records the base offset (file size
              before the append), a digest of the line that ends at that offset and
              the full signed entry. Rename makes the intent all-or-nothing.
  2. APPEND   the line is appended with O_APPEND and fsynced. On ANY error the bytes
              written past ``base`` are truncated away (``ftruncate`` + fsync) and the
              error propagates; the intent stays as a record of the failed attempt.
  3. COMMIT   the database transaction commits (caller).
  4. CLEAR    the intent is unlinked (best-effort; a leftover is resolved later).

A leftover intent tells the next lock holder exactly what was in flight, so torn
appends are repairable WITHOUT trusting the file blindly: the only bytes ever removed
automatically are a trailing fragment that (a) contains no newline, (b) starts at the
recorded base, (c) is a strict prefix of the signed line in the intent and (d) whose
checkpoint is absent from the database. A complete signed line is never removed here.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from typing import Any

from app.audit.canonical import canonical
from app.core.config import get_settings

INTENT_VERSION = 1
_TAIL_CHUNK = 8192
MAX_LINE = 64 * 1024  # real lines are ~400 bytes; longer ⇒ treated as corrupt (bounded memory)
QUARANTINE_RE = re.compile(r"^(torn|aborted)-(\d{8}T\d{6}Z)-([0-9a-f]{8})-b(\d+)-f(\d+)\.intent\.json$")
RECONCILE_RE = re.compile(r"^reconcile-(\d{8}T\d{6}Z)-([0-9a-f]{8})$")
RESTORE_RE = re.compile(r"^restore-(\d{8}T\d{6}Z)-([0-9a-f]{8})$")  # app/audit/backup.py


class AnchorStateError(Exception):
    """The anchor/intent files are in a state that must not be repaired automatically."""


class AnchorAppendFailed(OSError):
    """Durable append failed. ``rolled_back`` tells whether the file is back at base."""

    def __init__(self, cause: OSError, rolled_back: bool) -> None:
        super().__init__(cause.errno, f"{type(cause).__name__}: {cause}")
        self.cause = cause
        self.rolled_back = rolled_back


# ------------------------------------------------------------------ paths ---
def anchor_path() -> str:
    return get_settings().AUDIT_ANCHOR_PATH


def intent_path() -> str:
    return anchor_path() + ".intent"


def anchor_dir() -> str:
    return os.path.dirname(anchor_path()) or "."


def quarantine_dir() -> str:
    return os.path.join(anchor_dir(), "quarantine")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def line_of(entry: dict[str, Any]) -> bytes:
    return (canonical(entry) + "\n").encode()


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# Never follow symlinks on the anchor volume: a planted link must not redirect our
# writes/truncations to another file. A non-regular anchor is treated as tampering.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def open_nofollow(path: str, flags: int, mode: int = 0o640) -> int:
    try:
        return os.open(path, flags | _NOFOLLOW, mode)
    except OSError as exc:
        if exc.errno == 40:  # ELOOP: the path is a symbolic link
            raise AnchorStateError(f"{os.path.basename(path)} es un enlace simbólico (manipulación)") from exc
        raise


# ------------------------------------------------------------------- read ---
def current_size(path: str | None = None) -> int:
    try:
        st = os.lstat(path or anchor_path())
    except FileNotFoundError:
        return 0
    if not stat.S_ISREG(st.st_mode):
        raise AnchorStateError("el ancla externa no es un archivo regular (manipulación)")
    return st.st_size


def pread_all(fd: int, start: int, end: int) -> bytes:
    out = bytearray()
    while start < end:
        chunk = os.pread(fd, min(1 << 20, end - start), start)
        if not chunk:
            break  # file shrank under us: caller compares lengths
        out += chunk
        start += len(chunk)
    return bytes(out)


def iter_lines(fd: int, size: int):
    """Yield complete lines (without newline) of fd[0:size] with bounded memory.

    Yields ``None`` once and stops on a line longer than MAX_LINE, a missing final newline
    or a file shorter than ``size``: the caller reports the anchor as corrupt."""
    pos, buf = 0, b""
    while pos < size:
        chunk = os.pread(fd, min(1 << 20, size - pos), pos)
        if not chunk:
            yield None
            return
        pos += len(chunk)
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for ln in lines:
            if len(ln) > MAX_LINE:
                yield None
                return
            yield ln
        if len(buf) > MAX_LINE:
            yield None
            return
    if buf:
        yield None


def read_range(start: int, end: int, path: str | None = None) -> bytes:
    try:
        fd = open_nofollow(path or anchor_path(), os.O_RDONLY)
    except FileNotFoundError:
        return b""
    try:
        return pread_all(fd, start, end)
    finally:
        os.close(fd)


def last_line_before(end: int, path: str | None = None, fd: int | None = None) -> tuple[bytes | None, int]:
    """Return (line_without_newline, start_offset) of the line that ends exactly at ``end``.

    (None, -1) when ``end`` is not preceded by a newline (torn tail) or ``end`` is 0.
    Reads backwards in bounded chunks: cost depends on the line length, not the file.
    """
    if end <= 0:
        return None, -1
    own = fd is None
    if own:
        try:
            fd = open_nofollow(path or anchor_path(), os.O_RDONLY)
        except FileNotFoundError:
            return None, -1
    try:
        if os.pread(fd, 1, end - 1) != b"\n":
            return None, -1
        pos, buf = end - 1, b""
        while pos > 0:
            take = min(_TAIL_CHUNK, pos)
            chunk = os.pread(fd, take, pos - take)
            buf = chunk + buf
            pos -= take
            nl = buf.rfind(b"\n")
            if nl != -1:
                return buf[nl + 1:], pos + nl + 1
            if len(buf) > MAX_LINE:
                return None, -1  # absurdly long "line": corrupt, never buffered in full
        return buf, 0
    finally:
        if own:
            os.close(fd)


def count_lines(path: str | None = None) -> int:
    """Newline count in C (bytes.count): no per-line Python parsing."""
    n = 0
    try:
        fd = open_nofollow(path or anchor_path(), os.O_RDONLY)
    except FileNotFoundError:
        return 0
    with os.fdopen(fd, "rb") as fh:
        while chunk := fh.read(1 << 20):
            n += chunk.count(b"\n")
    return n


# ----------------------------------------------------------------- intent ---
def read_intent(path: str | None = None) -> dict[str, Any] | None:
    p = path or intent_path()
    try:
        fd = open_nofollow(p, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(1 << 20)
    try:
        intent = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise AnchorStateError(f"intent ilegible ({os.path.basename(p)})") from exc
    if (not isinstance(intent, dict) or intent.get("v") != INTENT_VERSION
            or not isinstance(intent.get("entry"), dict)
            or not isinstance(intent.get("base_size"), int) or intent["base_size"] < 0
            or not isinstance(intent.get("line_sha256"), str)):
        raise AnchorStateError(f"intent con formato inválido ({os.path.basename(p)})")
    return intent


def write_intent(entry: dict[str, Any], base: int) -> dict[str, Any]:
    prev_line, _ = last_line_before(base)
    if base > 0 and prev_line is None:
        raise AnchorStateError("el ancla no termina en salto de línea en la base")
    intent = {
        "v": INTENT_VERSION, "base_size": base,
        "prev_line_sha256": sha256(prev_line) if prev_line is not None else None,
        "line_sha256": sha256(line_of(entry)), "entry": entry,
        "pid": os.getpid(), "created_at": datetime.now(timezone.utc).isoformat(),
    }
    target = intent_path()
    tmp = target + ".tmp"
    data = canonical(intent).encode()
    try:
        ensure_anchor_dir()
        try:
            os.unlink(tmp)  # stale temp or planted link: removed, never followed
        except FileNotFoundError:
            pass
        fd = open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, target)
        fsync_dir(anchor_dir())
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return intent


def clear_intent() -> None:
    os.unlink(intent_path())
    fsync_dir(anchor_dir())


# ----------------------------------------------------------------- append ---
def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(28, "escritura incompleta")
        view = view[n:]


def rollback_to(fd: int, base: int) -> bool:
    """Remove every byte past ``base`` and make that durable. True only if verified."""
    try:
        os.ftruncate(fd, base)
        os.fsync(fd)
        return os.fstat(fd).st_size == base
    except OSError:
        return False


def append_durable(entry: dict[str, Any], base: int) -> None:
    path = anchor_path()
    existed = os.path.lexists(path)
    fd = open_nofollow(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    try:
        if os.fstat(fd).st_size != base:
            raise AnchorStateError("el tamaño del ancla cambió entre el intent y el append")
        if not existed:
            fsync_dir(anchor_dir())
        try:
            _write_all(fd, line_of(entry))
            os.fsync(fd)
        except OSError as exc:
            # fsync failure: page-cache state is unknown (fsyncgate). Truncating to the
            # base offset removes the uncertain bytes instead of retrying fsync.
            raise AnchorAppendFailed(exc, rollback_to(fd, base)) from exc
    finally:
        os.close(fd)


def truncate_to(base: int) -> None:
    fd = open_nofollow(anchor_path(), os.O_WRONLY)
    try:
        if not rollback_to(fd, base):
            raise OSError(5, "no se pudo truncar el fragmento del ancla")
    finally:
        os.close(fd)


def ensure_anchor_dir() -> None:
    d = anchor_dir()
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o750, exist_ok=True)
        fsync_dir(os.path.dirname(os.path.abspath(d)))


# ------------------------------------------------------------- quarantine ---
def ensure_quarantine() -> str:
    q = quarantine_dir()
    if not os.path.isdir(q):
        os.makedirs(q, mode=0o750, exist_ok=True)
        fsync_dir(anchor_dir())
    return q


def quarantine_intent(kind: str, base: int, frag_len: int) -> str:
    """Move the intent into quarantine. The name carries base and fragment length so the
    evidence survives even on a full disk (a rename needs no new data blocks)."""
    q = ensure_quarantine()
    name = f"{kind}-{utc_stamp()}-{secrets.token_hex(4)}-b{base}-f{frag_len}.intent.json"
    os.rename(intent_path(), os.path.join(q, name))
    fsync_dir(q)
    fsync_dir(anchor_dir())
    return name


def list_quarantine() -> list[str]:
    try:
        return sorted(os.listdir(quarantine_dir()))
    except FileNotFoundError:
        return []
