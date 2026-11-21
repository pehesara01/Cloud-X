"""Cloud X — zero-bandwidth edge relay (HF Space, FastAPI + MTProto session).

PUBLIC SURFACE — READ FIRST: this Space (including this source file and the
README) is publicly reachable. Keep every client-visible string here NEUTRAL:
no product names, no bot usernames, no storage-backend specifics beyond
"the storage network". The / and /health endpoints must never report
identities, usernames or configuration details.

The app (Next.js on Vercel) hands browsers HMAC-signed URLs against this
service. The relay pulls file bytes from the private storage network (an
MTProto session — no small-file caps) and streams them straight to the
browser — Vercel pays zero bandwidth and the storage stays private.

Signed URL format (must stay in sync with the Next.js side):
    {HF_RELAY_URL}/download?id=<fileId>&chat=<chatId>&msg=<messageId>
        &exp=<epochMillis>&size=<bytes>&name=<urlencoded>&mime=<urlencoded>&sig=<hex>
    base  = f"{id}|{chat}|{msg}|{exp}|{size}"
    sig   = HMAC_SHA256(key=RELAY_SECRET, msg=base).hexdigest()   # lowercase hex

Upload grant format (POST /upload — browsers XHR multipart straight to this
Space so files up to 2000 MB bypass the Bot API's 50 MB upload cap):
    {HF_RELAY_URL}/upload?f=<fileId>&chat=<chatId>&exp=<epochMillis>&sig=<hex>
    base  = f"up|{f}|{chat}|{exp}"
    sig   = HMAC_SHA256(key=RELAY_SECRET, msg=base).hexdigest()   # lowercase hex
    Body: multipart/form-data — required part "file" (streamed chunk-by-chunk
    to /tmp, never held in RAM), optional text parts "caption" and "mime".

CHUNKED uploads (POST /up/init → /up/chunk*n → /up/complete) — pause/resume
for big files. Same HMAC grant as /upload authorizes every step:
    POST /up/init?f&chat&exp&sig    JSON {size, chunk_size, name, mime, caption}
        → {ok, chunk_size, total_chunks, completed: [n...], received_bytes}
      * idempotent: re-calling init RESUMES an existing session and reports
        which chunks the relay already holds (client skips them)
      * each chunk lands at its fixed offset (n * chunk_size) in a
        preallocated sparse /tmp file, so re-sending a chunk is a safe
        overwrite — an aborted in-flight chunk can simply be retried
    POST /up/chunk?f&chat&exp&sig&n=<int>   RAW body = exactly that chunk's
        bytes (Content-Length must match chunk_length(n) exactly)
    POST /up/complete?f&chat&exp&sig
        → final send → {ok, message_id, file_unique_id, size}
      * 409 {missing: [...]} while chunks are still outstanding
    Sessions live in memory + /tmp; a Space restart wipes them and the
    client transparently restarts from chunk 0 (init reports completed: []).

Env vars: TG_API_ID (int), TG_API_HASH (str), TG_SESSION (pyrogram session
string), RELAY_SECRET (shared HMAC secret, same value as Cloud X's HF_RELAY_SECRET),
MAX_CONCURRENT_TRANSMISSIONS (int, default 4 — simultaneous upstream up/downloads).

NOTE on concurrent transmissions — kurigram's Client defaults
max_concurrent_transmissions to **1**: every upload (and download) on the
Space is serialized behind one asyncio.Semaphore, so N parallel browser
uploads finish their byte transfer and then QUEUE in "finalizing" while each
file takes its MTProto turn. Raising it to 4 lets big-file uploads (and
streamed downloads) run at the same time — the single biggest "Finalizing…"
latency win for multi-file uploads.

NOTE on streaming offsets — verified against kurigram 2.2.26 source
(pyrogram/methods/messages/stream_media.py + pyrogram/client.py get_file()):
`stream_media(message, limit=0, offset=0)` works in 1 MiB CHUNKS, not bytes:
`offset` = number of 1 MiB chunks to skip, `limit` = number of 1 MiB chunks to
yield. There is no byte-based `seek` parameter in kurigram. Internally
get_file() computes `offset_bytes = abs(offset) * 1024 * 1024`, so any
chunk-based offset is automatically 1 MiB-aligned — which also satisfies
the API's stricter 4096-byte alignment requirement for upload.GetFile.
We therefore align the requested Range start DOWN to a 1 MiB boundary, ask
kurigram for exactly the chunks covering [aligned_start, end], and trim the
front of the first chunk so the HTTP body starts exactly at `start`.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import math
import os
import re
import shutil
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

# ---------------------------------------------------------------------------
# Configuration / constants
# ---------------------------------------------------------------------------

CHUNK_SIZE = 1024 * 1024  # kurigram stream_media chunk unit (verified in source)
CLOCK_SKEW_MS = 60_000  # allow 60s clock drift on `exp` validation
RATE_LIMIT = 60  # max requests ...
RATE_WINDOW = 60.0  # ... per this many seconds, per IP
GET_ME_TIMEOUT_S = 8.0  # kept for the optional identity probe in dev only

# Uploads (POST /upload) — stricter limits and a 2000 MB hard cap.
UPLOAD_RATE_LIMIT = 10              # max uploads per RATE_WINDOW per IP
UPLOAD_MAX_BYTES = 2000 * 1024 * 1024  # per-file hard cap → 413 beyond
UPLOAD_BODY_SLACK = 4 * 1024 * 1024    # multipart framing + text-field allowance
UPLOAD_FIELD_MAX = 64 * 1024           # caption / mime / unknown text parts
UPLOAD_HEADER_MAX = 64 * 1024          # per-part header block

# Chunked uploads (POST /up/*) — pause/resume protocol.
CHUNK_MIN_BYTES = 256 * 1024            # smallest accepted chunk_size
CHUNK_MAX_BYTES = 32 * 1024 * 1024      # largest accepted chunk_size
CHUNK_RATE_LIMIT = 300                  # /up/chunk POSTs per RATE_WINDOW per IP
CHUNKED_SESSION_IDLE_S = 2 * 60 * 60    # evict sessions idle longer than this
CHUNKED_SESSION_MAX_LIFE_S = 6 * 60 * 60  # hard lifetime cap per session
CHUNKED_MAX_SESSIONS = 64               # global in-flight sessions
CHUNKED_MAX_SESSIONS_PER_IP = 8
CHUNKED_MAX_INFLIGHT_BYTES = 12 * 1024 ** 3  # Σ declared sizes across sessions
CHUNKED_DISK_MARGIN = 512 * 1024 * 1024     # required free /tmp headroom at init
CHUNKED_INIT_BODY_MAX = 64 * 1024           # /up/init JSON body cap

# Mirrors kurigram stream_media's `available_media` tuple.
AVAILABLE_MEDIA = (
    "audio",
    "document",
    "photo",
    "sticker",
    "animation",
    "video",
    "voice",
    "video_note",
    "new_chat_photo",
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("edge-relay")

TG_API_ID = os.getenv("TG_API_ID", "").strip()
TG_API_HASH = os.getenv("TG_API_HASH", "").strip()
TG_SESSION = os.getenv("TG_SESSION", "").strip()
RELAY_SECRET = os.getenv("RELAY_SECRET", "").strip().encode()
# Simultaneous upstream up/downloads (kurigram Client default is 1 = strictly
# serialized). 4 matches Cloud X's browser-side parallel-upload fan-out.
try:
    MAX_CONCURRENT_TRANSMISSIONS = max(1, min(16, int(os.getenv("MAX_CONCURRENT_TRANSMISSIONS", "4") or "4")))
except ValueError:
    MAX_CONCURRENT_TRANSMISSIONS = 4

client: Any = None  # pyrogram.Client once started (imported lazily)
client_error: str | None = None

_missing = [name for name, value in
            (("TG_API_ID", TG_API_ID), ("TG_API_HASH", TG_API_HASH), ("TG_SESSION", TG_SESSION))
            if not value]
if _missing:
    # NEVER echo the variable names back through any endpoint — the Space is
    # publicly reachable. The detail stays in the container log only.
    client_error = "storage client is not configured"
    log.error("storage client disabled — missing env vars: %s", ", ".join(_missing))

# ---------------------------------------------------------------------------
# Simple in-memory sliding-window rate limiter (per IP, no external state)
# ---------------------------------------------------------------------------

_rate_buckets: dict[str, deque[float]] = {}


def _client_ip(request: Request) -> str:
    # HF Spaces terminates TLS on a proxy; prefer the forwarded client IP.
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip() or "unknown"
    return request.client.host if request.client else "unknown"


def _rate_allowed(ip: str) -> bool:
    now = time.monotonic()
    bucket = _rate_buckets.setdefault(ip, deque())
    while bucket and bucket[0] <= now - RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT:
        return False
    bucket.append(now)
    # Opportunistic cleanup so the dict cannot grow unbounded.
    if len(_rate_buckets) > 10_000:
        for key in [k for k, v in _rate_buckets.items() if not v]:
            _rate_buckets.pop(key, None)
    return True


_upload_rate_buckets: dict[str, deque[float]] = {}


def _upload_rate_allowed(ip: str) -> bool:
    """Same sliding-window limiter as downloads, but a stricter, SEPARATE
    bucket map (keys prefixed "up:") so uploads never eat into the download
    quota and vice versa."""
    now = time.monotonic()
    bucket = _upload_rate_buckets.setdefault(f"up:{ip}", deque())
    while bucket and bucket[0] <= now - RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= UPLOAD_RATE_LIMIT:
        return False
    bucket.append(now)
    if len(_upload_rate_buckets) > 10_000:
        for key in [k for k, v in _upload_rate_buckets.items() if not v]:
            _upload_rate_buckets.pop(key, None)
    return True


_chunk_rate_buckets: dict[str, deque[float]] = {}


def _chunk_rate_allowed(ip: str) -> bool:
    """Chunk writes get their own generous bucket (a 2 GB file at 8 MiB
    chunks = ~250 requests) — they must never trip the 10/min whole-file
    upload limiter nor the 60/min download limiter."""
    now = time.monotonic()
    bucket = _chunk_rate_buckets.setdefault(f"c:{ip}", deque())
    while bucket and bucket[0] <= now - RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= CHUNK_RATE_LIMIT:
        return False
    bucket.append(now)
    if len(_chunk_rate_buckets) > 10_000:
        for key in [k for k, v in _chunk_rate_buckets.items() if not v]:
            _chunk_rate_buckets.pop(key, None)
    return True


# ---------------------------------------------------------------------------
# Chunked upload sessions
# ---------------------------------------------------------------------------


class _ChunkedSession:
    """One in-flight chunked upload — a sparse /tmp file + the set of chunk
    indices already written. Kept in process memory (a Space restart simply
    wipes it; the client detects `completed: []` on re-init and restarts)."""

    __slots__ = ("file_id", "chat", "size", "chunk_size", "total", "completed",
                 "name", "mime", "caption", "dir", "path", "created",
                 "touched", "ip")

    def __init__(self, file_id: str, chat: str, size: int, chunk_size: int,
                 name: str, mime: str, caption: str, ip: str):
        self.file_id = file_id
        self.chat = chat
        self.size = size
        self.chunk_size = chunk_size
        self.total = max(1, math.ceil(size / chunk_size))
        self.completed: set[int] = set()
        self.name = name
        self.mime = mime
        self.caption = caption
        self.dir = f"/tmp/cloudx-chunked-{file_id}"
        self.path = f"{self.dir}/data.bin"
        self.created = time.monotonic()
        self.touched = self.created
        self.ip = ip

    def chunk_length(self, n: int) -> int:
        """Exact byte length of chunk n (the final chunk may be shorter)."""
        if n < 0 or n >= self.total:
            return 0
        return min(self.chunk_size, self.size - n * self.chunk_size)

    def received_bytes(self) -> int:
        return sum(self.chunk_length(n) for n in self.completed)

    def destroy(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


_sessions: dict[str, _ChunkedSession] = {}


def _gc_sessions(now: float | None = None) -> None:
    """Evict idle / over-aged sessions (lazy — piggybacks on /up/init)."""
    now = now if now is not None else time.monotonic()
    stale = [sid for sid, s in _sessions.items()
             if now - s.touched > CHUNKED_SESSION_IDLE_S
             or now - s.created > CHUNKED_SESSION_MAX_LIFE_S]
    for sid in stale:
        sess = _sessions.pop(sid, None)
        if sess is not None:
            log.info("gc chunked session %s (idle/expired)", sid)
            sess.destroy()


def _validate_up_grant(q) -> "tuple[str, str] | JSONResponse":
    """Validate the shared upload-grant query params (f, chat, exp, sig).

    Signature base is identical to POST /upload: f"up|{f}|{chat}|{exp}".
    Returns (file_id, chat) on success, or a ready-to-return error response.
    """
    missing = [k for k in ("f", "chat", "exp", "sig") if not q.get(k)]
    if missing:
        return _err(400, "missing_params",
                    "missing query params: " + ", ".join(missing))
    file_id, chat, exp_s, sig = q["f"], q["chat"], q["exp"], q["sig"]
    sig_l = sig.strip().lower()
    if not re.fullmatch(r"\d+", exp_s):
        return _err(400, "bad_params",
                    "exp must be a non-negative integer (epoch millis)")
    if not re.fullmatch(r"[0-9a-f]{64}", sig_l):
        return _err(400, "bad_params", "sig must be a 64-char hex string")
    # file_id becomes a /tmp path component — only allow tight url-safe ids
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", file_id):
        return _err(400, "bad_params", "f must be 8-64 url-safe characters")
    if int(time.time() * 1000) > int(exp_s) + CLOCK_SKEW_MS:
        return _err(410, "expired", "This upload grant has expired")
    base = f"up|{file_id}|{chat}|{exp_s}"
    expected_sig = hmac.new(RELAY_SECRET, base.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig_l):
        return _err(403, "bad_signature", "Signature verification failed")
    return file_id, chat


async def _read_exact(request: Request, expected: int) -> bytes | None:
    """Read a raw body that must be EXACTLY `expected` bytes (1 KiB slack
    for transport framing). None → length mismatch / oversized."""
    buf = bytearray()
    async for piece in request.stream():
        buf.extend(piece)
        if len(buf) > expected + 1024:
            return None
        if len(buf) >= expected:
            return bytes(buf[:expected])
    return bytes(buf) if len(buf) == expected else None


async def _read_limited(request: Request, cap: int) -> bytes | None:
    """Read a raw body of AT MOST `cap` bytes (1 KiB slack for transport
    framing). None → oversized. Unlike _read_exact, any shorter body is
    fine — used for the /up/init JSON descriptor."""
    buf = bytearray()
    async for piece in request.stream():
        buf.extend(piece)
        if len(buf) > cap + 1024:
            return None
    return bytes(buf)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _err(status: int, code: str, detail: str,
         headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"ok": False, "error": code, "detail": detail},
        headers=headers or {},
    )


class Unsatisfiable(Exception):
    """Requested Range is syntactically valid but cannot be served."""


_RANGE_RE = re.compile(r"^(\d*)-(\d*)$")


def parse_range(header: str | None, size: int) -> tuple[int, int] | None:
    """Parse a single-range `Range: bytes=...` header.

    Returns (start, end) inclusive to serve with 206, or None when the header
    is absent / unparseable / multi-range (RFC 9110 allows the server to ignore
    such headers and respond 200 with the full representation).
    Raises Unsatisfiable for a valid but unsatisfiable range (caller → 416).
    """
    if not header:
        return None
    header = header.strip()
    if not header.lower().startswith("bytes="):
        return None  # unknown range unit → ignore
    spec = header[len("bytes="):].strip()
    if "," in spec:
        return None  # multi-range unsupported → serve full content
    m = _RANGE_RE.match(spec)
    if not m:
        return None  # malformed → ignore
    first, last = m.group(1), m.group(2)
    if first == "" and last == "":
        return None
    if first == "":  # suffix form: bytes=-N → final N bytes
        n = int(last)
        if n == 0 or size == 0:
            raise Unsatisfiable()
        return (size - min(n, size), size - 1)
    start = int(first)
    if start >= size:
        raise Unsatisfiable()
    end = min(int(last), size - 1) if last != "" else size - 1
    if end < start:
        return None  # last-byte-pos < first-byte-pos → invalid → ignore
    return (start, end)


def _media_of(message: Any) -> Any:
    for kind in AVAILABLE_MEDIA:
        media = getattr(message, kind, None)
        if media is not None:
            return media
    return None


def _media_file_size(message: Any) -> int:
    media = _media_of(message)
    if media is None:
        return 0
    try:
        return int(getattr(media, "file_size", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _handle_tg_error(exc: Exception) -> JSONResponse:
    """Translate a Pyrogram exception into a sane JSON response."""
    try:
        from pyrogram.errors import FloodWait  # noqa: PLC0415
    except ImportError:
        FloodWait = ()  # type: ignore[assignment]
    if FloodWait and isinstance(exc, FloodWait):
        retry = int(getattr(exc, "value", 0) or 30)
        log.warning("upstream flood wait: %ss", retry)
        return _err(429, "flood_wait",
                    f"Upstream rate limit hit — retry after {retry}s",
                    {"Retry-After": str(max(retry, 1))})
    log.exception("upstream request failed")
    return _err(502, "upstream_error", "Upstream request failed")


def _content_disposition(name: str, inline: bool = False) -> str:
    ascii_name = (name.encode("ascii", "ignore").decode("ascii")).strip()
    ascii_name = re.sub(r'[\r\n\\"]', "_", ascii_name).strip() or "file"
    quoted = urllib.parse.quote(name, safe="")
    kind = "inline" if inline else "attachment"
    return f'{kind}; filename="{ascii_name}"; filename*=UTF-8\'\'{quoted}'


# ---------------------------------------------------------------------------
# Multipart/form-data streaming (stdlib-only).
#
# The Space's Docker image ships WITHOUT python-multipart (the pinned
# requirements only carry fastapi/uvicorn/kurigram), and Starlette's
# request.form() hard-asserts when that package is missing. The upload body is
# therefore parsed here by hand: the "file" part is streamed to a temp file in
# ~transport-chunk-sized steps so a 2 GB upload never occupies more than
# ~1 MiB of RAM, and the 2000 MB cap is enforced MID-STREAM (a doomed body is
# cut off instead of buffered). Only the well-formed-browser subset of
# RFC 7578 is supported — which is all the Next.js app sends (one "file"
# part + optional "caption"/"mime").
# ---------------------------------------------------------------------------


class UploadBodyError(Exception):
    """Malformed / truncated / oversized multipart body → 4xx JSON response."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;,\s]+))', re.IGNORECASE)
_CD_NAME_RE = re.compile(r'(?:^|[^\w-])name="((?:[^"\\]|\\.)*)"')
_CD_NAME_BARE_RE = re.compile(r'(?:^|[^\w-])name=([^";\s][^;\s]*)')
_CD_FILENAME_RE = re.compile(r'filename="((?:[^"\\]|\\.)*)"')
_CD_FILENAME_BARE_RE = re.compile(r'filename=([^";\s]+)')


def _parse_part_headers(blob: bytes | bytearray) -> tuple[str | None, str | None]:
    """Extract (name, filename) from one raw part-header block."""
    name: str | None = None
    filename: str | None = None
    for raw_line in bytes(blob).split(b"\r\n"):
        line = raw_line.decode("utf-8", "replace")
        key, sep, rest = line.partition(":")
        if not sep or key.strip().lower() != "content-disposition":
            continue
        m = _CD_FILENAME_RE.search(rest)
        if m:  # quoted → unescape \" and \\
            filename = re.sub(r"\\(.)", r"\1", m.group(1))
        else:
            mb = _CD_FILENAME_BARE_RE.search(rest)
            if mb:
                filename = mb.group(1).strip('"')
        m = _CD_NAME_RE.search(rest) or _CD_NAME_BARE_RE.search(rest)
        if m:
            name = re.sub(r"\\(.)", r"\1", m.group(1)) or None
    return name, filename


def _clean_filename(raw: str | None) -> str | None:
    """Normalise the multipart filename into a safe upstream display name."""
    if not raw:
        return None
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]          # basename only
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip(" .")   # control chars, edge dots
    return name[:250] or None


async def _stream_multipart_to_temp(
    request: Request, temp_path: str
) -> tuple[str | None, str | None, str | None]:
    """Stream-parse a multipart/form-data body into ``temp_path``.

    Writes only the ``file`` part to disk (in chunks); captures the optional
    ``caption`` / ``mime`` text parts. Returns ``(filename, caption, mime)``.
    Raises UploadBodyError for malformed, truncated or oversized bodies — in
    every case the temp file (partial or complete) stays owned by the caller,
    who must remove it.
    """
    ctype = request.headers.get("content-type", "")
    if "multipart/form-data" not in ctype.lower():
        raise UploadBodyError(400, "bad_content_type",
                              "expected a multipart/form-data body")
    mb = _BOUNDARY_RE.search(ctype)
    boundary = (mb.group(1) or mb.group(2)).strip() if mb else ""
    if not boundary:
        raise UploadBodyError(400, "bad_content_type", "multipart boundary missing")
    try:
        dash = b"--" + boundary.encode("ascii")
    except UnicodeEncodeError:
        raise UploadBodyError(400, "bad_content_type",
                              "multipart boundary must be ASCII") from None
    term = b"\r\n" + dash  # byte sequence that terminates a part's data

    filename: str | None = None
    caption: str | None = None
    field_mime: str | None = None
    state = "start"  # start | sep | head | file | text | skip | done
    text_field = ""
    text_buf = bytearray()
    saw_file = False
    file_size = 0
    total_body = 0
    buf = bytearray()

    with open(temp_path, "wb") as sink:

        def _feed(data: bytes | bytearray) -> None:
            nonlocal file_size
            if state == "file":
                file_size += len(data)
                if file_size > UPLOAD_MAX_BYTES:
                    raise UploadBodyError(
                        413, "too_large",
                        f"Upload exceeds the {UPLOAD_MAX_BYTES // (1024 * 1024)} MB cap")
                sink.write(data)
            elif state == "text":
                if len(text_buf) + len(data) > UPLOAD_FIELD_MAX:
                    raise UploadBodyError(400, "bad_multipart",
                                          "form field part too large")
                text_buf.extend(data)
            # "skip" → unknown parts are simply discarded

        async for chunk in request.stream():
            if not chunk:
                continue
            total_body += len(chunk)
            if total_body > UPLOAD_MAX_BYTES + UPLOAD_BODY_SLACK:
                raise UploadBodyError(
                    413, "too_large",
                    f"Upload exceeds the {UPLOAD_MAX_BYTES // (1024 * 1024)} MB cap")
            buf += chunk
            stop = False
            while True:
                if state == "done":
                    stop = True
                    break
                if state == "start":  # skip preamble → first delimiter
                    i = buf.find(dash)
                    if i == -1:
                        keep = min(len(buf), len(dash) - 1)
                        if keep < len(buf):
                            del buf[: len(buf) - keep]
                        break  # need more data
                    del buf[: i + len(dash)]
                    state = "sep"
                if state == "sep":  # after "--boundary": final "--" or CRLF
                    if len(buf) < 2:
                        break  # need more data
                    if buf[:2] == b"--":
                        state = "done"
                        continue
                    if buf[:2] != b"\r\n":
                        raise UploadBodyError(400, "bad_multipart",
                                              "malformed multipart delimiter")
                    del buf[:2]
                    state = "head"
                if state == "head":  # part headers end at CRLFCRLF
                    i = buf.find(b"\r\n\r\n")
                    if i == -1:
                        if len(buf) > UPLOAD_HEADER_MAX:
                            raise UploadBodyError(400, "bad_multipart",
                                                  "part headers too large")
                        break  # need more data
                    if i > UPLOAD_HEADER_MAX:
                        raise UploadBodyError(400, "bad_multipart",
                                              "part headers too large")
                    part_name, part_filename = _parse_part_headers(buf[:i])
                    del buf[: i + 4]
                    if part_name == "file" and not saw_file:
                        saw_file = True
                        filename = _clean_filename(part_filename)
                        state = "file"
                    elif part_name in ("caption", "mime"):
                        text_field, text_buf = part_name, bytearray()
                        state = "text"
                    else:
                        state = "skip"
                    # fall through to the data scan below
                # -- part data: scan for the terminating CRLF + boundary ----
                i = buf.find(term)
                if i != -1:
                    data = buf[:i]
                    del buf[: i + len(term)]
                    _feed(data)
                    if state == "text":
                        value = text_buf.decode("utf-8", "replace")
                        if text_field == "caption":
                            caption = value
                        else:
                            field_mime = value
                        text_buf = bytearray()
                    state = "sep"
                    continue
                # No terminator yet: everything except the last len(term)-1
                # bytes is safe data — the terminator may straddle chunks.
                safe = len(buf) - (len(term) - 1)
                if safe <= 0:
                    break
                _feed(buf[:safe])
                del buf[:safe]
                break  # need more data
            if stop:
                break
        if state != "done":
            raise UploadBodyError(400, "truncated",
                                  "request body ended before the final boundary")

    if not saw_file:
        raise UploadBodyError(400, "missing_file",
                              "multipart body must contain a 'file' part")
    return filename, caption, field_mime


# ---------------------------------------------------------------------------
# App lifespan — one shared Pyrogram client for the whole process
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global client, client_error
    if client_error:
        log.error("not starting storage client: %s", client_error)
    else:
        try:
            from pyrogram import Client

            # TG_SESSION: either a Pyrogram StringSession (user account) or
            # a credential in token form ("123456:ABC-DEF..."). MTProto
            # downloads have no small-file cap (that limit only exists on the
            # HTTP API's getFile endpoint, which this relay does not use).
            is_bot_token = ":" in TG_SESSION and TG_SESSION.split(":", 1)[0].isdigit()
            # workdir=/tmp: Pyrogram always opens a SQLite session db in its
            # workdir — /app is fine here (owned by the Space user), but /tmp
            # is guaranteed writable on any container, so use it.
            client_kwargs: dict[str, Any] = dict(
                api_id=int(TG_API_ID),
                api_hash=TG_API_HASH,
                no_updates=True,  # relay only — never process update floods
                # Default 1 serializes ALL up/downloads behind one semaphore —
                # parallel uploads would each sit in line during finalizing.
                max_concurrent_transmissions=MAX_CONCURRENT_TRANSMISSIONS,
            )
            if is_bot_token:
                client = Client("cloudx", workdir="/tmp", bot_token=TG_SESSION, **client_kwargs)
            else:
                client = Client("cloudx", workdir="/tmp", session_string=TG_SESSION, **client_kwargs)
            await client.start()
            log.info("storage client started (mode=%s)", "token" if is_bot_token else "user")
        except Exception as exc:  # noqa: BLE001 — must never crash startup
            client = None
            client_error = f"failed to start storage client: {type(exc).__name__}: {exc}"
            log.exception("failed to start storage client")
    yield
    if client is not None:
        try:
            await client.stop()
        except Exception:  # noqa: BLE001
            log.exception("error stopping storage client")


app = FastAPI(
    title="Edge Relay",
    version="1.4.0",
    # The Space is publicly reachable: the auto-generated /docs, /redoc and
    # /openapi.json pages would enumerate every endpoint for anyone curious.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)

# The app's browser XHR-POSTs multipart bodies straight to this Space origin
# — cross-origin — so answer preflights and stamp permissive CORS headers on
# every response.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/")
async def root() -> dict[str, Any]:
    # Publicly reachable — deliberately bland: no service name, no endpoint
    # list, no version, nothing to fingerprint the storage backend.
    return {"ok": True}


@app.get("/health")
async def health() -> dict[str, Any]:
    # Publicly reachable — reports capability flags ONLY ("upload"/"chunked"
    # let the app feature-detect POST /upload and the /up/* protocol on older
    # builds). Never the storage identity, never a username, never a
    # configuration error — those stay in the container log.
    return {"ok": client is not None, "upload": True, "chunked": True}


@app.get("/download")
async def download(request: Request):
    if client is None:
        return _err(503, "unavailable", "storage client is not available")
    if not RELAY_SECRET:
        return _err(503, "unavailable", "relay is not configured")

    if not _rate_allowed(_client_ip(request)):
        return _err(429, "rate_limited", "Too many requests — slow down",
                    {"Retry-After": str(int(RATE_WINDOW))})

    # -- 1. Validate query params -------------------------------------------
    q = request.query_params
    missing = [k for k in ("id", "chat", "msg", "exp", "size", "sig") if not q.get(k)]
    if missing:
        return _err(400, "missing_params",
                    "missing query params: " + ", ".join(missing))

    file_id, chat, msg, exp_s, size_s, sig = (
        q["id"], q["chat"], q["msg"], q["exp"], q["size"], q["sig"],
    )
    name = q.get("name") or "file"
    mime = q.get("mime") or "application/octet-stream"
    # Unsigned display hint from the Next.js app: render instead of download
    # (same bytes, same signed grant — only the disposition header changes).
    inline = q.get("inline") == "1"

    if not re.fullmatch(r"-?\d+", msg):
        return _err(400, "bad_params", "msg must be an integer")
    if not re.fullmatch(r"\d+", exp_s):
        return _err(400, "bad_params", "exp must be a non-negative integer")
    if not re.fullmatch(r"\d+", size_s) or int(size_s) <= 0:
        return _err(400, "bad_params", "size must be a positive integer")

    exp, size, msg_id = int(exp_s), int(size_s), int(msg)

    # -- 2. Expiry check (60s clock skew tolerance) --------------------------
    now_ms = int(time.time() * 1000)
    if now_ms > exp + CLOCK_SKEW_MS:
        return _err(410, "expired", "This download link has expired")

    # -- 3. HMAC verification -------------------------------------------------
    base = f"{file_id}|{chat}|{msg}|{exp_s}|{size_s}"
    expected_sig = hmac.new(RELAY_SECRET, base.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig.strip().lower()):
        return _err(403, "bad_signature", "Signature verification failed")

    # -- 4. Fetch the message -------------------------------------------------
    try:
        chat_id: int | str = int(chat)
    except ValueError:
        chat_id = chat  # e.g. "@username"

    try:
        message = await client.get_messages(chat_id=chat_id, message_ids=msg_id)
    except Exception as exc:  # noqa: BLE001
        return _handle_tg_error(exc)

    if message is None or _media_of(message) is None:
        return _err(404, "not_found",
                    "Message not found or contains no downloadable media")

    # Signed `size` is authoritative, but never promise more bytes than the
    # upstream itself reports for the media (guards against stale DB sizes).
    media_size = _media_file_size(message)
    effective_size = min(size, media_size) if 0 < media_size < size else size
    if effective_size <= 0:
        return _err(404, "empty_file", "File is empty")

    # -- 5. Range handling ----------------------------------------------------
    try:
        rng = parse_range(request.headers.get("range"), effective_size)
    except Unsatisfiable:
        return _err(416, "range_not_satisfiable",
                    "Requested range is not satisfiable",
                    {"Content-Range": f"bytes */{effective_size}"})

    if rng is None:
        start, end, status = 0, effective_size - 1, 200
    else:
        start, end = rng
        status = 206

    # kurigram stream_media: offset/limit are in 1 MiB chunks (see module doc).
    aligned_start = (start // CHUNK_SIZE) * CHUNK_SIZE
    offset_chunks = aligned_start // CHUNK_SIZE
    limit_chunks = max(1, math.ceil((end + 1 - aligned_start) / CHUNK_SIZE))
    skip = start - aligned_start  # bytes to trim from the aligned stream head
    total = end - start + 1  # exact number of body bytes to send

    async def _raw_stream() -> AsyncGenerator[bytes, None]:
        async for chunk in client.stream_media(
            message, limit=limit_chunks, offset=offset_chunks
        ):
            yield chunk

    gen = _raw_stream()
    # Prefetch the first chunk BEFORE sending headers so an upstream flood
    # wait (or auth failure) can still surface as a proper 429/5xx status.
    try:
        first_chunk = await gen.__anext__()
    except StopAsyncIteration:
        return _err(502, "empty_stream", "Upstream returned no data for this file")
    except Exception as exc:  # noqa: BLE001
        return _handle_tg_error(exc)

    async def _body() -> AsyncGenerator[bytes, None]:
        sent = 0
        skip_remaining = skip
        chunk = first_chunk
        try:
            while True:
                if skip_remaining:
                    if len(chunk) <= skip_remaining:
                        skip_remaining -= len(chunk)
                        chunk = b""
                    else:
                        chunk = chunk[skip_remaining:]
                        skip_remaining = 0
                if chunk:
                    if sent + len(chunk) > total:
                        chunk = chunk[: total - sent]
                    sent += len(chunk)
                    yield chunk
                    if sent >= total:
                        return
                chunk = await gen.__anext__()
        except StopAsyncIteration:
            return
        except Exception:  # noqa: BLE001 — headers already sent; truncate
            log.exception("stream aborted mid-response")
            return
        finally:
            await gen.aclose()

    headers = {
        "Content-Type": mime,
        "Content-Length": str(total),
        "Content-Disposition": _content_disposition(name, inline=inline),
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{effective_size}"

    return StreamingResponse(_body(), status_code=status, headers=headers)


@app.post("/upload")
async def upload(request: Request):
    """Browser → Space → storage upload path.

    The app hands the browser a short-lived HMAC-signed grant; the
    browser then XHR-POSTs the multipart body straight to this Space, which
    streams the file into the private storage network over MTProto
    (limit: 2000 MB here).
    Query params: f, chat, exp, sig (see module docstring for the base string).
    """
    if client is None:
        return JSONResponse(
            status_code=503,
            content={"ok": False,
                     "error": "storage client is not available"},
        )
    if not RELAY_SECRET:
        return JSONResponse(status_code=503,
                            content={"ok": False,
                                     "error": "RELAY_SECRET is not configured"})

    # Stricter, independent limiter: 10 uploads/min/IP.
    if not _upload_rate_allowed(_client_ip(request)):
        return _err(429, "rate_limited", "Too many uploads — slow down",
                    {"Retry-After": str(int(RATE_WINDOW))})

    # -- 1. Validate query params -------------------------------------------
    q = request.query_params
    missing = [k for k in ("f", "chat", "exp", "sig") if not q.get(k)]
    if missing:
        return _err(400, "missing_params",
                    "missing query params: " + ", ".join(missing))
    file_id, chat, exp_s, sig = q["f"], q["chat"], q["exp"], q["sig"]

    sig_l = sig.strip().lower()
    if not re.fullmatch(r"\d+", exp_s):
        return _err(400, "bad_params",
                    "exp must be a non-negative integer (epoch millis)")
    if not re.fullmatch(r"[0-9a-f]{64}", sig_l):
        return _err(400, "bad_params", "sig must be a 64-char hex string")
    exp = int(exp_s)

    # -- 2. Expiry (60 s clock-skew tolerance, same as /download) ------------
    if int(time.time() * 1000) > exp + CLOCK_SKEW_MS:
        return _err(410, "expired", "This upload grant has expired")

    # -- 3. HMAC verification over f"up|{f}|{chat}|{exp}" --------------------
    base = f"up|{file_id}|{chat}|{exp_s}"
    expected_sig = hmac.new(RELAY_SECRET, base.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig_l):
        return _err(403, "bad_signature", "Signature verification failed")

    # -- 4. Early 413 via Content-Length (browsers always send it) ------------
    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > UPLOAD_MAX_BYTES + UPLOAD_BODY_SLACK:
        return _err(413, "too_large",
                    f"Upload exceeds the {UPLOAD_MAX_BYTES // (1024 * 1024)} MB cap")

    # -- 5. Stream the multipart body to a temp file (RAM stays ~O(1 MiB)) ---
    temp_path = f"/tmp/cloudx-up-{uuid.uuid4().hex}"
    try:
        filename, caption, _field_mime = await _stream_multipart_to_temp(
            request, temp_path)
        size = os.path.getsize(temp_path)  # actual bytes on disk
        if size == 0:
            return _err(400, "empty_file", "Uploaded file is empty")

        # -- 6. Hand the file to the storage network over MTProto -----------
        # Numeric channel ids as int, usernames as str.
        chat_id: int | str = int(chat) if chat.lstrip("-").isdigit() else chat
        msg = await client.send_document(
            chat_id,
            temp_path,
            caption=caption or None,
            file_name=filename or "file",
            force_document=True,
        )
    except UploadBodyError as exc:
        return _err(exc.status, exc.code, exc.detail)
    except Exception as exc:  # noqa: BLE001 — always JSON, never a stack trace
        try:
            from pyrogram.errors import FloodWait  # noqa: PLC0415 — lazy, like /download
        except ImportError:
            FloodWait = ()  # type: ignore[assignment]
        if FloodWait and isinstance(exc, FloodWait):
            retry_after = int(getattr(exc, "value", 0) or 30)
            log.warning("upstream flood wait: %ss", retry_after)
            return JSONResponse(
                status_code=429,
                content={"ok": False, "error": "flood_wait",
                         "retry_after": retry_after},
                headers={"Retry-After": str(max(retry_after, 1))},
            )
        log.exception("send_document failed")
        return JSONResponse(status_code=502,
                            content={"ok": False, "error": str(exc)[:300]})
    finally:
        # ALWAYS remove the temp file, whatever happened above.
        try:
            os.remove(temp_path)
        except OSError:
            pass

    doc = getattr(msg, "document", None)
    file_unique_id = getattr(doc, "file_unique_id", None)
    log.info("upload delivered: file=%s bytes=%s msg=%s", file_id, size, msg.id)
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "message_id": msg.id,
            "file_unique_id": file_unique_id,
            "size": size,
        },
    )


# ---------------------------------------------------------------------------
# Chunked uploads — pause/resume protocol (browser slices the File, POSTs
# chunks at fixed offsets; pause simply stops sending, resume re-inits and
# skips the chunks the relay already holds).
# ---------------------------------------------------------------------------


@app.post("/up/init")
async def up_init(request: Request):
    """Chunked upload, step 1 — allocate (or resume) an upload session.

    Body: JSON {size, chunk_size, name, mime, caption}. The SAME HMAC grant
    used for POST /upload authorizes every step, so a paused upload can pick
    up hours later with a refreshed grant: the relay reports which chunks it
    already holds and the client skips them. If the session's chunk_size
    differs from the request, the SESSION's value wins (returned in the
    response) — a resuming client must adopt it.
    """
    if client is None:
        return JSONResponse(
            status_code=503,
            content={"ok": False,
                     "error": "storage client is not available"},
        )
    if not RELAY_SECRET:
        return JSONResponse(status_code=503,
                            content={"ok": False,
                                     "error": "RELAY_SECRET is not configured"})
    if not _upload_rate_allowed(_client_ip(request)):
        return _err(429, "rate_limited", "Too many uploads — slow down",
                    {"Retry-After": str(int(RATE_WINDOW))})

    ip = _client_ip(request)
    grant = _validate_up_grant(request.query_params)
    if isinstance(grant, JSONResponse):
        return grant
    file_id, chat = grant

    # -- parse + validate the JSON descriptor -------------------------------
    raw = await _read_limited(request, CHUNKED_INIT_BODY_MAX)
    if raw is None:
        return _err(400, "bad_body", "init body too large")
    try:
        import json  # noqa: PLC0415 — stdlib, lazy to keep cold start lean
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
        size = int(data.get("size", 0))
        chunk_size = int(data.get("chunk_size", 0))
        name = str(data.get("name") or "file")
        mime = str(data.get("mime") or "application/octet-stream")
        caption = str(data.get("caption") or "")
    except (ValueError, TypeError, UnicodeDecodeError):
        return _err(400, "bad_body",
                    "expected JSON {size, chunk_size, name, mime, caption}")

    if not (0 < size <= UPLOAD_MAX_BYTES):
        return _err(413, "too_large",
                    f"size must be 1..{UPLOAD_MAX_BYTES} bytes")
    if not (CHUNK_MIN_BYTES <= chunk_size <= CHUNK_MAX_BYTES):
        return _err(400, "bad_params",
                    f"chunk_size must be {CHUNK_MIN_BYTES}..{CHUNK_MAX_BYTES}")
    if len(name) > 1024 or len(mime) > 200 or len(caption) > 4096:
        return _err(400, "bad_params", "name/mime/caption too long")

    _gc_sessions()

    # -- resume an existing session (same file + same declared size) --------
    sess = _sessions.get(file_id)
    if sess is not None and (sess.size != size or sess.chat != chat):
        # Stale session from an earlier attempt with different parameters —
        # drop it and start clean.
        _sessions.pop(file_id, None)
        sess.destroy()
        sess = None

    if sess is None:
        if len(_sessions) >= CHUNKED_MAX_SESSIONS:
            return _err(503, "busy",
                        "The relay is holding too many uploads — try again shortly")
        per_ip = sum(1 for s in _sessions.values() if s.ip == ip)
        if per_ip >= CHUNKED_MAX_SESSIONS_PER_IP:
            return _err(429, "too_many_sessions",
                        "Too many concurrent uploads from your address")
        inflight = sum(s.size for s in _sessions.values())
        if inflight + size > CHUNKED_MAX_INFLIGHT_BYTES:
            return _err(503, "busy",
                        "The relay's upload buffer is full — try again shortly")
        try:
            free = shutil.disk_usage("/tmp").free
        except OSError:
            free = 1 << 62  # unknown → don't block
        if free < size + CHUNKED_DISK_MARGIN:
            return _err(507, "disk_full",
                        "Not enough temporary disk space on the relay")

        sess = _ChunkedSession(file_id, chat, size, chunk_size,
                               name, mime, caption, ip)
        try:
            os.makedirs(sess.dir, exist_ok=True)
            with open(sess.path, "wb") as f:
                f.truncate(size)  # sparse preallocation — no real disk used yet
        except OSError:
            sess.destroy()
            return _err(507, "disk_full",
                        "Could not allocate temporary space on the relay")
        _sessions[file_id] = sess
        log.info("chunked session start: file=%s size=%s chunk=%s total=%s",
                 file_id, size, chunk_size, sess.total)
    else:
        sess.touched = time.monotonic()
        log.info("chunked session resume: file=%s completed=%s/%s",
                 file_id, len(sess.completed), sess.total)

    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "file_id": file_id,
            "chunk_size": sess.chunk_size,
            "total_chunks": sess.total,
            "completed": sorted(sess.completed),
            "received_bytes": sess.received_bytes(),
            "session_expires_in_s": max(
                0, int(CHUNKED_SESSION_MAX_LIFE_S - (time.monotonic() - sess.created))
            ),
        },
    )


@app.post("/up/chunk")
async def up_chunk(request: Request):
    """Chunked upload, step 2 — write one chunk at its fixed offset.

    Body: RAW bytes for chunk n; the length must equal chunk_length(n)
    EXACTLY (full chunk_size, or the shorter tail on the final chunk).
    Idempotent: re-sending a chunk overwrites the same range, so an aborted
    in-flight chunk can simply be retried.
    """
    if not RELAY_SECRET:
        return JSONResponse(status_code=503,
                            content={"ok": False,
                                     "error": "RELAY_SECRET is not configured"})
    if not _chunk_rate_allowed(_client_ip(request)):
        return _err(429, "rate_limited", "Too many chunk requests — slow down",
                    {"Retry-After": str(int(RATE_WINDOW))})

    grant = _validate_up_grant(request.query_params)
    if isinstance(grant, JSONResponse):
        return grant
    file_id, chat = grant

    sess = _sessions.get(file_id)
    if sess is None:
        return _err(410, "no_session",
                    "No upload session for this file — call /up/init first")
    if sess.chat != chat:
        return _err(403, "bad_grant", "Grant chat does not match the session")

    q = request.query_params
    n_s = q.get("n", "")
    if not re.fullmatch(r"\d+", n_s):
        return _err(400, "bad_params", "n must be a non-negative integer")
    n = int(n_s)
    expected_len = sess.chunk_length(n)
    if expected_len == 0:
        return _err(400, "bad_params",
                    f"chunk index out of range (0..{sess.total - 1})")

    sess.touched = time.monotonic()

    # Early 413 via Content-Length (XHR always sends it) — avoids streaming
    # a megabytes-long mistake just to reject it.
    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) != expected_len:
        return _err(400, "bad_chunk",
                    f"chunk {n} must be exactly {expected_len} bytes "
                    f"(got Content-Length {cl})")

    body = await _read_exact(request, expected_len)
    if body is None or len(body) != expected_len:
        return _err(400, "bad_chunk",
                    f"chunk {n} must be exactly {expected_len} bytes")

    try:
        with open(sess.path, "r+b") as f:
            f.seek(n * sess.chunk_size)
            f.write(body)
    except OSError:
        log.exception("chunk write failed: file=%s n=%s", file_id, n)
        return _err(507, "disk_full",
                    "The relay ran out of temporary disk space")

    first = n not in sess.completed
    sess.completed.add(n)
    if first:
        log.info("chunk stored: file=%s n=%s/%s bytes=%s",
                 file_id, n + 1, sess.total, expected_len)
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "n": n,
            "received_bytes": sess.received_bytes(),
            "completed_count": len(sess.completed),
            "total_chunks": sess.total,
        },
    )


@app.post("/up/complete")
async def up_complete(request: Request):
    """Chunked upload, step 3 — hand the fully-assembled file to the storage network.

    Chunks already landed at their offsets, so assembly is implicit: verify
    every chunk is present, send the file, destroy the session and return
    the same payload shape as POST /upload. 409 {missing: [...]} while
    chunks are still outstanding.
    """
    if client is None:
        return JSONResponse(
            status_code=503,
            content={"ok": False,
                     "error": "storage client is not available"},
        )
    if not RELAY_SECRET:
        return JSONResponse(status_code=503,
                            content={"ok": False,
                                     "error": "RELAY_SECRET is not configured"})
    if not _upload_rate_allowed(_client_ip(request)):
        return _err(429, "rate_limited", "Too many uploads — slow down",
                    {"Retry-After": str(int(RATE_WINDOW))})

    grant = _validate_up_grant(request.query_params)
    if isinstance(grant, JSONResponse):
        return grant
    file_id, chat = grant

    sess = _sessions.get(file_id)
    if sess is None:
        return _err(410, "no_session",
                    "No upload session for this file — call /up/init first")
    if sess.chat != chat:
        return _err(403, "bad_grant", "Grant chat does not match the session")

    sess.touched = time.monotonic()
    missing = [n for n in range(sess.total) if n not in sess.completed]
    if missing:
        return JSONResponse(
            status_code=409,
            content={"ok": False, "error": "incomplete_upload",
                     "detail": f"{len(missing)} chunk(s) still missing",
                     "missing": missing[:100],
                     "received_bytes": sess.received_bytes()},
        )

    try:
        size = os.path.getsize(sess.path)
    except OSError:
        return _err(410, "no_session", "Session data vanished — restart the upload")
    if size != sess.size:
        return _err(500, "assemble_failed",
                    "Assembled size mismatch — restart the upload")

    try:
        chat_id: int | str = int(chat) if chat.lstrip("-").isdigit() else chat
        msg = await client.send_document(
            chat_id,
            sess.path,
            caption=sess.caption or None,
            file_name=sess.name or "file",
            force_document=True,
        )
    except Exception as exc:  # noqa: BLE001 — always JSON, never a stack trace
        try:
            from pyrogram.errors import FloodWait  # noqa: PLC0415
        except ImportError:
            FloodWait = ()  # type: ignore[assignment]
        if FloodWait and isinstance(exc, FloodWait):
            retry_after = int(getattr(exc, "value", 0) or 30)
            log.warning("upstream flood wait: %ss", retry_after)
            return JSONResponse(
                status_code=429,
                content={"ok": False, "error": "flood_wait",
                         "retry_after": retry_after},
                headers={"Retry-After": str(max(retry_after, 1))},
            )
        log.exception("chunked send_document failed: file=%s", file_id)
        return JSONResponse(status_code=502,
                            content={"ok": False, "error": str(exc)[:300]})

    # Success — tear the session down and free the disk.
    _sessions.pop(file_id, None)
    sess.destroy()

    doc = getattr(msg, "document", None)
    file_unique_id = getattr(doc, "file_unique_id", None)
    log.info("chunked upload delivered: file=%s bytes=%s msg=%s",
             file_id, size, msg.id)
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "message_id": msg.id,
            "file_unique_id": file_unique_id,
            "size": size,
        },
    )
