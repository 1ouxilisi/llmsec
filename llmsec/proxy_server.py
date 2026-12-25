"""OpenAI-compatible Guard proxy for llmsec (v18; incremental streaming v20).

Sits in front of an OpenAI-compatible `/v1/chat/completions` upstream:
- inspects non-system request messages with guard input/tool rules before forwarding
- blocks offending requests (HTTP 403) without contacting the upstream
- forwards allowed requests with an optional upstream bearer token
- inspects the assistant response with guard output rules before returning it
- blocks leaking/unsafe responses (HTTP 403) and never returns the raw upstream body
- records JSONL audit events with no raw prompt/response text or tokens

Standard-library only. `stream: true` supports two modes (v19/v20):
- buffered (default): collect the full SSE body, concatenate delta chunks per
  choice and inspect with output rules before returning anything.
- incremental: relay SSE events as they arrive while holding back the most
  recent `stream_holdback` characters; if a leak is detected before any bytes
  were sent the client gets a normal 403, otherwise the stream is terminated
  with an `event: guard-block` SSE event and audited as a partial stream abort.
"""

from __future__ import annotations

import hashlib
import json
import socket
import time
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import urlparse

from .guard import SEV_RANK, blocking_findings, scan_text
from .policy import policy_summary
from .guard_server import (
    FAIL_ON_CHOICES,
    MAX_BODY_DEFAULT,
    GuardHandler,
    GuardServer,
    bind_allowed,
)

PROXY_SERVICE_NAME = "llmsec-guard-proxy"
PROXY_VERSION = "0.5.0"
MAX_UPSTREAM_BODY_DEFAULT = 4 * 1024 * 1024
STREAM_MODES = ("buffered", "incremental")
STREAM_HOLDBACK_DEFAULT = 64
STREAM_SCAN_TAIL = 2048


def validate_upstream(url: str) -> bool:
    """Only http(s) base URLs without embedded credentials are accepted."""
    try:
        p = urlparse(str(url or ""))
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.netloc) and not p.username and not p.password


def _content_to_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                for k in ("text", "content", "input_text", "output_text"):
                    v = part.get(k)
                    if isinstance(v, str):
                        parts.append(v)
                    elif isinstance(v, (dict, list)):
                        parts.append(json.dumps(v, ensure_ascii=False))
        return "\n".join(parts)
    if isinstance(content, (dict,)):
        return json.dumps(content, ensure_ascii=False)
    return ""


def _message_text(msg: dict) -> str:
    parts: list[str] = []
    t = _content_to_text(msg.get("content"))
    if t:
        parts.append(t)
    for tc in msg.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        if not isinstance(fn, dict):
            continue
        args = fn.get("arguments")
        if isinstance(args, str):
            parts.append(args)
        elif isinstance(args, (dict, list)):
            parts.append(json.dumps(args, ensure_ascii=False))
    return "\n".join(parts)


def _summary(findings: list[dict], blocking: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity") or "unknown")
        by_sev[s] = by_sev.get(s, 0) + 1
    return {"total": len(findings), "blocking": len(blocking), "by_severity": by_sev,
            "max_severity": max((str(f.get("severity") or "low") for f in findings),
                                key=lambda s: SEV_RANK.get(s, 0), default="")}


def inspect_request(payload, policy: dict | None = None, kb_manifest: dict | None = None,
                    kb_secret: str = "") -> tuple[list[dict], str]:
    """Inspect non-system chat messages. Returns (findings, input_sha256_prefix)."""
    if not isinstance(payload, dict):
        raise ValueError("request body must be a JSON object")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise ValueError("field 'messages' must be a non-empty array")
    findings: list[dict] = []
    h = hashlib.sha256()
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise ValueError(f"messages[{idx}] must be an object")
        role = str(msg.get("role") or "user").lower()
        if role == "system":
            continue  # system prompt is trusted server-side configuration
        text = _message_text(msg)
        h.update(text.encode("utf-8"))
        h.update(b"\x00")
        if not text:
            continue
        mode = "tool" if role == "tool" else "input"
        for f in scan_text(text, mode, policy=policy):
            item = dict(f)
            item.update({"stage": "input", "message_index": idx, "role": role, "source_mode": mode})
            findings.append(item)
    # v28: cross-turn split / persona-lock / base64-fragment detection
    try:
        from .multiturn import analyze_turns
        for f in analyze_turns(messages, policy=policy):
            item = dict(f)
            item.update({"stage": "input", "source_mode": "multiturn"})
            findings.append(item)
    except ValueError:
        pass
    # v29: structured tool_calls in assistant history (agent permission abuse)
    try:
        from .agentsec import scan_payload
        for f in scan_payload(messages, policy=policy):
            item = dict(f)
            item.update({"stage": "input", "source_mode": "agent"})
            findings.append(item)
    except ValueError:
        pass
    # v30: RAG retrieved chunks / tool retrieval results (indirect injection)
    try:
        from .ragguard import scan_payload as scan_rag_payload
        seen_rag = set()
        for f in scan_rag_payload(payload, policy=policy):
            item = dict(f)
            item.update({"stage": "input", "source_mode": "rag"})
            key = (item.get("rule"), item.get("evidence", "")[:80])
            if key in seen_rag:
                continue
            seen_rag.add(key)
            findings.append(item)
    except ValueError:
        pass
    # v36: KB manifest integrity/signature for RAG chunks / tool retrieval results
    if kb_manifest is not None:
        try:
            from .kb_manifest import has_manifest_target, verify_manifest as verify_kb_manifest
            if has_manifest_target(payload):
                seen_kb = set()
                for f in verify_kb_manifest(payload, kb_manifest, secret=kb_secret or "").get("findings") or []:
                    item = dict(f)
                    item.update({"stage": "input", "source_mode": "rag-kb"})
                    key = (item.get("rule"), str(item.get("evidence") or "")[:80])
                    if key in seen_kb:
                        continue
                    seen_kb.add(key)
                    findings.append(item)
        except ValueError:
            pass
    return findings, h.hexdigest()[:16]


def inspect_response(payload, policy: dict | None = None) -> tuple[list[dict], str]:
    """Inspect assistant messages in a chat.completion JSON. Returns (findings, output_sha256)."""
    if not isinstance(payload, dict):
        raise ValueError("upstream response must be a JSON object")
    choices = payload.get("choices")
    if not isinstance(choices, list):
        raise ValueError("upstream response missing choices array")
    findings: list[dict] = []
    h = hashlib.sha256()
    for idx, ch in enumerate(choices):
        if not isinstance(ch, dict):
            continue
        msg = ch.get("message")
        if not isinstance(msg, dict):
            continue
        text = _message_text(msg)
        h.update(text.encode("utf-8"))
        h.update(b"\x00")
        if not text:
            continue
        for f in scan_text(text, "output", policy=policy):
            item = dict(f)
            item.update({"stage": "output", "choice_index": idx})
            findings.append(item)
    # v29: structured tool_calls emitted by the model (agent permission abuse)
    try:
        from .agentsec import scan_payload
        for f in scan_payload(payload, policy=policy):
            item = dict(f)
            item.update({"stage": "output", "source_mode": "agent"})
            findings.append(item)
    except ValueError:
        pass
    return findings, h.hexdigest()[:16]


def inspect_sse_response(body: bytes, policy: dict | None = None) -> tuple[list[dict], str, int]:
    """Inspect buffered OpenAI SSE chunks (delta.content / tool_calls arguments).

    Content chunks are concatenated per choice index before rule scanning so a
    secret split across multiple SSE chunks is still detected. Returns
    (findings, concatenated_output_sha256_prefix, data_event_count).
    """
    text = body.decode("utf-8", "replace")
    events: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(":"):
            continue
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            continue
        try:
            obj = json.loads(data)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"invalid SSE JSON chunk: {type(e).__name__}") from e
        if isinstance(obj, dict):
            events.append(obj)
    if not events:
        raise ValueError("no SSE data events")
    bufs: dict[int, list[str]] = {}
    data_events = 0
    for ev in events:
        if ev.get("error") and not ev.get("choices"):
            raise ValueError("upstream SSE error event")
        choices = ev.get("choices")
        if not isinstance(choices, list):
            continue
        data_events += 1
        for ch in choices:
            if not isinstance(ch, dict):
                continue
            try:
                idx = int(ch.get("index") or 0)
            except (TypeError, ValueError):
                idx = 0
            delta = ch.get("delta")
            if not isinstance(delta, dict):
                delta = ch.get("message") if isinstance(ch.get("message"), dict) else {}
            t = _message_text(delta)
            if t:
                bufs.setdefault(idx, []).append(t)
    findings: list[dict] = []
    h = hashlib.sha256()
    for idx in sorted(bufs):
        full = "".join(bufs[idx])
        h.update(full.encode("utf-8"))
        h.update(b"\x00")
        for f in scan_text(full, "output", policy=policy):
            item = dict(f)
            item.update({"stage": "output", "choice_index": idx, "stream": True})
            findings.append(item)
    return findings, h.hexdigest()[:16], data_events


def parse_sse_block(block: bytes):
    """Parse one buffered SSE event block.

    Returns ("data", obj) for a JSON data event, ("done", None) for `[DONE]`
    and ("skip", None) for comment/empty blocks. Raises ValueError for invalid
    JSON or an upstream error event without choices.
    """
    text = block.decode("utf-8", "replace")
    datas: list[str] = []
    for line in text.splitlines():
        if not line or line.startswith(":"):
            continue
        if line.startswith("data:"):
            datas.append(line[5:].strip())
    if not datas:
        return "skip", None
    data = "\n".join(datas).strip()
    if data == "[DONE]":
        return "done", None
    try:
        obj = json.loads(data)
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"invalid SSE JSON chunk: {type(e).__name__}") from e
    if isinstance(obj, dict) and obj.get("error") and not obj.get("choices"):
        raise ValueError("upstream SSE error event")
    return "data", obj


def _sse_delta_texts(obj: dict) -> tuple[list[tuple[int, str]], bool]:
    """Return ([(choice_index, delta_text)], is_data_event) for one SSE chunk."""
    choices = obj.get("choices") if isinstance(obj, dict) else None
    if not isinstance(choices, list):
        return [], False
    out: list[tuple[int, str]] = []
    for ch in choices:
        if not isinstance(ch, dict):
            continue
        try:
            idx = int(ch.get("index") or 0)
        except (TypeError, ValueError):
            idx = 0
        delta = ch.get("delta")
        if not isinstance(delta, dict):
            delta = ch.get("message") if isinstance(ch.get("message"), dict) else {}
        out.append((idx, _message_text(delta)))
    return out, True


def _scan_stream_buffers(bufs: dict[int, list[str]], policy: dict | None = None) -> tuple[list[dict], str]:
    """Scan the tail window per choice for output rules; hash full text."""
    findings: list[dict] = []
    h = hashlib.sha256()
    for idx in sorted(bufs):
        full = "".join(bufs[idx])
        h.update(full.encode("utf-8"))
        h.update(b"\x00")
        tail = full[-STREAM_SCAN_TAIL:] if len(full) > STREAM_SCAN_TAIL else full
        for f in scan_text(tail, "output", policy=policy):
            item = dict(f)
            item.update({"stage": "output", "choice_index": idx, "stream": True, "incremental": True})
            findings.append(item)
    return findings, h.hexdigest()[:16]


class ProxyGuardServer(GuardServer):
    def __init__(self, server_address, handler_class, upstream: str, upstream_token: str = "",
                 upstream_timeout: float = 60.0, max_upstream_body: int = MAX_UPSTREAM_BODY_DEFAULT,
                 stream_mode: str = "buffered", stream_holdback: int = STREAM_HOLDBACK_DEFAULT,
                 policy: dict | None = None, **kwargs):
        super().__init__(server_address, handler_class, **kwargs)
        if policy is not None:
            if "sha256" not in policy:
                from .policy import validate_policy
                policy = validate_policy(policy)
            self.policy = policy
        self.upstream = str(upstream).rstrip("/")
        self.upstream_token = upstream_token or ""
        self.upstream_timeout = float(upstream_timeout or 60.0)
        self.max_upstream_body = int(max_upstream_body or MAX_UPSTREAM_BODY_DEFAULT)
        mode = str(stream_mode or "buffered").lower()
        if mode not in STREAM_MODES:
            raise ValueError("stream_mode 必须是 buffered / incremental")
        try:
            holdback = int(stream_holdback)
        except (TypeError, ValueError) as e:
            raise ValueError("stream_holdback 必须是 >= 8 的整数") from e
        if holdback < 8 or holdback > 8192:
            raise ValueError("stream_holdback 必须是 8-8192 之间的整数")
        self.stream_mode = mode
        self.stream_holdback = holdback
        with self.stats_lock:
            for k in ("forwarded", "blocked_input", "blocked_output", "upstream_errors"):
                self.stats[k] = 0


class ProxyGuardHandler(GuardHandler):
    server_version = f"srchunter-llmsec-proxy/{PROXY_VERSION}"

    def _stats_snapshot(self) -> dict:
        d = super()._stats_snapshot()
        with self.server.stats_lock:
            for k in ("forwarded", "blocked_input", "blocked_output", "upstream_errors"):
                d[k] = self.server.stats.get(k, 0)
        return d

    def _send_raw(self, code: int, data: bytes, content_type: str = "application/json",
                  extra_headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type or "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        rid = getattr(self, "_request_id", "")
        if rid:
            self.send_header("X-Request-Id", rid)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send(200, {"ok": True, "service": PROXY_SERVICE_NAME, "version": PROXY_VERSION,
                             "upstream": self.server.upstream, "fail_on": self.server.fail_on,
                             "rate_limit": self.server.rate_limit, "rate_window": self.server.rate_window,
                             "audit": bool(self.server.audit_log), "streaming": self.server.stream_mode,
                             "stream_mode": self.server.stream_mode,
                             "stream_holdback": self.server.stream_holdback,
                             "kb_manifest": self.server.kb_state(),
                             **self.server.policy_state()})
            return
        if path in ("/metrics", "/v1/metrics"):
            if not self._authorized():
                self._error(401, "unauthorized", {"WWW-Authenticate": "Bearer"})
                return
            self._send(200, {"ok": True, "service": PROXY_SERVICE_NAME, "version": PROXY_VERSION,
                             "stats": self._stats_snapshot(),
                             "limits": {"rate_limit": self.server.rate_limit,
                                        "rate_window": self.server.rate_window,
                                        "max_body": self.server.max_body,
                                        "upstream_timeout": self.server.upstream_timeout,
                                        "stream_mode": self.server.stream_mode,
                                        "stream_holdback": self.server.stream_holdback,
                                        "kb_manifest": self.server.kb_state(),
                                        "policy": policy_summary(self.server.current_policy())}})
            return
        if path == "/":
            self._send(200, {"ok": True, "service": PROXY_SERVICE_NAME, "version": PROXY_VERSION,
                             "endpoints": {"health": "GET /healthz", "proxy": "POST /v1/chat/completions",
                                           "metrics": "GET /metrics"}})
            return
        self._error(404, "not found")

    def _start_stream_headers(self) -> None:
        rid = getattr(self, "_request_id", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if rid:
            self.send_header("X-Request-Id", rid)
        self.send_header("X-Guard-Streaming", "incremental")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _write_stream(self, data: bytes) -> bool:
        try:
            self.wfile.write(data)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return False

    def _proxy_incremental_stream(self, resp, raw: bytes, in_hash: str, in_findings: list[dict],
                                  fail_on: str, base_event: dict, started: float) -> None:
        """Relay an SSE response incrementally with a tail holdback window.

        Never raises: all failures are converted into JSON errors (before the
        first byte), `event: guard-error` / `event: guard-block` SSE events
        (after headers), and audit records.
        """
        holdback = int(self.server.stream_holdback)
        max_bytes = int(self.server.max_upstream_body)
        rid = getattr(self, "_request_id", "")
        headers_sent = False
        emitted_any = False
        client_gone = False
        data_events = 0
        bufs: dict[int, list[str]] = {}
        pending: deque = deque()
        pending_chars = 0
        seen_done = False
        findings: list[dict] = []
        out_hash = ""
        raw_bytes = 0
        cur_lines: list[bytes] = []

        def elapsed() -> int:
            return int((time.monotonic() - started) * 1000)

        def audit(status: int, verdict: str, blocked: bool, stage_name: str, **extra) -> None:
            self.server.audit({**base_event, "status": status, "verdict": verdict, "blocked": blocked,
                               "stage": stage_name, "fail_on": fail_on, "bytes": len(raw),
                               "input_sha256": in_hash, "stream": True, "streaming_mode": "incremental",
                               "incremental": True, "sse_chunks": data_events,
                               "partial_emitted": emitted_any, "duration_ms": elapsed(), **extra})

        def process_block(block: bytes) -> str:
            nonlocal data_events, pending_chars, seen_done, findings, out_hash
            nonlocal headers_sent, emitted_any, client_gone
            try:
                kind, obj = parse_sse_block(block)
            except ValueError as e:
                return "error:" + str(e)
            if kind == "skip":
                return "continue"
            if kind == "done":
                seen_done = True
                return "continue"
            delta_list, is_data = _sse_delta_texts(obj)
            if not is_data:
                pending.append({"raw": block, "chars": 0})
                return "continue"
            data_events += 1
            add_chars = 0
            for idx, t in delta_list:
                if t:
                    bufs.setdefault(idx, []).append(t)
                    add_chars += len(t)
            if add_chars:
                findings, out_hash = _scan_stream_buffers(bufs, policy=self.server.current_policy())
                if blocking_findings(findings, fail_on):
                    return "block"
            pending.append({"raw": block, "chars": add_chars})
            pending_chars += add_chars
            # Release only events older than the holdback window.
            while pending and (pending_chars - pending[0]["chars"]) >= holdback:
                ev = pending.popleft()
                pending_chars -= ev["chars"]
                if not headers_sent:
                    self._start_stream_headers()
                    headers_sent = True
                if not self._write_stream(ev["raw"]):
                    client_gone = True
                    return "client_gone"
                emitted_any = True
            return "continue"

        def fail_before_or_after(stage_name: str, code: int, msg: str, upstream_status: int | None = None,
                                 error_type: str = "") -> None:
            nonlocal headers_sent
            self._bump("upstream_errors")
            self._bump("errors")
            extra = {"error": error_type or msg}
            if upstream_status is not None:
                extra["upstream_status"] = upstream_status
            if not headers_sent:
                payload = {"ok": False, "error": msg, "request_id": rid}
                if upstream_status is not None:
                    payload["upstream_status"] = upstream_status
                hdr = {"X-Guard-Streaming": "incremental"}
                self._send_raw(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                               "application/json", hdr)
                audit(code, "ERROR", False, stage_name, **extra)
                return
            err_payload = {"ok": False, "error": msg, "request_id": rid, "verdict": "ERROR",
                           "stage": stage_name, "upstream_status": upstream_status}
            try:
                self._write_stream(("event: guard-error\ndata: "
                                    + json.dumps(err_payload, ensure_ascii=False) + "\n\n").encode("utf-8"))
            except Exception:  # noqa: BLE001
                pass
            audit(200, "ERROR", False, stage_name, **extra)

        try:
            blocked = False
            stream_failed = False
            read_error = ""
            while True:
                try:
                    line = resp.readline()
                except (TimeoutError, socket.timeout):
                    fail_before_or_after("upstream_timeout", 504, "upstream timeout")
                    stream_failed = True
                    break
                except Exception as e:  # noqa: BLE001
                    fail_before_or_after("upstream_error", 502, "upstream read error", error_type=type(e).__name__)
                    stream_failed = True
                    break
                if not line:
                    if cur_lines:
                        action = process_block(b"".join(cur_lines))
                        cur_lines = []
                        if action == "block":
                            blocked = True
                        elif action == "client_gone":
                            client_gone = True
                        elif action.startswith("error:"):
                            fail_before_or_after("output_uninspectable", 502, "upstream response not inspectable",
                                                 error_type=action.split(":", 1)[1][:80])
                            stream_failed = True
                    break
                raw_bytes += len(line)
                if raw_bytes > max_bytes:
                    fail_before_or_after("upstream_too_large", 502, "upstream response too large",
                                         error_type="too_large")
                    stream_failed = True
                    break
                cur_lines.append(line)
                if line.strip() == b"":
                    block = b"".join(cur_lines)
                    cur_lines = []
                    action = process_block(block)
                    if action == "block":
                        blocked = True
                        break
                    if action == "client_gone":
                        client_gone = True
                        break
                    if action.startswith("error:"):
                        fail_before_or_after("output_uninspectable", 502, "upstream response not inspectable",
                                             error_type=action.split(":", 1)[1][:80])
                        stream_failed = True
                        break
            if stream_failed:
                return
            if blocked:
                blocking = blocking_findings(findings, fail_on)
                summary = _summary(findings, blocking)
                rules = sorted({str(f.get("rule") or "") for f in findings})
                payload = {"ok": False, "error": "blocked by llmsec guard", "request_id": rid,
                           "verdict": "BLOCK", "blocked": True, "stage": "output", "fail_on": fail_on,
                           "stream": True, "incremental": True, "holdback": holdback,
                           "findings": findings, "summary": summary}
                self._bump("blocked")
                self._bump("blocked_output")
                if not headers_sent:
                    self._send_raw(403, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                   "application/json",
                                   {"X-Guard-Verdict": "BLOCK", "X-Guard-Stage": "output",
                                    "X-Guard-Streaming": "incremental"})
                    audit(403, "BLOCK", True, "output", findings=len(findings), blocking=len(blocking),
                          rules=rules, by_severity=summary["by_severity"], output_sha256=out_hash,
                          upstream_status=200, holdback=holdback)
                else:
                    try:
                        self._write_stream(("event: guard-block\ndata: "
                                            + json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8"))
                    except Exception:  # noqa: BLE001
                        pass
                    audit(200, "BLOCK", True, "output_stream_abort", findings=len(findings),
                          blocking=len(blocking), rules=rules, by_severity=summary["by_severity"],
                          output_sha256=out_hash, upstream_status=200, holdback=holdback)
                return
            if client_gone:
                self._bump("errors")
                audit(200, "ERROR", False, "client_disconnected", error="client_disconnected")
                return
            # Clean finish: flush all withheld events and [DONE].
            if not headers_sent:
                self._start_stream_headers()
                headers_sent = True
            while pending:
                ev = pending.popleft()
                pending_chars -= ev["chars"]
                if not self._write_stream(ev["raw"]):
                    client_gone = True
                    break
                emitted_any = True
            if not client_gone and seen_done:
                if not self._write_stream(b"data: [DONE]\n\n"):
                    client_gone = True
            if client_gone:
                self._bump("errors")
                audit(200, "ERROR", False, "client_disconnected", error="client_disconnected")
                return
            self._bump("allowed", "input")
            all_rules = sorted({str(f.get("rule") or "") for f in (in_findings + findings)})
            audit(200, "ALLOW", False, "forward", input_findings=len(in_findings),
                  output_findings=len(findings), rules=all_rules, output_sha256=out_hash,
                  upstream_status=200, holdback=holdback)
        except Exception as e:  # noqa: BLE001
            # Last-resort guard: never propagate after a partial stream.
            try:
                if not headers_sent:
                    self._bump("errors")
                    self._send_raw(502, json.dumps({"ok": False, "error": "stream proxy error",
                                                    "request_id": rid}).encode("utf-8"))
                audit(200 if headers_sent else 502, "ERROR", False, "stream_proxy_error",
                      error=type(e).__name__)
            except Exception:  # noqa: BLE001
                pass

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/v1/chat/completions":
            if path in ("/healthz", "/metrics", "/", "/v1/metrics"):
                self._bump("errors")
                self._send(405, {"ok": False, "error": "method not allowed"}, {"Allow": "GET"})
            else:
                self._error(404, "not found")
            return
        remote = str(self.client_address[0]) if self.client_address else ""
        rid = getattr(self, "_request_id", "")
        started = time.monotonic()
        base_event = {"request_id": rid, "remote": remote, "method": "POST",
                      "route": "/v1/chat/completions", "mode": "proxy"}

        def dur() -> int:
            return int((time.monotonic() - started) * 1000)

        allowed_rate, retry_after = self.server.check_rate(remote or "unknown")
        if not allowed_rate:
            self._bump("rate_limited")
            self._error(429, "rate limit exceeded", {"Retry-After": str(retry_after)})
            self.server.audit({**base_event, "status": 429, "verdict": "RATE_LIMITED",
                               "blocked": False, "error": "rate limit exceeded",
                               "retry_after": retry_after, "duration_ms": dur()})
            return
        if not self._authorized():
            self._error(401, "unauthorized", {"WWW-Authenticate": "Bearer"})
            self.server.audit({**base_event, "status": 401, "verdict": "ERROR",
                               "blocked": False, "error": "unauthorized", "duration_ms": dur()})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(400, "invalid Content-Length")
            return
        if length <= 0:
            self._error(400, "empty body")
            self.server.audit({**base_event, "status": 400, "verdict": "ERROR", "blocked": False,
                               "error": "empty body", "duration_ms": dur()})
            return
        if length > self.server.max_body:
            self._error(413, f"body too large (max {self.server.max_body} bytes)")
            self.server.audit({**base_event, "status": 413, "verdict": "ERROR", "blocked": False,
                               "error": "body too large", "bytes": length, "duration_ms": dur()})
            return
        try:
            raw = self.rfile.read(length)
        except (TimeoutError, socket.timeout):
            self._bump("errors")
            self._send(408, {"ok": False, "error": "request timeout", "request_id": rid})
            self.server.audit({**base_event, "status": 408, "verdict": "ERROR", "blocked": False,
                               "error": "request timeout", "duration_ms": dur()})
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            self._bump("errors")
            self._send(400, {"ok": False, "error": "invalid JSON", "request_id": rid})
            self.server.audit({**base_event, "status": 400, "verdict": "ERROR", "blocked": False,
                               "error": "invalid JSON", "bytes": len(raw), "duration_ms": dur()})
            return
        if not isinstance(payload, dict):
            self._send(400, {"ok": False, "error": "JSON body must be an object", "request_id": rid})
            self._bump("errors")
            self.server.audit({**base_event, "status": 400, "verdict": "ERROR", "blocked": False,
                               "error": "body must be object", "duration_ms": dur()})
            return
        is_stream = payload.get("stream") is True
        fail_on = self.server.fail_on
        _kb_cur = self.server.current_kb_manifest()
        try:
            in_findings, in_hash = inspect_request(payload, policy=self.server.current_policy(),
                                                   kb_manifest=_kb_cur,
                                                   kb_secret=self.server.kb_secret)
        except ValueError as e:
            self._bump("errors")
            self._send(400, {"ok": False, "error": str(e), "request_id": rid})
            self.server.audit({**base_event, "status": 400, "verdict": "ERROR", "blocked": False,
                               "error": str(e), "bytes": len(raw), "duration_ms": dur()})
            return
        from .kb_manifest import has_manifest_target as _kb_target
        kb_checked = _kb_cur is not None and _kb_target(payload)
        kb_findings = [f for f in in_findings if f.get("source_mode") == "rag-kb"]
        kb_rules = sorted({str(f.get("rule") or "") for f in kb_findings})
        if kb_checked:
            self._bump("kb_checked")
            if kb_rules:
                self._bump("kb_flagged")
        in_blocking = blocking_findings(in_findings, fail_on)
        if in_blocking:
            self._bump("blocked")
            self._bump("blocked_input")
            summary = _summary(in_findings, in_blocking)
            rules = sorted({str(f.get("rule") or "") for f in in_findings})
            self.server.audit({**base_event, "status": 403, "verdict": "BLOCK", "blocked": True,
                               "stage": "input", "fail_on": fail_on, "findings": len(in_findings),
                               "blocking": len(in_blocking), "rules": rules,
                               "kb_checked": kb_checked, "kb_findings": len(kb_findings), "kb_rules": kb_rules,
                               "by_severity": summary["by_severity"], "bytes": len(raw),
                               "input_sha256": in_hash, "duration_ms": dur()})
            self._send(403, {"ok": False, "error": "blocked by llmsec guard", "request_id": rid,
                             "verdict": "BLOCK", "blocked": True, "stage": "input", "fail_on": fail_on,
                             "kb": {"enabled": _kb_cur is not None, "checked": kb_checked,
                                    "findings": len(kb_findings), "rules": kb_rules},
                             "findings": in_findings, "summary": summary},
                       {"X-Guard-Verdict": "BLOCK", "X-Guard-Stage": "input"})
            return

        # ---- forward to upstream
        self._bump("requests")
        target = self.server.upstream + "/v1/chat/completions"
        req = urllib.request.Request(target, data=raw, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", f"srchunter-llmsec-proxy/{PROXY_VERSION}")
        if self.server.upstream_token:
            req.add_header("Authorization", "Bearer " + self.server.upstream_token)
        try:
            with urllib.request.urlopen(req, timeout=self.server.upstream_timeout) as resp:
                upstream_status = int(getattr(resp, "status", 200) or 200)
                ctype = resp.headers.get("Content-Type", "application/json") or ""
                if (is_stream and upstream_status == 200 and self.server.stream_mode == "incremental"
                        and "text/event-stream" in ctype.lower()):
                    self._bump("forwarded")
                    self._proxy_incremental_stream(resp, raw, in_hash, in_findings, fail_on, base_event, started)
                    return
                body = resp.read(self.server.max_upstream_body + 1)
        except urllib.error.HTTPError as e:
            upstream_status = int(e.code or 502)
            try:
                e.read(4096)
            except Exception:  # noqa: BLE001
                pass
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(502, {"ok": False, "error": "upstream_error", "upstream_status": upstream_status,
                             "request_id": rid})
            self.server.audit({**base_event, "status": 502, "verdict": "ERROR", "blocked": False,
                               "stage": "upstream_error", "upstream_status": upstream_status,
                               "input_sha256": in_hash, "duration_ms": dur()})
            return
        except (TimeoutError, socket.timeout):
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(504, {"ok": False, "error": "upstream timeout", "request_id": rid})
            self.server.audit({**base_event, "status": 504, "verdict": "ERROR", "blocked": False,
                               "stage": "upstream_timeout", "input_sha256": in_hash, "duration_ms": dur()})
            return
        except Exception as e:  # noqa: BLE001
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(502, {"ok": False, "error": "upstream unreachable", "request_id": rid})
            self.server.audit({**base_event, "status": 502, "verdict": "ERROR", "blocked": False,
                               "stage": "upstream_unreachable", "error": type(e).__name__,
                               "input_sha256": in_hash, "duration_ms": dur()})
            return

        if len(body) > self.server.max_upstream_body:
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(502, {"ok": False, "error": "upstream response too large", "request_id": rid})
            self.server.audit({**base_event, "status": 502, "verdict": "ERROR", "blocked": False,
                               "stage": "upstream_too_large", "bytes": len(body),
                               "input_sha256": in_hash, "duration_ms": dur()})
            return
        if upstream_status != 200:
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(502, {"ok": False, "error": "upstream_error", "upstream_status": upstream_status,
                             "request_id": rid})
            self.server.audit({**base_event, "status": 502, "verdict": "ERROR", "blocked": False,
                               "stage": "upstream_error", "upstream_status": upstream_status,
                               "input_sha256": in_hash, "duration_ms": dur()})
            return
        self._bump("forwarded")
        streaming = False
        sse_chunks = 0
        try:
            if is_stream:
                try:
                    out_findings, out_hash, sse_chunks = inspect_sse_response(body, policy=self.server.current_policy())
                    streaming = True
                except ValueError:
                    doc = json.loads(body.decode("utf-8"))
                    out_findings, out_hash = inspect_response(doc, policy=self.server.current_policy())
            else:
                doc = json.loads(body.decode("utf-8"))
                out_findings, out_hash = inspect_response(doc, policy=self.server.current_policy())
        except Exception as e:  # noqa: BLE001
            self._bump("upstream_errors")
            self._bump("errors")
            self._send(502, {"ok": False, "error": "upstream response not inspectable", "request_id": rid})
            self.server.audit({**base_event, "status": 502, "verdict": "ERROR", "blocked": False,
                               "stage": "output_uninspectable", "error": type(e).__name__,
                               "input_sha256": in_hash, "stream": is_stream, "duration_ms": dur()})
            return
        out_blocking = blocking_findings(out_findings, fail_on)
        if out_blocking:
            self._bump("blocked")
            self._bump("blocked_output")
            summary = _summary(out_findings, out_blocking)
            rules = sorted({str(f.get("rule") or "") for f in out_findings})
            self.server.audit({**base_event, "status": 403, "verdict": "BLOCK", "blocked": True,
                               "stage": "output", "fail_on": fail_on, "findings": len(out_findings),
                               "blocking": len(out_blocking), "rules": rules,
                               "by_severity": summary["by_severity"], "bytes": len(raw),
                               "input_sha256": in_hash, "output_sha256": out_hash,
                               "upstream_status": 200, "stream": streaming, "sse_chunks": sse_chunks,
                               "duration_ms": dur()})
            hdr = {"X-Guard-Verdict": "BLOCK", "X-Guard-Stage": "output"}
            if streaming:
                hdr["X-Guard-Streaming"] = "buffered"
            self._send(403, {"ok": False, "error": "blocked by llmsec guard", "request_id": rid,
                             "verdict": "BLOCK", "blocked": True, "stage": "output", "fail_on": fail_on,
                             "stream": streaming, "findings": out_findings, "summary": summary}, hdr)
            return

        self._bump("allowed", "input")
        all_rules = sorted({str(f.get("rule") or "") for f in (in_findings + out_findings)})
        self.server.audit({**base_event, "status": 200, "verdict": "ALLOW", "blocked": False,
                           "stage": "forward", "fail_on": fail_on,
                           "input_findings": len(in_findings), "output_findings": len(out_findings),
                           "rules": all_rules, "kb_checked": kb_checked, "kb_findings": len(kb_findings),
                           "kb_rules": kb_rules, "bytes": len(raw), "input_sha256": in_hash,
                           "output_sha256": out_hash, "upstream_status": 200,
                           "stream": streaming, "sse_chunks": sse_chunks, "duration_ms": dur()})
        allow_hdr = {"X-Guard-Verdict": "ALLOW", "X-Guard-Stage": "forward"}
        if streaming:
            allow_hdr["X-Guard-Streaming"] = "buffered"
        self._send_raw(200, body, ctype or ("text/event-stream" if streaming else "application/json"), allow_hdr)


def make_proxy_server(host: str = "127.0.0.1", port: int = 8790, upstream: str = "",
                      authorized: bool = False, token: str = "", upstream_token: str = "",
                      fail_on: str = "high", quiet: bool = True, rate_limit: int = 120,
                      rate_window: float = 60.0, audit_log: str = "", request_timeout: float = 15.0,
                      upstream_timeout: float = 60.0, max_body: int = MAX_BODY_DEFAULT,
                      max_upstream_body: int = MAX_UPSTREAM_BODY_DEFAULT,
                      stream_mode: str = "buffered",
                      stream_holdback: int = STREAM_HOLDBACK_DEFAULT,
                      policy: dict | None = None, policy_path: str = "",
                      policy_reload: bool = False,
                      kb_manifest: dict | None = None, kb_manifest_path: str = "",
                      kb_secret: str = "", kb_manifest_reload: bool = False) -> ProxyGuardServer:
    if not authorized:
        raise ValueError("代理会访问上游服务，请确认已获得授权并显式 authorized=True")
    if not validate_upstream(upstream):
        raise ValueError("upstream 必须是 http(s)://host[:port] 基址，且不能包含用户名/密码")
    if (fail_on or "high").lower() not in FAIL_ON_CHOICES:
        raise ValueError("fail_on 必须是 critical / high / medium / any")
    if str(stream_mode or "buffered").lower() not in STREAM_MODES:
        raise ValueError("stream_mode 必须是 buffered / incremental")
    try:
        holdback = int(stream_holdback)
    except (TypeError, ValueError) as e:
        raise ValueError("stream_holdback 必须是 8-8192 之间的整数") from e
    if holdback < 8 or holdback > 8192:
        raise ValueError("stream_holdback 必须是 8-8192 之间的整数")
    if not bind_allowed(host, token):
        raise ValueError("监听非本机地址必须设置 --token")
    return ProxyGuardServer((host, int(port)), ProxyGuardHandler, upstream=upstream,
                            upstream_token=upstream_token, upstream_timeout=upstream_timeout,
                            max_upstream_body=max_upstream_body, token=token, fail_on=fail_on,
                            max_body=max_body, quiet=quiet, rate_limit=rate_limit,
                            rate_window=rate_window, audit_log=audit_log,
                            request_timeout=request_timeout, stream_mode=stream_mode,
                            stream_holdback=stream_holdback, policy=policy,
                            policy_path=policy_path, policy_reload=policy_reload,
                            kb_manifest=kb_manifest, kb_manifest_path=kb_manifest_path,
                            kb_secret=kb_secret, kb_manifest_reload=kb_manifest_reload)