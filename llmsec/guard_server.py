"""Local HTTP guard service for llmsec (v17).

Exposes stateless guard checks over HTTP so applications / CI / sidecars can call
input/output/tool checks before or after model calls. Standard-library only.

v17 production hardening:
- per-client-IP fixed-window rate limiting (429 + Retry-After)
- optional JSONL audit log (no raw text/token; text SHA-256 prefix for correlation)
- per-request id (X-Request-Id header + body field)
- socket read timeout (408 on slow request) and max request body size
- refuses to bind non-loopback addresses without a token
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import socket
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .guard import SEV_RANK, blocking_findings, scan_text
from .policy import policy_summary
from .audit_chain import chain_stamp, chain_tail

SERVICE_NAME = "llmsec-guard"
VERSION = "0.8.0"
MODES = ("input", "output", "tool")
FAIL_ON_CHOICES = ("critical", "high", "medium", "any")
MAX_BODY_DEFAULT = 1024 * 1024
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def bind_allowed(host: str, token: str) -> bool:
    """Only loopback binds may run without a token."""
    return (host or "127.0.0.1") in LOOPBACK_HOSTS or bool(token)


def _json_safe(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


class GuardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_class, token: str = "", fail_on: str = "high",
                 max_body: int = MAX_BODY_DEFAULT, quiet: bool = True,
                 rate_limit: int = 120, rate_window: float = 60.0,
                 audit_log: str = "", request_timeout: float = 15.0,
                 policy: dict | None = None, policy_path: str = "",
                 policy_reload: bool = False,
                 kb_manifest: dict | None = None, kb_manifest_path: str = "",
                 kb_secret: str = "", kb_manifest_reload: bool = False):
        super().__init__(server_address, handler_class)
        self.kb_manifest_path = str(kb_manifest_path or "")
        if kb_manifest is None and self.kb_manifest_path:
            from .kb_manifest import load_manifest
            kb_manifest = load_manifest(self.kb_manifest_path)
        self.kb_manifest = kb_manifest
        self.kb_secret = kb_secret or os.environ.get("SRCHUNTER_KB_SECRET", "") or ""
        self.kb_manifest_reload = bool(kb_manifest_reload and self.kb_manifest_path)
        self.kb_manifest_reloads = 0
        self.kb_manifest_last_error = ""
        self._kb_lock = threading.Lock()
        self._kb_sig = self._kb_file_sig()
        self.token = token or ""
        self.fail_on = (fail_on or "high").lower()
        self.policy_path = str(policy_path or "")
        self.policy_reload = bool(policy_reload and self.policy_path)
        self.policy_reloads = 0
        self.policy_last_error = ""
        self._policy_lock = threading.Lock()
        if policy is None and self.policy_path:
            from .policy import load_policy
            policy = load_policy(self.policy_path)
        if policy and "sha256" not in policy:
            from .policy import validate_policy
            policy = validate_policy(policy)
        self.policy = policy
        self._policy_sig = self._policy_file_sig()
        self.max_body = int(max_body or MAX_BODY_DEFAULT)
        self.quiet = bool(quiet)
        self.rate_limit = int(rate_limit or 0)
        self.rate_window = float(rate_window or 60.0)
        self.request_timeout = float(request_timeout or 15.0)
        self.audit_log = str(audit_log or "")
        self.stats = {"requests": 0, "allowed": 0, "blocked": 0, "errors": 0,
                      "rate_limited": 0, "audit_errors": 0, "kb_checked": 0, "kb_flagged": 0,
                      "by_mode": {**{m: 0 for m in MODES}, "rag": 0}}
        self.stats_lock = threading.Lock()
        self.rate_lock = threading.Lock()
        self.rate_hits: dict[str, list[float]] = {}
        self.audit_lock = threading.Lock()
        self.audit_file = None
        if self.audit_log:
            p = Path(self.audit_log)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._audit_seq, self._audit_hash = chain_tail(p)
            self.audit_file = p.open("a", encoding="utf-8")
        else:
            self._audit_seq, self._audit_hash = 0, ""

    def _policy_file_sig(self):
        if not self.policy_path:
            return None
        try:
            st = os.stat(self.policy_path)
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def current_policy(self) -> dict | None:
        """Return active policy, hot-reloading policy_path when enabled."""
        if not self.policy_reload:
            return self.policy
        with self._policy_lock:
            sig = self._policy_file_sig()
            if sig is None:
                self.policy_last_error = "策略文件不存在或不可读"
                return self.policy
            if sig == self._policy_sig:
                return self.policy
            try:
                from .policy import load_policy
                new_policy = load_policy(self.policy_path)
            except Exception as e:  # noqa: BLE001
                self.policy_last_error = f"{type(e).__name__}: {e}"
                self._policy_sig = sig
                return self.policy
            self.policy = new_policy
            self._policy_sig = sig
            self.policy_reloads += 1
            self.policy_last_error = ""
            return self.policy

    def _kb_file_sig(self):
        if not self.kb_manifest_path:
            return None
        try:
            st = os.stat(self.kb_manifest_path)
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def current_kb_manifest(self) -> dict | None:
        """Return active KB manifest, hot-reloading manifest_path when enabled."""
        if not self.kb_manifest_reload:
            return self.kb_manifest
        with self._kb_lock:
            sig = self._kb_file_sig()
            if sig is None:
                self.kb_manifest_last_error = "清单文件不存在或不可读"
                return self.kb_manifest
            if sig == self._kb_sig:
                return self.kb_manifest
            try:
                from .kb_manifest import load_manifest
                new_manifest = load_manifest(self.kb_manifest_path)
            except Exception as e:  # noqa: BLE001
                self.kb_manifest_last_error = f"{type(e).__name__}: {e}"
                self._kb_sig = sig
                return self.kb_manifest
            self.kb_manifest = new_manifest
            self._kb_sig = sig
            self.kb_manifest_reloads += 1
            self.kb_manifest_last_error = ""
            return self.kb_manifest

    def kb_state(self) -> dict:
        m = self.current_kb_manifest()
        if not m:
            return {"enabled": False, "count": 0, "signed": False, "secret": False, "path": self.kb_manifest_path,
                    "reload": self.kb_manifest_reload, "reloads": self.kb_manifest_reloads,
                    "error": self.kb_manifest_last_error}
        entries = m.get("entries") if isinstance(m, dict) else []
        return {"enabled": True, "count": len(entries or []), "signed": isinstance(m, dict) and "signature" in m,
                "secret": bool(self.kb_secret), "path": self.kb_manifest_path,
                "reload": self.kb_manifest_reload, "reloads": self.kb_manifest_reloads,
                "error": self.kb_manifest_last_error}

    def policy_state(self) -> dict:
        pol = self.current_policy()
        state = {"policy": policy_summary(pol), "reload": self.policy_reload,
                 "reloads": self.policy_reloads, "error": self.policy_last_error}
        return state

    def check_rate(self, key: str) -> tuple[bool, int]:
        """Fixed-window per-key limiter. Returns (allowed, retry_after_seconds)."""
        if self.rate_limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.rate_window
        with self.rate_lock:
            hits = [t for t in self.rate_hits.get(key, []) if t > cutoff]
            if len(hits) >= self.rate_limit:
                self.rate_hits[key] = hits
                wait = max(1, int(math.ceil(self.rate_window - (now - hits[0]))))
                return False, wait
            hits.append(now)
            self.rate_hits[key] = hits
        return True, 0

    def audit(self, event: dict) -> None:
        if self.audit_file is None:
            return
        rec = {"ts": datetime.now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3], **event}
        try:
            with self.audit_lock:
                rec = chain_stamp(rec, self._audit_seq + 1, self._audit_hash or "")
                self.audit_file.write(json.dumps(rec, ensure_ascii=False) + "\n")
                self.audit_file.flush()
                self._audit_seq = int(rec["seq"])
                self._audit_hash = str(rec["hash"])
        except Exception:  # noqa: BLE001
            with self.stats_lock:
                self.stats["audit_errors"] = self.stats.get("audit_errors", 0) + 1

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            if self.audit_file is not None:
                try:
                    self.audit_file.close()
                except OSError:
                    pass
                self.audit_file = None


class GuardHandler(BaseHTTPRequestHandler):
    server_version = f"srchunter-llmsec-guard/{VERSION}"
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self._request_id = uuid.uuid4().hex[:12]
        try:
            self.connection.settimeout(float(getattr(self.server, "request_timeout", 15.0)))
        except OSError:
            pass

    def log_message(self, fmt, *args):  # noqa: A003
        if not getattr(self.server, "quiet", True):
            super().log_message(fmt, *args)

    def _send(self, code: int, payload: dict, extra_headers: dict | None = None) -> None:
        data = _json_safe(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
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

    def _bump(self, key: str, mode: str = "") -> None:
        with self.server.stats_lock:
            self.server.stats[key] = self.server.stats.get(key, 0) + 1
            if mode and mode in self.server.stats["by_mode"]:
                self.server.stats["by_mode"][mode] += 1

    def _error(self, code: int, msg: str, extra_headers: dict | None = None) -> None:
        self._bump("errors")
        self._send(code, {"ok": False, "error": msg, "request_id": getattr(self, "_request_id", "")},
                   extra_headers=extra_headers)

    def _authorized(self) -> bool:
        token = getattr(self.server, "token", "")
        if not token:
            return True
        auth = self.headers.get("Authorization", "")
        supplied = auth[7:].strip() if auth.lower().startswith("bearer ") else self.headers.get("X-Guard-Token", "").strip()
        return bool(supplied) and hmac.compare_digest(supplied, token)

    def _stats_snapshot(self) -> dict:
        with self.server.stats_lock:
            return {
                "requests": self.server.stats["requests"],
                "allowed": self.server.stats["allowed"],
                "blocked": self.server.stats["blocked"],
                "errors": self.server.stats["errors"],
                "rate_limited": self.server.stats.get("rate_limited", 0),
                "audit_errors": self.server.stats.get("audit_errors", 0),
                "kb_checked": self.server.stats.get("kb_checked", 0),
                "kb_flagged": self.server.stats.get("kb_flagged", 0),
                "by_mode": dict(self.server.stats["by_mode"]),
            }

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send(200, {"ok": True, "service": SERVICE_NAME, "version": VERSION,
                             "modes": list(MODES), "fail_on": self.server.fail_on,
                             "rate_limit": self.server.rate_limit, "rate_window": self.server.rate_window,
                             "audit": bool(self.server.audit_log),
                             "kb_manifest": self.server.kb_state(),
                             **self.server.policy_state()})
            return
        if path in ("/metrics", "/v1/metrics"):
            if not self._authorized():
                self._error(401, "unauthorized", {"WWW-Authenticate": "Bearer"})
                return
            self._send(200, {"ok": True, "service": SERVICE_NAME, "version": VERSION,
                             "stats": self._stats_snapshot(),
                             "limits": {"rate_limit": self.server.rate_limit,
                                        "rate_window": self.server.rate_window,
                                        "max_body": self.server.max_body,
                                        "policy": policy_summary(self.server.current_policy()),
                                        "kb_manifest": self.server.kb_state()}})
            return
        if path == "/":
            self._send(200, {"ok": True, "service": SERVICE_NAME, "version": VERSION,
                             "endpoints": {"health": "GET /healthz", "guard": "POST /v1/guard",
                                           "rag": "POST /v1/rag", "metrics": "GET /metrics"}})
            return
        self._error(404, "not found")

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path not in ("/v1/guard", "/v1/rag"):
            if path in ("/healthz", "/metrics", "/", "/v1/metrics"):
                self._bump("errors")
                self._send(405, {"ok": False, "error": "method not allowed"}, {"Allow": "GET"})
            else:
                self._error(404, "not found")
            return
        remote = str(self.client_address[0]) if self.client_address else ""
        rid = getattr(self, "_request_id", "")
        started = time.monotonic()
        base_event = {"request_id": rid, "remote": remote, "method": "POST", "route": path}
        # rate limit by client IP before auth/body parsing
        allowed_rate, retry_after = self.server.check_rate(remote or "unknown")
        if not allowed_rate:
            self._bump("rate_limited")
            self._error(429, "rate limit exceeded", {"Retry-After": str(retry_after)})
            self.server.audit({**base_event, "status": 429, "verdict": "RATE_LIMITED",
                               "blocked": False, "error": "rate limit exceeded",
                               "retry_after": retry_after,
                               "duration_ms": int((time.monotonic() - started) * 1000)})
            return
        if not self._authorized():
            self._error(401, "unauthorized", {"WWW-Authenticate": "Bearer"})
            self.server.audit({**base_event, "status": 401, "verdict": "ERROR",
                               "blocked": False, "error": "unauthorized",
                               "duration_ms": int((time.monotonic() - started) * 1000)})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(400, "invalid Content-Length")
            return
        if length <= 0:
            self._error(400, "empty body")
            return
        if length > self.server.max_body:
            self._error(413, f"body too large (max {self.server.max_body} bytes)")
            self.server.audit({**base_event, "status": 413, "verdict": "ERROR",
                               "blocked": False, "error": "body too large", "bytes": length,
                               "duration_ms": int((time.monotonic() - started) * 1000)})
            return
        try:
            raw = self.rfile.read(length)
        except (TimeoutError, socket.timeout):
            self._bump("errors")
            self._send(408, {"ok": False, "error": "request timeout",
                             "request_id": rid})
            self.server.audit({**base_event, "status": 408, "verdict": "ERROR",
                               "blocked": False, "error": "request timeout",
                               "duration_ms": int((time.monotonic() - started) * 1000)})
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            self._error(400, "invalid JSON")
            return
        if not isinstance(payload, dict):
            self._error(400, "JSON body must be an object")
            return
        if path == "/v1/rag":
            mode = "rag"
            fail_on = str(payload.get("fail_on") or self.server.fail_on).lower()
            if fail_on not in FAIL_ON_CHOICES:
                self._error(400, "field 'fail_on' must be critical/high/medium/any")
                return
            trusted = payload.get("trusted_sources")
            if isinstance(trusted, str):
                trusted = [x.strip() for x in trusted.split(",") if x.strip()]
            if trusted is not None and not (isinstance(trusted, list) and all(isinstance(x, str) for x in trusted)):
                self._error(400, "field 'trusted_sources' must be an array of strings")
                return
            from .ragguard import blocking_findings as _rag_blocking, scan_payload as _scan_rag_payload
            try:
                if isinstance(payload.get("text"), str):
                    _single = {"source": str(payload.get("source") or ""), "text": payload["text"]}
                    if payload.get("id"):
                        _single["id"] = str(payload.get("id"))
                    rag_payload = [_single]
                    text_for_hash = payload["text"]
                elif any(isinstance(payload.get(k), list) for k in ("chunks", "rag_context", "retrieved_documents", "documents", "docs")):
                    rag_payload = {k: payload[k] for k in ("chunks", "rag_context", "retrieved_documents", "documents", "docs") if k in payload}
                    text_for_hash = json.dumps(rag_payload, ensure_ascii=False, sort_keys=True)
                elif isinstance(payload.get("messages"), list) and payload["messages"]:
                    rag_payload = {"messages": payload["messages"]}
                    text_for_hash = json.dumps(payload["messages"], ensure_ascii=False, sort_keys=True)
                else:
                    self._error(400, "field 'chunks'/'rag_context'/'retrieved_documents'/'documents'/'docs' or 'text' is required")
                    return
                findings = _scan_rag_payload(rag_payload, policy=self.server.current_policy(),
                                             trusted_sources=trusted or None)
                _kb_cur = self.server.current_kb_manifest()
                kb_enabled = _kb_cur is not None
                kb_findings = []
                if kb_enabled:
                    from .kb_manifest import verify_manifest as _kb_verify
                    kb_res = _kb_verify(rag_payload, _kb_cur, secret=self.server.kb_secret)
                    kb_findings = list(kb_res.get("findings") or [])
                    _seen = {(f.get("rule"), int(f.get("chunk_index") or 0), str(f.get("evidence") or "")[:120]) for f in findings}
                    for _kf in kb_findings:
                        _key = (_kf.get("rule"), int(_kf.get("chunk_index") or 0), str(_kf.get("evidence") or "")[:120])
                        if _key not in _seen:
                            _seen.add(_key)
                            findings.append(_kf)
            except ValueError as e:
                self._error(400, str(e))
                return
            blocking = _rag_blocking(findings, fail_on)
            blocked = bool(blocking)
            by_sev: dict[str, int] = {}
            for f in findings:
                sv = str(f.get("severity") or "unknown")
                by_sev[sv] = by_sev.get(sv, 0) + 1
            verdict = "BLOCK" if blocked else "ALLOW"
            kb_rules = sorted({str(f.get("rule") or "") for f in kb_findings})
            self._bump("requests")
            self._bump("blocked" if blocked else "allowed", "rag")
            if kb_enabled:
                self._bump("kb_checked")
                if kb_rules:
                    self._bump("kb_flagged")
            duration_ms = int((time.monotonic() - started) * 1000)
            self.server.audit({**base_event, "status": 403 if blocked else 200, "mode": "rag",
                               "fail_on": fail_on, "verdict": verdict, "blocked": blocked,
                               "findings": len(findings), "blocking": len(blocking),
                               "rules": sorted({str(f.get("rule") or "") for f in findings}),
                               "kb_checked": kb_enabled, "kb_findings": len(kb_findings), "kb_rules": kb_rules,
                               "by_severity": by_sev, "bytes": len(raw),
                               "text_sha256": hashlib.sha256(text_for_hash.encode("utf-8")).hexdigest()[:16],
                               "duration_ms": duration_ms})
            self._send(403 if blocked else 200, {
                "ok": True, "request_id": rid, "verdict": verdict, "blocked": blocked,
                "mode": "rag", "rag": True, "fail_on": fail_on, "conversation": False,
                "kb": {"enabled": kb_enabled, "findings": len(kb_findings), "rules": kb_rules},
                "findings": findings,
                "summary": {"total": len(findings), "blocking": len(blocking), "by_severity": by_sev,
                            "max_severity": max((str(f.get("severity") or "low") for f in findings),
                                                key=lambda x: SEV_RANK.get(x, 0), default="")},
            })
            return
        text = payload.get("text")
        messages = payload.get("messages")
        conv_mode = False
        if messages is not None:
            if not isinstance(messages, list) or not messages:
                self._error(400, "field 'messages' must be a non-empty array")
                return
            mode = str(payload.get("mode") or "input").lower()
            if mode != "input":
                self._error(400, "field 'mode' must be 'input' for messages (conversation) requests")
                return
            conv_mode = True
        elif not isinstance(text, str):
            self._error(400, "field 'text' must be a string (or provide 'messages' array)")
            return
        else:
            mode = str(payload.get("mode") or "input").lower()
            if mode not in MODES:
                self._error(400, "field 'mode' must be input/output/tool")
                return
        fail_on = str(payload.get("fail_on") or self.server.fail_on).lower()
        if fail_on not in FAIL_ON_CHOICES:
            self._error(400, "field 'fail_on' must be critical/high/medium/any")
            return
        if conv_mode:
            from .multiturn import scan_conversation
            findings = scan_conversation(messages, policy=self.server.current_policy())
            text_for_hash = json.dumps(messages, ensure_ascii=False, sort_keys=True)
        else:
            findings = scan_text(text, mode, policy=self.server.current_policy())
            text_for_hash = text
        blocking = blocking_findings(findings, fail_on)
        blocked = bool(blocking)
        by_sev: dict[str, int] = {}
        for f in findings:
            s = str(f.get("severity") or "unknown")
            by_sev[s] = by_sev.get(s, 0) + 1
        verdict = "BLOCK" if blocked else "ALLOW"
        self._bump("requests")
        self._bump("blocked" if blocked else "allowed", mode)
        duration_ms = int((time.monotonic() - started) * 1000)
        self.server.audit({**base_event, "status": 403 if blocked else 200, "mode": mode,
                           "fail_on": fail_on, "verdict": verdict, "blocked": blocked,
                           "findings": len(findings), "blocking": len(blocking),
                           "rules": sorted({str(f.get("rule") or "") for f in findings}),
                           "by_severity": by_sev, "bytes": len(raw),
                           "text_sha256": hashlib.sha256(text_for_hash.encode("utf-8")).hexdigest()[:16],
                           "duration_ms": duration_ms})
        self._send(403 if blocked else 200, {
            "ok": True, "request_id": rid, "verdict": verdict, "blocked": blocked,
            "mode": mode, "rag": False, "fail_on": fail_on, "conversation": conv_mode,
            "findings": findings,
            "summary": {"total": len(findings), "blocking": len(blocking), "by_severity": by_sev,
                        "max_severity": max((str(f.get("severity") or "low") for f in findings),
                                            key=lambda s: SEV_RANK.get(s, 0), default="")},
        })


def make_server(host: str = "127.0.0.1", port: int = 8787, token: str = "",
                fail_on: str = "high", max_body: int = MAX_BODY_DEFAULT,
                quiet: bool = True, rate_limit: int = 120, rate_window: float = 60.0,
                audit_log: str = "", request_timeout: float = 15.0,
                policy: dict | None = None, policy_path: str = "",
                policy_reload: bool = False,
                kb_manifest: dict | None = None, kb_manifest_path: str = "",
                kb_secret: str = "", kb_manifest_reload: bool = False) -> GuardServer:
    if not bind_allowed(host, token):
        raise ValueError("监听非本机地址必须设置 --token")
    return GuardServer((host, int(port)), GuardHandler, token=token, fail_on=fail_on,
                       max_body=max_body, quiet=quiet, rate_limit=rate_limit,
                       rate_window=rate_window, audit_log=audit_log,
                       request_timeout=request_timeout, policy=policy,
                       policy_path=policy_path, policy_reload=policy_reload,
                       kb_manifest=kb_manifest, kb_manifest_path=kb_manifest_path,
                       kb_secret=kb_secret, kb_manifest_reload=kb_manifest_reload)