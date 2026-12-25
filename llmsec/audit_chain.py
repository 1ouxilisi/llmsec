"""Tamper-evident hash chain for Guard / Proxy JSONL audit logs (v23).

Each chained audit record carries:
  "chain": "v1", "seq": N, "prev_hash": <previous record hash | GENESIS>, "hash": sha256(record without hash)

The hash is computed over canonical JSON (UTF-8, sorted keys, compact separators)
of every other field. Legacy audit records without chain fields are accepted as
an unchained prefix before the first chained record; any unchained record after
the chain starts, seq/prev mismatch or hash mismatch flags the file as BROKEN.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

CHAIN_VERSION = "v1"
GENESIS = "0" * 64
MAX_ISSUES = 50
ANCHOR_SIGN_ALG = "hmac-sha256"


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    blob = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def chain_stamp(record: dict, seq: int, prev_hash: str) -> dict:
    rec = dict(record)
    rec["chain"] = CHAIN_VERSION
    rec["seq"] = int(seq)
    rec["prev_hash"] = prev_hash or GENESIS
    rec["hash"] = record_hash(rec)
    return rec


def _iter_records(lines):
    for no, line in enumerate(lines, start=1):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except Exception:  # noqa: BLE001
            yield no, None
            continue
        yield no, obj if isinstance(obj, dict) else None


def chain_tail(path: str | Path) -> tuple[int, str]:
    """Return (seq, hash) of last chained record; (0, GENESIS) if none/legacy."""
    p = Path(path)
    if not p.exists():
        return 0, GENESIS
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0, GENESIS
    last = None
    for line in lines:
        s = line.strip()
        if s:
            last = s
    if not last:
        return 0, GENESIS
    try:
        obj = json.loads(last)
    except Exception:  # noqa: BLE001
        return 0, GENESIS
    if isinstance(obj, dict) and "chain" in obj and isinstance(obj.get("seq"), int) and isinstance(obj.get("hash"), str):
        return int(obj["seq"]), str(obj["hash"])
    return 0, GENESIS


def verify_records(records: list[dict | None], lines: list[int] | None = None) -> dict:
    """Verify one file's parsed JSONL records (None = invalid JSON line)."""
    issues: list[dict] = []
    chained = 0
    legacy = 0
    last_seq = 0
    last_hash = GENESIS
    chain_started = False
    for i, rec in enumerate(records):
        line_no = lines[i] if lines and i < len(lines) else i + 1
        if rec is None:
            if chain_started:
                issues.append({"line": line_no, "code": "INVALID_RECORD", "detail": "链开始后出现非法 JSON/非对象记录"})
            continue
        has_chain = ("chain" in rec) or ("hash" in rec)
        if not has_chain:
            if chain_started:
                issues.append({"line": line_no, "code": "UNCHAINED_AFTER_CHAIN",
                               "detail": "哈希链开始后出现无链字段记录（可能被插入/替换）"})
            else:
                legacy += 1
            continue
        chain_started = True
        chained += 1
        expected_seq = last_seq + 1
        expected_prev = GENESIS if last_seq == 0 else last_hash
        if rec.get("chain") != CHAIN_VERSION:
            issues.append({"line": line_no, "code": "UNKNOWN_CHAIN", "detail": f"chain={rec.get('chain')!r}"})
        seq = rec.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            issues.append({"line": line_no, "code": "BAD_SEQ", "detail": f"seq={seq!r}"})
            seq = expected_seq
        elif seq != expected_seq:
            issues.append({"line": line_no, "code": "SEQ_MISMATCH",
                           "detail": f"seq={seq} expected={expected_seq}（记录缺失/重复/重排）"})
        if rec.get("prev_hash") != expected_prev:
            issues.append({"line": line_no, "code": "PREV_HASH_MISMATCH",
                           "detail": f"prev_hash={str(rec.get('prev_hash'))[:12]}… expected={expected_prev[:12]}…"})
        got_hash = rec.get("hash")
        calc = record_hash(rec)
        if not isinstance(got_hash, str) or got_hash != calc:
            issues.append({"line": line_no, "code": "HASH_MISMATCH",
                           "detail": f"hash={str(got_hash)[:12]}… computed={calc[:12]}…（记录内容被改动）"})
        last_seq = seq if isinstance(seq, int) and not isinstance(seq, bool) else expected_seq
        last_hash = got_hash if isinstance(got_hash, str) and got_hash else calc
    present = chained > 0
    valid = (not issues) if present else True
    return {"present": present, "valid": bool(valid), "chained": chained, "legacy": legacy,
            "issues": issues[:MAX_ISSUES], "issue_count": len(issues),
            "last_seq": last_seq, "last_hash": last_hash}


def verify_file(path: str | Path) -> dict:
    p = Path(path)
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        return {"file": p.name, "present": False, "valid": False, "chained": 0, "legacy": 0,
                "issues": [{"line": 0, "code": "READ_ERROR", "detail": type(e).__name__}],
                "issue_count": 1, "last_seq": 0, "last_hash": GENESIS}
    numbered = list(_iter_records(lines))
    res = verify_records([r for _, r in numbered], [no for no, _ in numbered])
    return {"file": p.name, **res}


ANCHOR_VERSION = 1


def _anchor_canonical(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def anchor_signature_value(doc: dict, secret: str) -> str:
    """Compute HMAC-SHA256 over the anchor document excluding its `signature` field."""
    return hmac.new(str(secret).encode("utf-8"), _anchor_canonical(doc).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def sign_anchor(doc: dict, secret: str, key_id: str = "") -> dict:
    """Return a copy of the anchor document with an HMAC-SHA256 signature."""
    if not secret:
        raise ValueError("签名锚点需要非空密钥")
    signed = {k: v for k, v in doc.items() if k != "signature"}
    signed["signature"] = {"alg": ANCHOR_SIGN_ALG, "key_id": str(key_id or ""),
                           "value": anchor_signature_value(signed, secret)}
    return signed


def make_anchor(files: list[str] | list[Path], secret: str = "", key_id: str = "") -> dict:
    """Build an external anchor snapshot from the current chain heads (optional HMAC signing)."""
    from datetime import datetime
    entries: list[dict] = []
    for fp in files:
        vf = verify_file(fp)
        if not vf.get("present"):
            continue
        if not vf.get("valid"):
            raise ValueError(f"日志哈希链校验失败，拒绝生成锚点：{Path(fp).name}")
        entries.append({"file": Path(fp).name, "last_seq": int(vf["last_seq"]),
                        "last_hash": str(vf["last_hash"]), "chained": int(vf["chained"]),
                        "legacy": int(vf["legacy"])})
    if not entries:
        raise ValueError("没有可锚定的哈希链日志（日志缺失链字段或为空）")
    doc = {"version": ANCHOR_VERSION,
           "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           "files": entries}
    if secret:
        return sign_anchor(doc, secret, key_id=key_id)
    return doc


def _seq_hashes(path: str | Path) -> dict[int, str]:
    p = Path(path)
    out: dict[int, str] = {}
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for _, rec in _iter_records(lines):
        if not isinstance(rec, dict):
            continue
        seq = rec.get("seq")
        if isinstance(seq, int) and not isinstance(seq, bool) and isinstance(rec.get("hash"), str):
            out[seq] = str(rec["hash"])
    return out


def validate_anchor(doc) -> dict:
    if not isinstance(doc, dict):
        raise ValueError("锚点文件顶层必须是 JSON 对象")
    if doc.get("version") != ANCHOR_VERSION:
        raise ValueError(f"仅支持锚点 version={ANCHOR_VERSION}")
    entries = doc.get("files")
    if not isinstance(entries, list) or not entries:
        raise ValueError("锚点文件缺少非空 files 数组")
    out: list[dict] = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise ValueError(f"锚点 files[{i}] 必须是对象")
        name = e.get("file")
        seq = e.get("last_seq")
        h = e.get("last_hash")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise ValueError(f"锚点 files[{i}].file 必须是文件名")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise ValueError(f"锚点 files[{i}].last_seq 必须是正整数")
        if not isinstance(h, str) or len(h) != 64:
            raise ValueError(f"锚点 files[{i}].last_hash 必须是 64 位 sha256")
        entry_out = dict(e)
        entry_out.update({"file": name, "last_seq": seq, "last_hash": h})
        out.append(entry_out)
    sig = doc.get("signature")
    if sig is not None:
        if not isinstance(sig, dict):
            raise ValueError("锚点 signature 必须是对象")
        if sig.get("alg") != ANCHOR_SIGN_ALG:
            raise ValueError(f"不支持的锚点签名算法：{sig.get('alg')!r}（仅支持 {ANCHOR_SIGN_ALG}）")
        val = sig.get("value")
        if not isinstance(val, str) or len(val) != 64 or any(c not in "0123456789abcdef" for c in val.lower()):
            raise ValueError("锚点 signature.value 必须是 64 位 hex HMAC-SHA256")
        if sig.get("key_id") is not None and not isinstance(sig.get("key_id"), str):
            raise ValueError("锚点 signature.key_id 必须是字符串")
    return {**doc, "files": out}


def verify_anchor(files: list[str] | list[Path], anchor_doc: dict, secret: str = "",
                  require_signature: bool = False, key_id: str = "") -> dict:
    """Verify current logs against an external anchor snapshot (optional HMAC signature check)."""
    doc = validate_anchor(anchor_doc)
    issues: list[dict] = []
    sig = doc.get("signature")
    signed = isinstance(sig, dict)
    sig_valid = None
    sig_key_id = str(sig.get("key_id") or "") if signed else ""
    sig_alg = str(sig.get("alg") or "") if signed else ""
    if signed:
        if not secret:
            issues.append({"file": "-", "code": "ANCHOR_SIGNATURE_SECRET_MISSING",
                           "detail": "锚点已签名但未提供校验密钥（环境变量未设置）"})
            sig_valid = False
        else:
            expected = anchor_signature_value(doc, secret)
            if not hmac.compare_digest(expected, str(sig.get("value") or "")):
                issues.append({"file": "-", "code": "ANCHOR_SIGNATURE_INVALID",
                               "detail": "HMAC-SHA256 与锚点签名不一致（锚点被改动或密钥错误）"})
                sig_valid = False
            elif key_id and sig_key_id != key_id:
                issues.append({"file": "-", "code": "ANCHOR_KEY_ID_MISMATCH",
                               "detail": f"锚点 key_id={sig_key_id or '-'} 与期望 {key_id} 不一致"})
                sig_valid = False
            else:
                sig_valid = True
    elif require_signature:
        issues.append({"file": "-", "code": "ANCHOR_UNSIGNED",
                       "detail": "锚点未签名（缺少 signature），require_signature 要求签名锚点"})
        sig_valid = False
    by_name: dict[str, Path] = {}
    for fp in files:
        p = Path(fp)
        by_name.setdefault(p.name, p)
    checked = 0
    for e in doc["files"]:
        name = e["file"]
        checked += 1
        fp = by_name.get(name)
        if fp is None:
            issues.append({"file": name, "code": "ANCHOR_FILE_MISSING", "detail": "锚点中记录的文件未提供"})
            continue
        vf = verify_file(fp)
        if not vf.get("present"):
            issues.append({"file": name, "code": "ANCHOR_CHAIN_MISSING", "detail": "当前日志没有哈希链，无法对照锚点"})
            continue
        if not vf.get("valid"):
            issues.append({"file": name, "code": "ANCHOR_CHAIN_BROKEN",
                           "detail": f"当前日志链已失效（issues={vf.get('issue_count')}）"})
        cur_last = int(vf.get("last_seq") or 0)
        if cur_last < e["last_seq"]:
            issues.append({"file": name, "code": "ANCHOR_TRUNCATED",
                           "detail": f"当前 last_seq={cur_last} < 锚点 last_seq={e['last_seq']}（尾部被截断）"})
            continue
        seq_map = _seq_hashes(fp)
        got = seq_map.get(e["last_seq"])
        if got is None:
            issues.append({"file": name, "code": "ANCHOR_RECORD_MISSING",
                           "detail": f"找不到锚点 seq={e['last_seq']} 的链记录"})
        elif got != e["last_hash"]:
            issues.append({"file": name, "code": "ANCHOR_HASH_MISMATCH",
                           "detail": f"seq={e['last_seq']} hash={got[:12]}… 与锚点 {e['last_hash'][:12]}… 不一致（整链被重写？）"})
    return {"present": True, "valid": not issues, "checked": checked,
            "issue_count": len(issues), "issues": issues[:MAX_ISSUES],
            "anchor_generated_at": str(doc.get("generated_at") or ""),
            "signed": signed, "signature_valid": sig_valid,
            "key_id": sig_key_id, "alg": sig_alg}


ANCHOR_HISTORY_VERSION = 1


def _anchor_files_key(doc: dict) -> tuple:
    return tuple(sorted((str(e.get("file") or ""), int(e.get("last_seq") or 0), str(e.get("last_hash") or ""))
                        for e in (doc.get("files") or []) if isinstance(e, dict)))


def _last_history_anchor(path: Path) -> dict | None:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for raw in reversed(lines):
        s = raw.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except Exception:  # noqa: BLE001
            return None
        return obj.get("anchor") if isinstance(obj, dict) and isinstance(obj.get("anchor"), dict) else None
    return None


def append_anchor_history(path: str | Path, anchor_doc: dict) -> dict:
    """Append a signed/unsigned anchor snapshot to an append-only hash-chained anchor history.

    The ledger is JSONL where each line is a `chain_stamp`-ed record containing the anchor doc.
    Re-appending the same file/seq/hash snapshot is a no-op (deduplicated), so a watch loop
    writing `--anchor-out` every cycle does not grow the ledger when nothing changed.
    """
    from datetime import datetime
    doc = validate_anchor(anchor_doc)
    p = Path(path)
    prev_seq, prev_hash = 0, GENESIS
    if p.exists():
        vf = verify_file(p)
        if vf.get("present") and not vf.get("valid"):
            raise ValueError(f"锚点历史哈希链校验失败（issues={vf.get('issue_count')}），拒绝追加：{p.name}")
        if vf.get("legacy"):
            raise ValueError(f"锚点历史包含无链记录（legacy={vf.get('legacy')}），拒绝追加：{p.name}")
        prev_seq, prev_hash = int(vf.get("last_seq") or 0), str(vf.get("last_hash") or GENESIS)
        last_anchor = _last_history_anchor(p)
        if last_anchor is not None:
            try:
                last_norm = validate_anchor(last_anchor)
            except ValueError:
                last_norm = None
            if last_norm is not None and _anchor_files_key(last_norm) == _anchor_files_key(doc):
                return {"appended": False, "deduped": True, "path": str(p), "seq": prev_seq,
                        "hash": prev_hash, "entries": int(vf.get("chained") or 0)}
    rec = {"type": "anchor_record", "version": ANCHOR_HISTORY_VERSION,
           "recorded_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "anchor": doc}
    stamped = chain_stamp(rec, prev_seq + 1, prev_hash)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(stamped, ensure_ascii=False) + "\n")
    return {"appended": True, "deduped": False, "path": str(p), "seq": stamped["seq"],
            "hash": stamped["hash"], "entries": prev_seq + 1}


def load_anchor_history(path: str | Path) -> dict:
    """Load and verify an anchor history ledger (hash chain + anchor doc schema)."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"锚点历史文件不存在：{p}")
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        raise ValueError(f"锚点历史读取失败：{type(e).__name__}: {e}") from e
    vf = verify_file(p)
    issues: list[dict] = []
    if not vf.get("present"):
        issues.append({"file": p.name, "code": "ANCHOR_HISTORY_CHAIN_MISSING",
                       "detail": "锚点历史没有任何哈希链记录"})
    if vf.get("legacy"):
        issues.append({"file": p.name, "code": "ANCHOR_HISTORY_UNCHAINED",
                       "detail": f"锚点历史含 {vf.get('legacy')} 条无链记录"})
    for it in vf.get("issues", []) or []:
        issues.append({"file": p.name, "code": "ANCHOR_HISTORY_CHAIN_INVALID",
                       "detail": f"line {it.get('line')}: {it.get('code')} {it.get('detail')}"})
    entries: list[dict] = []
    for no, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(obj, dict) or obj.get("type") != "anchor_record" or obj.get("version") != ANCHOR_HISTORY_VERSION:
            issues.append({"file": p.name, "code": "ANCHOR_HISTORY_RECORD_INVALID",
                           "detail": f"line {no}: 不是 anchor_record(version={ANCHOR_HISTORY_VERSION}) 记录"})
            continue
        try:
            doc = validate_anchor(obj.get("anchor"))
        except ValueError as e:
            issues.append({"file": p.name, "code": "ANCHOR_HISTORY_RECORD_INVALID",
                           "detail": f"line {no}: 锚点无效：{e}"})
            continue
        entries.append({"seq": obj.get("seq"), "hash": str(obj.get("hash") or ""),
                        "recorded_at": str(obj.get("recorded_at") or ""), "anchor": doc})
    return {"present": True, "valid": not issues, "chain_valid": bool(vf.get("present") and vf.get("valid") and not vf.get("legacy")),
            "entry_count": len(entries), "entries": entries, "issues": issues[:MAX_ISSUES],
            "issue_count": len(issues), "last_seq": int(vf.get("last_seq") or 0),
            "last_hash": str(vf.get("last_hash") or GENESIS)}


def check_anchor_history(anchor_doc: dict, history_path: str | Path) -> dict:
    """Check a presented anchor against an append-only anchor history to detect rollback.

    Flags:
      - ANCHOR_ROLLBACK: presented anchor's last_seq is older than the newest recorded seq for a file
      - ANCHOR_HISTORY_CONFLICT: same file+seq recorded with a different hash
      - ANCHOR_HISTORY_CHAIN_INVALID / ANCHOR_HISTORY_UNCHAINED / ANCHOR_HISTORY_RECORD_INVALID
    """
    doc = validate_anchor(anchor_doc)
    lh = load_anchor_history(history_path)
    issues: list[dict] = list(lh.get("issues") or [])
    latest: dict[str, dict] = {}
    seen_entries: list[tuple[int | None, str, int, str, str]] = []
    for ent in lh.get("entries", []):
        for ef in ent["anchor"]["files"]:
            name, seq, h = ef["file"], int(ef["last_seq"]), ef["last_hash"]
            seen_entries.append((ent.get("seq"), name, seq, h, ent.get("recorded_at") or ""))
            cur = latest.get(name)
            if cur is None or seq > cur["last_seq"]:
                latest[name] = {"last_seq": seq, "last_hash": h, "entry_seq": ent.get("seq"),
                                "recorded_at": ent.get("recorded_at") or ""}
    matched = 0
    for e in doc["files"]:
        name, seq, h = e["file"], int(e["last_seq"]), e["last_hash"]
        hit = any(sn == name and ss == seq and sh == h for _, sn, ss, sh, _ in seen_entries)
        if hit:
            matched += 1
        cur = latest.get(name)
        if cur and cur["last_seq"] > seq:
            issues.append({"file": name, "code": "ANCHOR_ROLLBACK",
                           "detail": (f"锚点 last_seq={seq} 落后于锚点历史最新 last_seq={cur['last_seq']}"
                                      f"（疑似回滚到更早的有效签名锚点；历史条目 seq={cur['entry_seq']} 时间={cur['recorded_at'] or '-'}）")})
        for _, sn, ss, sh, _ in seen_entries:
            if sn == name and ss == seq and sh != h:
                issues.append({"file": name, "code": "ANCHOR_HISTORY_CONFLICT",
                               "detail": f"锚点 seq={seq} hash={h[:12]}… 与历史同 seq 记录 hash={sh[:12]}… 冲突（链/锚点不一致）"})
                break
    seen_issue_keys: set[tuple] = set()
    uniq: list[dict] = []
    for it in issues:
        key = (it.get("code"), it.get("file"), it.get("detail"))
        if key not in seen_issue_keys:
            seen_issue_keys.add(key)
            uniq.append(it)
    return {"checked": len(doc["files"]), "valid": not uniq, "issue_count": len(uniq),
            "issues": uniq[:MAX_ISSUES], "entry_count": int(lh.get("entry_count") or 0),
            "matched": matched, "in_history": matched == len(doc["files"]),
            "anchor_history_valid": bool(lh.get("valid"))}


def verify_files(paths: list[str] | list[Path]) -> dict:
    files: list[dict] = []
    any_present = False
    issues_total = 0
    chained_total = 0
    legacy_total = 0
    invalid_files = 0
    for fp in paths:
        r = verify_file(fp)
        files.append(r)
        any_present = any_present or bool(r.get("present"))
        issues_total += int(r.get("issue_count") or 0)
        chained_total += int(r.get("chained") or 0)
        legacy_total += int(r.get("legacy") or 0)
        if r.get("present") and not r.get("valid"):
            invalid_files += 1
    return {"present": any_present, "valid": issues_total == 0, "chained": chained_total,
            "legacy": legacy_total, "issue_count": issues_total, "invalid_files": invalid_files,
            "files": files}