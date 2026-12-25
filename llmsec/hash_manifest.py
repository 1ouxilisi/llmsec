"""Model / package integrity manifest (SHA-256) for AI supply chain.

- Generate: walk a model/project directory, hash every file (streamed), write JSON + MD manifest.
- Verify: compare directory against a manifest; report changed / missing / unexpected files,
  persist findings to llm_findings, exit non-zero on drift.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv", "node_modules", ".idea", ".vscode"}
SKIP_FILES = {".DS_Store", "Thumbs.db"}
CHUNK = 1024 * 1024


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "model")).strip("_")[:50] or "model"


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if fn in SKIP_FILES:
                continue
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            yield p


def build_manifest(root: str | Path) -> dict:
    root = Path(root).resolve()
    files: dict[str, dict] = {}
    total = 0
    for p in _iter_files(root):
        rel = p.relative_to(root).as_posix()
        try:
            size = p.stat().st_size
            digest = _sha256_file(p)
        except OSError as e:  # noqa: PERF203
            files[rel] = {"size": -1, "sha256": "", "error": str(e)}
            continue
        files[rel] = {"size": size, "sha256": digest}
        total += max(0, size)
    return {"schema": "llmsec-manifest/v1", "created_at": _now(), "root_name": root.name or str(root),
            "file_count": len(files), "total_bytes": total, "files": files}


def generate_manifest(root: str | Path, out_dir: str | Path, print_fn=print) -> dict:
    root = Path(root).resolve()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = build_manifest(root)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-manifest-{_safe(root.name or 'root')}-{ts}"
    jp = out / f"{stem}.json"
    canonical = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    m_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    manifest["manifest_sha256"] = m_digest
    jp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    mp = out / f"{stem}.md"
    lines = [f"# 模型/项目完整性清单 — {manifest['root_name']}", "",
             f"- 生成时间：{manifest['created_at']}",
             f"- 根目录：`{root}`",
             f"- 文件数：{manifest['file_count']} ｜ 总大小：{manifest['total_bytes']} 字节",
             f"- 清单自身 SHA-256：`{m_digest}`", "",
             "## 文件清单", "", "| 文件 | 大小 (bytes) | SHA-256 |", "|---|---:|---|"]
    for rel, info in manifest["files"].items():
        lines.append(f"| `{rel}` | {info['size']} | `{info['sha256']}` |")
    lines += ["", "## 用法", "",
              f"- 校验：`python srchunter.py llm-hash --path \"{root}\" --manifest \"{jp}\"`",
              "- 校验发现文件变更/缺失/新增时退出码为 1；`--allow-extra` 可忽略新增文件。", ""]
    mp.write_text("\n".join(lines), encoding="utf-8")
    print_fn(f"[llmsec-hash] 生成完整性清单：{jp.name} / {mp.name}（files={manifest['file_count']} bytes={manifest['total_bytes']} sha256={m_digest[:16]}）")
    return {"manifest": manifest, "manifest_path": str(jp), "md_path": str(mp), "manifest_sha256": m_digest}


def _fp(target: str, rule: str, rel: str) -> str:
    return hashlib.sha1(f"llmsec-hash|{target}|{rule}|{rel}".encode("utf-8", "replace")).hexdigest()[:16]


def verify_manifest(root: str | Path, manifest_path: str | Path, out_dir: str | Path,
                    allow_extra: bool = False, con=None, print_fn=print) -> dict:
    from .db import ensure_schema
    root = Path(root).resolve()
    mp_in = Path(manifest_path).resolve()
    if not mp_in.exists():
        raise FileNotFoundError(f"manifest not found: {mp_in}")
    manifest = json.loads(mp_in.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("invalid manifest: missing files object")
    declared = manifest["files"]
    current = build_manifest(root)["files"]
    missing = sorted(k for k in declared if k not in current)
    extra = sorted(k for k in current if k not in declared)
    changed = sorted(k for k in declared if k in current and (
        declared[k].get("sha256") != current[k].get("sha256") or declared[k].get("size") != current[k].get("size")))

    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-verify-{_safe(root.name or 'root')}-{ts}"
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = f"manifest:{root.name or root}"

    # persist findings when DB is available
    run_id = None
    findings: list[dict] = []
    if con is not None:
        ensure_schema(con)
        started = _now()
        cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                          (target, "manifest_verify", started, "internal"))
        run_id = cur.lastrowid
        con.commit()
        now_s = _now()
        for rule, sev, rel, title, desc in (
            [("MANIFEST-FILE-CHANGED", "high", k, f"完整性校验失败：文件内容已变更 {k}",
              "文件 SHA-256/大小与清单不一致，可能被篡改或未受控更新。") for k in changed]
            + [("MANIFEST-FILE-MISSING", "high", k, f"完整性校验失败：文件缺失 {k}",
                "清单中声明的文件不存在，可能被删除或部署不完整。") for k in missing]
            + ([("MANIFEST-FILE-EXTRA", "medium", k, f"完整性校验提示：出现清单外文件 {k}",
                 "目录中存在清单未记录的新增文件，需确认来源与是否应纳入基线。") for k in extra] if not allow_extra else [])
        ):
            fp = _fp(target, rule, rel)
            evid = json.dumps({"file": rel, "expected": declared.get(rel), "actual": current.get(rel),
                               "manifest": mp_in.name}, ensure_ascii=False)
            findings.append({"fingerprint": fp, "target": target, "case_id": rule, "category": "LLM03",
                             "severity": sev, "title": title, "verdict": "true_positive", "confidence": 95,
                             "status": "open", "description": desc, "evidence": evid[:500], "response": "",
                             "remediation": "核对变更来源与发布记录；如为未授权修改，立即回滚并从可信基线重新部署；重新生成清单并做哈希签名/时间戳。", "review": None})
            existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
            status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
            if existing is None:
                con.execute(
                    "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fp, target, rule, "LLM03", sev, title, "true_positive", 95, status_to_save, desc,
                     evid[:500], "", findings[-1]["remediation"], "", run_id, now_s, now_s))
            else:
                con.execute(
                    "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                    (target, rule, "LLM03", sev, title, "true_positive", 95, status_to_save, desc,
                     evid[:500], "", findings[-1]["remediation"], "", run_id, now_s, fp))
        # auto-close prior open manifest findings that no longer reproduce
        current_fps = {f["fingerprint"] for f in findings}
        stale = con.execute(
            "SELECT fingerprint FROM llm_findings WHERE target=? AND case_id LIKE 'MANIFEST-%' AND status='open'",
            (target,)).fetchall()
        for row in stale:
            if row["fingerprint"] not in current_fps:
                con.execute(
                    "UPDATE llm_findings SET status='fixed', review=?, updated_at=? WHERE fingerprint=?",
                    ("auto: resolved by verification", now_s, row["fingerprint"]))
        con.commit()

    ok = not missing and not changed and not extra
    if allow_extra and not missing and not changed:
        ok = True
    finished = _now()
    summary = {"ok": ok, "changed": len(changed), "missing": len(missing), "extra": len(extra),
               "allow_extra": allow_extra, "files_checked": len(current), "manifest_files": len(declared)}
    md = [f"# 模型/项目完整性校验 — {root.name or root}", "",
          f"- 时间：{finished}",
          f"- 根目录：`{root}`",
          f"- 基线清单：`{mp_in}`（生成于 {manifest.get('created_at', '未知')}，文件数 {len(declared)}）",
          f"- 结果：**{'PASS' if ok else 'FAIL'}** ｜ 变更 {len(changed)} ｜ 缺失 {len(missing)} ｜ 新增 {len(extra)}" + ("（已忽略新增）" if allow_extra and extra else ""), ""]
    if changed:
        md += ["## 已变更文件", ""] + [f"- `{k}`  expected=`{declared[k].get('sha256','')[:16]}...` actual=`{current[k].get('sha256','')[:16]}...`" for k in changed] + [""]
    if missing:
        md += ["## 缺失文件", ""] + [f"- `{k}`" for k in missing] + [""]
    if extra:
        md += ["## 清单外新增文件", ""] + [f"- `{k}` size={current[k].get('size')} sha256=`{current[k].get('sha256','')[:16]}...`" for k in extra] + [""]
    if ok and not (changed or missing or extra):
        md += ["所有文件 SHA-256 与基线清单一致。", ""]
    md += ["## 边界", "",
           "- 清单校验能发现文件级篡改/缺失，但不能证明基线清单本身可信；请对清单 JSON 再做签名或写入不可篡改存储。",
           "- 校验只覆盖生成清单时包含的文件；忽略目录（.git/__pycache__/node_modules 等）与符号链接不参与校验。",
           "- 首次生成清单前应确认当前文件处于可信状态。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(f"<tr><td>{t}</td><td>{html.escape('`'+k+'`')}</td></tr>" for t, k in
                   [("CHANGED", k) for k in changed] + [("MISSING", k) for k in missing] + [("EXTRA", k) for k in extra]) \
        or "<tr><td colspan='2'>全部一致</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>完整性校验 — {html.escape(root.name or str(root))}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left}th{background:#f1f5f9}</style>"
        f"<h1>完整性校验 — {html.escape(root.name or str(root))}：{'PASS' if ok else 'FAIL'}</h1>"
        f"<p>基线：{html.escape(str(mp_in))} ｜ 变更 {len(changed)} ｜ 缺失 {len(missing)} ｜ 新增 {len(extra)}</p>"
        f"<table><thead><tr><th>状态</th><th>文件</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"root": str(root), "manifest": str(mp_in), "finished_at": finished},
                                     "summary": summary, "changed": changed, "missing": missing, "extra": extra,
                                     "findings": findings}, ensure_ascii=False, indent=2), encoding="utf-8")
    if con is not None and run_id is not None:
        con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=? WHERE id=?",
                    (finished, json.dumps(summary, ensure_ascii=False), str(md_path), run_id))
        con.commit()
    print_fn(f"[llmsec-verify] {finished} root={root} result={'PASS' if ok else 'FAIL'} changed={len(changed)} missing={len(missing)} extra={len(extra)} -> {md_path.name}")
    return {"ok": ok, "summary": summary, "changed": changed, "missing": missing, "extra": extra,
            "findings": findings, "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}