"""Finding triage helpers for llmsec (v15): status/review management."""

from __future__ import annotations

from datetime import datetime

from .db import ensure_schema

VALID_STATUS = ("open", "fixed", "ignored")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def triage_findings(con, fingerprints: list[str] | None = None, target: str = "",
                    rule: str = "", all_flag: bool = False, status: str = "",
                    review: str = "") -> dict:
    ensure_schema(con)
    status = (status or "").lower()
    if status not in VALID_STATUS:
        raise ValueError("status 必须是 open / fixed / ignored")
    review = str(review or "").strip()
    if status in ("ignored", "fixed") and not review:
        raise ValueError(f"标记为 {status} 必须通过 --review 说明原因")
    fps = [x.strip() for x in (fingerprints or []) if x and x.strip()]
    where: list[str] = []
    params: list = []
    if fps:
        where.append("fingerprint IN (" + ",".join("?" for _ in fps) + ")")
        params.extend(fps)
    if target:
        where.append("target LIKE ?")
        params.append(f"%{target}%")
    if rule:
        where.append("case_id LIKE ?")
        params.append(f"%{rule}%")
    if not where and not all_flag:
        raise ValueError("必须指定 --fingerprint / --target / --rule，或显式 --all")
    where_sql = " AND ".join(where) if where else "1=1"
    rows = con.execute(f"SELECT fingerprint FROM llm_findings WHERE {where_sql}", params).fetchall()
    now = _now()
    con.execute(f"UPDATE llm_findings SET status=?, review=?, updated_at=? WHERE {where_sql}",
                [status, review, now] + params)
    con.commit()
    return {"updated": len(rows), "status": status, "review": review,
            "fingerprints": [r["fingerprint"] for r in rows]}


def list_findings(con, status: str = "", target: str = "", limit: int = 100) -> list[dict]:
    ensure_schema(con)
    where: list[str] = []
    params: list = []
    st = (status or "").lower()
    if st:
        if st not in VALID_STATUS:
            raise ValueError("status 必须是 open / fixed / ignored")
        where.append("status=?")
        params.append(st)
    if target:
        where.append("target LIKE ?")
        params.append(f"%{target}%")
    sql = ("SELECT fingerprint,target,case_id,category,severity,status,review,updated_at "
           "FROM llm_findings")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY updated_at DESC LIMIT ?"
    params.append(int(limit or 100))
    return [dict(r) for r in con.execute(sql, params).fetchall()]