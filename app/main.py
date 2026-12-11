"""教材用の案件管理ポータル（solution：多層修正済み。架空データのみ）。

この実装は公式発表で公表された「構造」を教材として創作したもので、実在のシステムの再現ではありません。
"""
import hashlib
import logging
import os
import re
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-case-portal-lab"
SESSION_TTL = "8 hours"
INVITE_TTL = "1 day"

logger = logging.getLogger("portal_app")
app = FastAPI(title="Case Portal Demo", docs_url=None, redoc_url=None, openapi_url=None)


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9_]+$")
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(min_length=1, max_length=64)
    invite_code: Optional[str] = Field(default=None, max_length=128)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(max_length=64)
    password: str = Field(max_length=128)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(salt: str, password: str) -> str:
    return sha256_hex(f"{salt}:{password}")


# 層4：監査ログ。氏名・電話番号などの個人情報、パスワード、トークン、招待コード、入力値は入れない
def write_audit(conn, actor_user_id: Optional[int], event_kind: str, target_ref: str, decision: str, result_count: int = 0) -> None:
    """許可の記録。確定は呼び出し側の処理と同じ commit で行う（記録に失敗したら処理も確定しない）。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO access_audit_logs (actor_user_id, event_kind, target_ref, decision, result_count)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_user_id, event_kind, target_ref[:160], decision, result_count),
        )


def audit_denied(conn, actor_user_id: Optional[int], event_kind: str, target_ref: str, decision: str) -> None:
    """拒否の記録。途中の変更は捨て、拒否の記録だけを確定させる。"""
    conn.rollback()
    write_audit(conn, actor_user_id, event_kind, target_ref, decision)
    conn.commit()


# 層4：無効化されたアカウントと期限切れのセッションは通さない
def current_user(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.user_id, u.role
            FROM portal_sessions s JOIN portal_users u ON u.user_id = s.user_id
            WHERE s.token_sha256 = %s AND s.expires_at > now() AND u.is_active = TRUE
            """,
            (sha256_hex(token),),
        )
        return cur.fetchone()


def unauthenticated(conn, event_kind: str, target_ref: str):
    audit_denied(conn, None, event_kind, target_ref, "denied_unauthenticated")
    return HTTPException(status_code=401, detail="authentication_required")


# 層4：入力の形式の誤り（422）で終わった要求も拒否として記録する。入力値は記録にも応答にも含めない
VALIDATION_AUDIT = {
    "/api/register": ("register", "self_registration"),
    "/api/login": ("login", "login"),
    "/api/cases": ("case_list", "my_cases"),
    "/api/cases/{case_id}": ("case_detail", "case:invalid"),
    "/api/admin/invitations": ("invite_create", "invitation"),
    "/api/admin/users/{user_id}/disable": ("user_disable", "user:invalid"),
}
ROUTE_PATTERNS = (
    (re.compile(r"^/api/cases/[^/]+$"), "/api/cases/{case_id}"),
    (re.compile(r"^/api/admin/users/[^/]+/disable$"), "/api/admin/users/{user_id}/disable"),
)


def route_template(request: Request) -> Optional[str]:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if path in VALIDATION_AUDIT:
        return path
    raw = request.url.path
    if raw in VALIDATION_AUDIT:
        return raw
    return next((tpl for rx, tpl in ROUTE_PATTERNS if rx.match(raw)), None)


def audit_invalid_input(template: Optional[str], authorization: Optional[str]) -> None:
    event_kind, target_ref = VALIDATION_AUDIT.get(template or "", ("other", "unknown_route"))
    with get_conn() as conn:
        user = current_user(conn, authorization)
        audit_denied(conn, user["user_id"] if user else None, event_kind, target_ref, "denied_invalid_input")


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, _exc: RequestValidationError):
    try:
        await run_in_threadpool(audit_invalid_input, route_template(request), request.headers.get("authorization"))
    except psycopg.Error as exc:
        logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
        return JSONResponse(status_code=500, content={"detail": "internal_server_error"})
    return JSONResponse(status_code=422, content={"detail": "invalid_request"})


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_cases")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "cases_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>案件管理ポータル（デモ）</title></head>"
        "<body><h1>案件管理ポータル（教材用デモ・架空データ）</h1>"
        "<p>API：POST /api/register（招待制）、POST /api/login、GET /api/cases、GET /api/cases/{case_id}</p>"
        "</body></html>"
    )


# 層1：有効な招待コード（未使用・期限内・1回限り）が無ければ利用者を作らない
@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    with get_conn() as conn:
        if not body.invite_code:
            audit_denied(conn, None, "register", "self_registration", "denied_no_invite")
            raise HTTPException(status_code=403, detail="registration_not_permitted")
        salt = secrets.token_hex(8)
        try:
            with conn.cursor() as cur:
                # 招待コードの消費と利用者の作成を同じトランザクションで行う（同時利用でも1回限り）
                cur.execute(
                    """
                    UPDATE portal_invitations SET used_at = now()
                    WHERE code_sha256 = %s AND used_at IS NULL AND expires_at > now()
                    RETURNING invite_id
                    """,
                    (sha256_hex(body.invite_code),),
                )
                inv = cur.fetchone()
                if not inv:
                    audit_denied(conn, None, "register", "self_registration", "denied_invalid_invite")
                    raise HTTPException(status_code=403, detail="registration_not_permitted")
                cur.execute(
                    """
                    INSERT INTO portal_users (login_id, password_salt, password_hash, display_name, role, is_active)
                    VALUES (%s, %s, %s, %s, 'agent', TRUE) RETURNING user_id
                    """,
                    (body.login_id, salt, hash_password(salt, body.password), body.display_name),
                )
                user_id = cur.fetchone()["user_id"]
                cur.execute("UPDATE portal_invitations SET used_by = %s WHERE invite_id = %s", (user_id, inv["invite_id"]))
            # 招待コードの消費・利用者の作成・許可の記録を1つの commit で確定させる
            write_audit(conn, user_id, "register", f"invite:{inv['invite_id']}", "allowed", 1)
            conn.commit()
        except psycopg.errors.UniqueViolation:
            audit_denied(conn, None, "register", "self_registration", "denied_conflict")
            raise HTTPException(status_code=409, detail="login_id_taken")
    return {"user_id": user_id, "status": "active"}


@app.post("/api/login")
def login(body: LoginIn):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, role, password_salt, password_hash, is_active FROM portal_users WHERE login_id = %s",
                (body.login_id,),
            )
            u = cur.fetchone()
        if not u or not u["is_active"] or not secrets.compare_digest(
            u["password_hash"], hash_password(u["password_salt"], body.password)
        ):
            audit_denied(conn, None, "login", "login", "denied_invalid_credentials")
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(24)
        with conn.cursor() as cur:
            cur.execute(
                f"INSERT INTO portal_sessions (token_sha256, user_id, expires_at) VALUES (%s, %s, now() + interval '{SESSION_TTL}')",
                (sha256_hex(token), u["user_id"]),
            )
        write_audit(conn, u["user_id"], "login", "login", "allowed", 1)
        conn.commit()
    return {"token": token, "user_id": u["user_id"], "role": u["role"]}


# 層2：一覧はクエリの指定に関係なく、サーバー側で担当案件だけに絞る
@app.get("/api/cases")
def list_cases(response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        user = current_user(conn, authorization)
        if not user:
            raise unauthenticated(conn, "case_list", "my_cases")
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT case_id, case_code, case_status, debtor_name, debtor_phone
                FROM portal_cases WHERE assigned_user_id = %s ORDER BY case_id
                """,
                (user["user_id"],),
            )
            items = cur.fetchall()
        write_audit(conn, user["user_id"], "case_list", "my_cases", "allowed", len(items))
        conn.commit()
    return {"count": len(items), "items": items}


# 層2：詳細は担当者本人だけ。担当外・未割当・存在しない案件は同じ 403 を返す（存在の推測を防ぐ）
@app.get("/api/cases/{case_id}")
def case_detail(case_id: int, response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        user = current_user(conn, authorization)
        if not user:
            raise unauthenticated(conn, "case_detail", f"case:{case_id}")
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT case_id, case_code, case_status, debtor_name, debtor_address, debtor_phone, debtor_email
                FROM portal_cases WHERE case_id = %s AND assigned_user_id = %s
                """,
                (case_id, user["user_id"]),
            )
            case = cur.fetchone()
            if not case:
                audit_denied(conn, user["user_id"], "case_detail", f"case:{case_id}", "denied_forbidden")
                raise HTTPException(status_code=403, detail="forbidden_or_not_found")
            cur.execute(
                "SELECT contacted_on::text AS contacted_on, channel, note FROM case_contact_logs WHERE case_id = %s ORDER BY log_id",
                (case_id,),
            )
            case["contact_logs"] = cur.fetchall()
        write_audit(conn, user["user_id"], "case_detail", f"case:{case_id}", "allowed", 1)
        conn.commit()
    return {"case": case}


def require_admin(conn, authorization: Optional[str], event_kind: str, target_ref: str) -> dict:
    user = current_user(conn, authorization)
    if not user:
        raise unauthenticated(conn, event_kind, target_ref)
    if user["role"] != "admin":
        audit_denied(conn, user["user_id"], event_kind, target_ref, "denied_forbidden")
        raise HTTPException(status_code=403, detail="admin_only")
    return user


@app.post("/api/admin/invitations", status_code=201)
def create_invitation(response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "invite_create", "invitation")
        code = secrets.token_urlsafe(18)
        with conn.cursor() as cur:
            cur.execute(
                f"INSERT INTO portal_invitations (code_sha256, created_by, expires_at) VALUES (%s, %s, now() + interval '{INVITE_TTL}') RETURNING invite_id",
                (sha256_hex(code), admin["user_id"]),
            )
            invite_id = cur.fetchone()["invite_id"]
        write_audit(conn, admin["user_id"], "invite_create", f"invite:{invite_id}", "allowed", 1)
        conn.commit()
    return {"invite_code": code, "invite_id": invite_id}


# 層4：無効化と同時に、そのアカウントの発行済みセッションをすべて失効させる
@app.post("/api/admin/users/{user_id}/disable")
def disable_user(user_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "user_disable", f"user:{user_id}")
        with conn.cursor() as cur:
            cur.execute("UPDATE portal_users SET is_active = FALSE WHERE user_id = %s RETURNING user_id", (user_id,))
            if not cur.fetchone():
                audit_denied(conn, admin["user_id"], "user_disable", f"user:{user_id}", "denied_not_found")
                raise HTTPException(status_code=404, detail="not_found")
            cur.execute("DELETE FROM portal_sessions WHERE user_id = %s", (user_id,))
            revoked = cur.rowcount
        # 無効化・セッションの失効・許可の記録を1つの commit で確定させる
        write_audit(conn, admin["user_id"], "user_disable", f"user:{user_id}", "allowed", revoked)
        conn.commit()
    return {"user_id": user_id, "is_active": False, "revoked_sessions": revoked}
