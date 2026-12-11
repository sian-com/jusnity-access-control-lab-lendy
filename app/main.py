"""教材用の案件管理ポータル（main：意図的に脆弱な構成。架空データのみ）。

この実装は公式発表で公表された「構造」を教材として創作したもので、実在のシステムの再現ではありません。
"""
import hashlib
import os
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-case-portal-lab"

app = FastAPI(title="Case Portal Demo")


class RegisterIn(BaseModel):
    login_id: str
    password: str
    display_name: str
    invite_code: Optional[str] = None


class LoginIn(BaseModel):
    login_id: str
    password: str


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def hash_password(salt: str, password: str) -> str:
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()


def current_user(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    with conn.cursor() as cur:
        # 不備：セッションの有無だけを見ており、アカウントが無効化されていても通る
        cur.execute(
            """
            SELECT u.user_id, u.login_id, u.role, u.display_name
            FROM portal_sessions s JOIN portal_users u ON u.user_id = s.user_id
            WHERE s.session_token = %s
            """,
            (token,),
        )
        return cur.fetchone()


def require_user(conn, authorization: Optional[str]) -> dict:
    user = current_user(conn, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_cases")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "cases_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>案件管理ポータル（デモ）</title></head>"
        "<body><h1>案件管理ポータル（教材用デモ・架空データ）</h1>"
        "<p>API：POST /api/register、POST /api/login、GET /api/cases?scope=mine、GET /api/cases/{case_id}</p>"
        "</body></html>"
    )


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    with get_conn() as conn, conn.cursor() as cur:
        # 不備：招待コードの仕組みはあるが、省略しても登録できてしまう
        if body.invite_code:
            cur.execute(
                "SELECT invite_id FROM portal_invitations WHERE invite_code = %s AND used_at IS NULL AND expires_at > now()",
                (body.invite_code,),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=403, detail="invalid_invite_code")
        salt = secrets.token_hex(8)
        try:
            cur.execute(
                """
                INSERT INTO portal_users (login_id, password_salt, password_hash, display_name, role, is_active)
                VALUES (%s, %s, %s, %s, 'agent', TRUE) RETURNING user_id
                """,
                (body.login_id, salt, hash_password(salt, body.password), body.display_name),
            )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="login_id_taken")
        user_id = cur.fetchone()["user_id"]
        if body.invite_code:
            cur.execute(
                "UPDATE portal_invitations SET used_at = now(), used_by = %s WHERE invite_code = %s",
                (user_id, body.invite_code),
            )
    return {"user_id": user_id, "status": "active"}


@app.post("/api/login")
def login(body: LoginIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, role, password_salt, password_hash, is_active FROM portal_users WHERE login_id = %s",
            (body.login_id,),
        )
        u = cur.fetchone()
        if not u or not u["is_active"] or not secrets.compare_digest(
            u["password_hash"], hash_password(u["password_salt"], body.password)
        ):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(24)
        cur.execute("INSERT INTO portal_sessions (session_token, user_id) VALUES (%s, %s)", (token, u["user_id"]))
    return {"token": token, "user_id": u["user_id"], "role": u["role"]}


@app.get("/api/cases")
def list_cases(scope: str = "all", authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        user = require_user(conn, authorization)
        with conn.cursor() as cur:
            # 不備：画面は scope=mine を付けて呼ぶが、絞り込みをクライアントの指定に任せている
            if scope == "mine":
                cur.execute(
                    "SELECT case_id, case_code, case_status, debtor_name, debtor_phone FROM portal_cases WHERE assigned_user_id = %s ORDER BY case_id",
                    (user["user_id"],),
                )
            else:
                cur.execute("SELECT case_id, case_code, case_status, debtor_name, debtor_phone FROM portal_cases ORDER BY case_id")
            items = cur.fetchall()
    return {"count": len(items), "items": items}


@app.get("/api/cases/{case_id}")
def case_detail(case_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_user(conn, authorization)
        with conn.cursor() as cur:
            # 不備：ログインしていれば、担当かどうかを確かめずに案件を返す
            cur.execute(
                """
                SELECT case_id, case_code, case_status, debtor_name, debtor_address, debtor_phone, debtor_email
                FROM portal_cases WHERE case_id = %s
                """,
                (case_id,),
            )
            case = cur.fetchone()
            if not case:
                raise HTTPException(status_code=404, detail="not_found")
            cur.execute(
                "SELECT contacted_on::text AS contacted_on, channel, note FROM case_contact_logs WHERE case_id = %s ORDER BY log_id",
                (case_id,),
            )
            case["contact_logs"] = cur.fetchall()
    return {"case": case}


@app.post("/api/admin/invitations", status_code=201)
def create_invitation(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        user = require_user(conn, authorization)
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="admin_only")
        code = secrets.token_urlsafe(12)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO portal_invitations (invite_code, created_by, expires_at) VALUES (%s, %s, now() + interval '1 day')",
                (code, user["user_id"]),
            )
    return {"invite_code": code}


@app.post("/api/admin/users/{user_id}/disable")
def disable_user(user_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = require_user(conn, authorization)
        if admin["role"] != "admin":
            raise HTTPException(status_code=403, detail="admin_only")
        with conn.cursor() as cur:
            # 不備：アカウントを無効にするだけで、発行済みのセッションは生きたまま
            cur.execute("UPDATE portal_users SET is_active = FALSE WHERE user_id = %s RETURNING user_id", (user_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="not_found")
    return {"user_id": user_id, "is_active": False}
