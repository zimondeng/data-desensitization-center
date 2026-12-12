from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import unquote, urlsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import String, UniqueConstraint
from sqlalchemy import select
from sqlalchemy.orm import Mapped, Session, mapped_column
from starlette.concurrency import run_in_threadpool

from app.applications import record_usage, require_application, resolve_snapshot
from app.auth.dependencies import get_current_api_key
from app.common.envelope import format_utc_ms, ok_response
from app.common.errors import (
    AppError, ArtifactExpiredError, BadRequestError, ConflictLeakBlockedError,
    ForbiddenError, RateLimitExceededError,
)
from app.db.base import Base, BigIntFK, utcnow
from app.db.models import ApiKey
from app.db.session import get_session
from app.eval_records import process_file, process_sample
from app.telemetry import resolve_request_engine

router = APIRouter(prefix="/api/v1/privacy", tags=["privacy"])
MAX_BYTES = 20 * 1024 * 1024
TTL = 30 * 60


class Operation(BaseModel):
    operation_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    purpose: Literal["create", "append", "edit", "trial"]
    actor: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=128)


class Start(Operation):
    parent_origin: str = Field(max_length=512)


class Claim(Operation):
    result_id: str
    skip_invalid: bool = False


class Ack(BaseModel):
    operation_id: str
    result_id: str


class Verify(BaseModel):
    version: int = Field(ge=1)


class Check(BaseModel):
    payload: dict[str, Any]


class Delivery(Base):
    """Only non-content counters survive a restart or a lost acknowledgement."""
    __tablename__ = "ds_privacy_delivery"
    __table_args__ = (UniqueConstraint("app_id", "operation_id"),)
    id: Mapped[int] = mapped_column(BigIntFK, primary_key=True, autoincrement=True)
    app_id: Mapped[int] = mapped_column(BigIntFK)
    operation_id: Mapped[str] = mapped_column(String(32))
    result_id: Mapped[str] = mapped_column(String(32))
    version: Mapped[int]
    purpose: Mapped[str] = mapped_column(String(16))
    checked: Mapped[int]
    changed: Mapped[int]
    replacements: Mapped[int]


@dataclass
class Upload:
    binding: Start
    key_id: int
    version: int
    token: str
    expires: datetime
    result: dict | None = None
    busy: bool = False
    claimed: bool = False
    timer: asyncio.TimerHandle | None = None


class PendingUploads:
    # shortcut: single process, require shared expiring storage before enabling multiple workers.
    def __init__(self):
        self.items: dict[tuple[int, str], Upload] = {}
        self.tokens: dict[str, tuple[int, str]] = {}
        self.processing = False

    def discard(self, key):
        job = self.items.pop(key, None)
        if job:
            self.tokens.pop(job.token, None)
            job.result = None
            if job.timer:
                job.timer.cancel()

    def renew(self, key, job):
        self.items[key] = job
        self.tokens[job.token] = key
        if job.timer:
            job.timer.cancel()
        job.expires = utcnow() + timedelta(seconds=TTL)
        job.timer = asyncio.get_running_loop().call_later(TTL, self.discard, key)

    def get(self, key):
        job = self.items.get(key)
        if not job or job.expires <= utcnow():
            self.discard(key)
            raise ArtifactExpiredError()
        return job

    def widget(self, request):
        prefix, _, token = request.headers.get("authorization", "").partition(" ")
        if prefix.lower() != "bearer" or token not in self.tokens:
            raise ForbiddenError()
        key = self.tokens[token]
        job = self.get(key)
        if request.headers.get("x-parent-origin") != job.binding.parent_origin:
            raise ForbiddenError()
        return key, job


def _store(request: Request) -> PendingUploads:
    store = getattr(request.app.state, "privacy_uploads", None)
    if store is None:
        store = PendingUploads()
        request.app.state.privacy_uploads = store
    return store


@router.get("/status")
def status(request: Request, session: Session = Depends(get_session),
           api_key: ApiKey = Depends(get_current_api_key)):
    _, version = require_application(session, api_key)
    return ok_response({"enabled": True, "version": version}, request)


@router.post("/start")
async def start(body: Start, request: Request, session: Session = Depends(get_session),
                api_key: ApiKey = Depends(get_current_api_key)):
    app_id, version = require_application(session, api_key)
    try:
        origin = urlsplit(body.parent_origin)
        if (origin.scheme not in ("https", "http") or not origin.hostname or origin.username
                or body.parent_origin != f"{origin.scheme}://{origin.netloc}"):
            raise ValueError
    except ValueError:
        raise BadRequestError("无效的应用来源") from None
    store = _store(request)
    key = app_id, body.operation_id
    if key in store.items or session.scalar(select(Delivery).where(Delivery.app_id == key[0], Delivery.operation_id == key[1])):
        raise BadRequestError("请勿重复创建导入")
    if len(store.items) >= 128:
        raise RateLimitExceededError("请稍后重试")
    token = secrets.token_urlsafe(32)
    store.renew(key, Upload(body, api_key.id, version, token, utcnow()))
    return ok_response({"token": token, "version": version}, request)


def _process(content, fmt, mapping, engine, snapshot):
    try:
        if fmt == "sample":
            sample = json.loads(content)
            if not isinstance(sample, dict):
                raise BadRequestError("样本格式错误")
            return process_sample(sample, engine, snapshot)
        columns = json.loads(unquote(mapping)) if mapping else None
        if columns is not None and (not isinstance(columns, dict) or not all(
            isinstance(v, str) for v in columns.values()
        )):
            raise BadRequestError("列映射无效")
        return process_file(content, fmt, columns, engine, snapshot)
    except (ValueError, RecursionError):
        raise BadRequestError("样本或列映射无效") from None


@router.post("/prepare")
async def prepare(request: Request, format: Literal["csv", "xlsx", "jsonl", "sample"],
                  session: Session = Depends(get_session)):
    store = _store(request)
    key, job = store.widget(request)
    if job.claimed or (format == "sample") != (job.binding.purpose in ("edit", "trial")):
        raise ForbiddenError()
    if store.processing:
        raise RateLimitExceededError("正在处理文件，请稍后重试")
    # Reject before reading bytes. Neither a form parser nor UploadFile may spool this body.
    store.processing = True
    job.busy = True
    job.result = None
    try:
        app_id, version = _authorize_upload(session, job, key)
        engine = resolve_request_engine(request)
        snapshot = resolve_snapshot(session, engine, app_id, version)
        session.close()
        content = bytearray()
        async with asyncio.timeout(120):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_BYTES:
                    raise BadRequestError("文件不能超过 20 MB")
                content.extend(chunk)
        if not content:
            raise BadRequestError("请选择非空文件")
        data = await run_in_threadpool(
            _process, bytes(content), format, request.headers.get("x-column-mapping"), engine, snapshot
        )
        del content
        store.get(key)
        _authorize_upload(session, job, key)
        rows = data.pop("rows")
        if rows:
            raw = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            if len(raw.encode()) > MAX_BYTES * 2:
                raise BadRequestError("结果过大，请分批导入")
            job.result = dict(rows=rows, checked=len(rows), result_id=uuid4().hex,
                              changed=data["changed"], replacements=data["replacements"],
                              invalid=data["invalid"], sha256=hashlib.sha256(raw.encode()).hexdigest())
            store.renew(key, job)
        return ok_response(dict(data, preview=rows[:5], checked=len(rows),
                                expires_at=format_utc_ms(job.expires),
                                result_id=job.result["result_id"] if rows else None), request)
    except TimeoutError:
        raise BadRequestError("上传超时，请重新选择文件") from None
    except (AppError, Exception) as exc:
        if isinstance(exc, (ForbiddenError, ArtifactExpiredError, BadRequestError)):
            raise
        session.rollback()
        record_usage(session, key[0], job.version, key[1], job.binding.purpose, 0, 0, 0, failed=True)
        session.commit()
        if isinstance(exc, AppError):
            raise
        raise AppError(503, 50301, "检查未完成，请重试") from None
    finally:
        job.busy = False
        store.processing = False


def _authorize_upload(session, job, key):
    api_key = session.get(ApiKey, job.key_id)
    if not api_key or api_key.is_deleted or api_key.status != "ACTIVE" or (
        api_key.expires_at and api_key.expires_at <= utcnow()
    ):
        raise ForbiddenError()
    binding = require_application(session, api_key, version=job.version)
    if binding[0] != key[0]:
        raise ForbiddenError()
    return binding


@router.post("/cancel")
async def cancel(request: Request):
    store = _store(request)
    key, _ = store.widget(request)
    store.discard(key)
    return ok_response({"ok": True}, request)


@router.post("/claim")
async def claim(body: Claim, request: Request, session: Session = Depends(get_session),
                api_key: ApiKey = Depends(get_current_api_key)):
    app_id, _ = require_application(session, api_key)
    key = app_id, body.operation_id
    job = _store(request).get(key)
    require_application(session, api_key, version=job.version)
    if any(getattr(body, name) != getattr(job.binding, name) for name in Operation.model_fields):
        raise ForbiddenError()
    result = job.result
    if not result or result["result_id"] != body.result_id:
        raise ArtifactExpiredError()
    if result["invalid"] and not body.skip_invalid:
        raise BadRequestError("请先确认跳过格式错误行")
    if not job.claimed:
        counts = {k: result[k] for k in ("checked", "changed", "replacements")}
        session.add(Delivery(app_id=app_id, operation_id=body.operation_id,
                             result_id=body.result_id, purpose=body.purpose, version=job.version, **counts))
        record_usage(session, app_id, job.version, body.operation_id, body.purpose, **counts)
        session.commit()
        job.claimed = True
    return ok_response(dict(result, **job.binding.model_dump(exclude={"parent_origin"}),
                            version=job.version, expires_at=format_utc_ms(job.expires)), request)


@router.post("/ack")
async def acknowledge(body: Ack, request: Request, session: Session = Depends(get_session),
                      api_key: ApiKey = Depends(get_current_api_key)):
    app_id, _ = require_application(session, api_key)
    key = app_id, body.operation_id
    delivery = session.scalar(select(Delivery).where(Delivery.app_id == key[0], Delivery.operation_id == key[1]))
    if not delivery or delivery.result_id != body.result_id:
        raise ForbiddenError()
    _store(request).discard(key)
    record_usage(session, app_id, delivery.version, body.operation_id, delivery.purpose,
                 delivery.checked, delivery.changed, delivery.replacements,
                 imported=delivery.purpose in ("create", "append"))
    session.commit()
    return ok_response({"ok": True}, request)


@router.post("/verify")
def verify(body: Verify, request: Request, session: Session = Depends(get_session),
           api_key: ApiKey = Depends(get_current_api_key)):
    _, version = require_application(session, api_key, version=body.version)
    return ok_response({"ok": True, "version": version}, request)


@router.post("/check")
def check(body: Check, request: Request, session: Session = Depends(get_session),
          api_key: ApiKey = Depends(get_current_api_key)):
    app_id, version = require_application(session, api_key)
    engine = resolve_request_engine(request)
    snapshot = resolve_snapshot(session, engine, app_id, version)
    try:
        result = engine.mask_structured_record(body.payload, snapshot)
    except Exception:
        raise AppError(503, 50301, "检查未完成") from None
    if result.masked_payload != body.payload:
        raise ConflictLeakBlockedError("内容需要重新检查")
    return ok_response({"ok": True, "version": version}, request)
