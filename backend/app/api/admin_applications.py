from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.applications import (
    create_application, list_since, publish_version, serialize_application,
)
from app.auth.dependencies import require_roles
from app.common.envelope import ok_response
from app.common.errors import BadRequestError, NotFoundError
from app.db.models import AdminUser, Application, ApplicationVersion
from app.db.session import get_session

router = APIRouter(prefix="/api/admin/applications", tags=["admin-applications"])


class CreateBody(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    preset: str
    api_key_id: int = Field(ge=1)
    policy_code: str | None = None
    policy_version: int | None = Field(default=None, ge=1)


class UpdateBody(BaseModel):
    enabled: bool | None = None
    api_key_id: int | None = Field(default=None, ge=1)


class VersionBody(BaseModel):
    policy_code: str = Field(min_length=1, max_length=64)
    policy_version: int = Field(ge=1)


def _app(session, app_id):
    row = session.get(Application, app_id)
    if row is None or row.is_deleted:
        raise NotFoundError("应用不存在")
    return row


@router.get("")
def list_applications(request: Request, hours: int = Query(default=24, ge=1, le=720), session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN", "OPERATOR", "AUDITOR"))):
    since = list_since(hours)
    rows = session.scalars(select(Application).where(Application.is_deleted == 0).order_by(Application.id.desc())).all()
    items = [serialize_application(session, row, since=since) for row in rows]
    totals = {key: sum(item[key] for item in items) for key in ("checked", "changed", "replacements", "failed", "imported")}
    return ok_response({"items": items, **totals}, request=request)


@router.post("")
def post_application(body: CreateBody, request: Request, session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN"))):
    if not body.name.strip():
        raise BadRequestError("请填写应用名称")
    app = create_application(session, name=body.name, preset=body.preset, api_key_id=body.api_key_id, policy_code=body.policy_code, policy_version=body.policy_version)
    session.commit()
    return ok_response(serialize_application(session, app, since=list_since(24)), request=request)


@router.patch("/{app_id}")
def patch_application(app_id: int, body: UpdateBody, request: Request, session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN"))):
    app = _app(session, app_id)
    if body.enabled is not None:
        app.enabled = int(body.enabled)
    if body.api_key_id is not None:
        app.api_key_id = body.api_key_id
    session.commit()
    return ok_response(serialize_application(session, app, since=list_since(24)), request=request)


@router.post("/{app_id}/versions")
def post_version(app_id: int, body: VersionBody, request: Request, session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN"))):
    app = _app(session, app_id)
    publish_version(session, app, body.policy_code, body.policy_version)
    session.commit()
    return ok_response(serialize_application(session, app, since=list_since(24)), request=request)


@router.post("/{app_id}/versions/{version}/activate")
def activate(app_id: int, version: int, request: Request, session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN"))):
    app = _app(session, app_id)
    row = session.scalar(select(ApplicationVersion).where(ApplicationVersion.app_id == app.id, ApplicationVersion.version == version, ApplicationVersion.revoked == 0))
    if row is None:
        raise NotFoundError("规则版本不可用")
    app.version = version
    session.commit()
    return ok_response(serialize_application(session, app, since=list_since(24)), request=request)


@router.post("/{app_id}/versions/{version}/revoke")
def revoke(app_id: int, version: int, request: Request, session: Session = Depends(get_session), _admin: AdminUser = Depends(require_roles("ADMIN"))):
    app = _app(session, app_id)
    row = session.scalar(select(ApplicationVersion).where(ApplicationVersion.app_id == app.id, ApplicationVersion.version == version))
    if row is None:
        raise NotFoundError("规则版本不存在")
    row.revoked = 1
    session.commit()
    return ok_response(serialize_application(session, app, since=list_since(24)), request=request)
