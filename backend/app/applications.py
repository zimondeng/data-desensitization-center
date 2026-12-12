from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.common.errors import BadRequestError, ForbiddenError, NotFoundError
from app.db.base import utcnow
from app.db.models import ApiKey, Application, ApplicationUsage, ApplicationVersion, PolicyProfile

PRESETS = {"evaluation": "gov_eval_corpus", "general": "strict_general"}


def application_for_key(session: Session, api_key: ApiKey) -> Application | None:
    return session.scalar(
        select(Application).where(Application.api_key_id == api_key.id, Application.is_deleted == 0)
    )


def _version(session: Session, app_id: int, version: int) -> ApplicationVersion:
    row = session.scalar(
        select(ApplicationVersion).where(
            ApplicationVersion.app_id == app_id, ApplicationVersion.version == version
        )
    )
    if row is None or row.revoked:
        raise ForbiddenError("应用规则不可用")
    return row


def require_application(session: Session, api_key: ApiKey, *, version: int | None = None):
    app = application_for_key(session, api_key)
    if app is None or not app.enabled:
        raise ForbiddenError("应用未启用")
    chosen = app.version if version is None else version
    _version(session, app.id, chosen)
    return app.id, chosen


def resolve_snapshot(session, engine, app_id: int, version: int):
    row = _version(session, app_id, version)
    return engine.resolve_policy(session, row.policy_code, row.policy_version)


def record_usage(session, app_id, version, operation_id, purpose, checked, changed, replacements, failed=False, imported=False):
    row = session.scalar(
        select(ApplicationUsage).where(
            ApplicationUsage.app_id == app_id, ApplicationUsage.operation_id == operation_id
        )
    )
    if row is None:
        row = ApplicationUsage(
            app_id=app_id, operation_id=operation_id, version=version, purpose=purpose,
            checked=checked, changed=changed, replacements=replacements,
            failed=int(bool(failed)), imported=(checked if imported else 0),
        )
        session.add(row)
    else:
        row.failed = int(bool(row.failed or failed))
        if imported: row.imported = row.checked
    session.flush()
    return row


def _policy(session, code, version):
    stmt = select(PolicyProfile).where(PolicyProfile.policy_code == code, PolicyProfile.is_deleted == 0)
    if version is None:
        stmt = stmt.where(PolicyProfile.is_default == 1)
    else:
        stmt = stmt.where(PolicyProfile.version == version)
    row = session.scalar(stmt.order_by(PolicyProfile.version.desc()))
    if row is None:
        raise NotFoundError("脱敏规则不存在")
    return row


def create_application(session, *, name, preset, api_key_id, policy_code=None, policy_version=None):
    if preset not in PRESETS:
        raise BadRequestError("请选择预设")
    if session.get(ApiKey, api_key_id) is None:
        raise NotFoundError("接入密钥不存在")
    if application_for_key(session, session.get(ApiKey, api_key_id)):
        raise BadRequestError("该密钥已绑定应用")
    policy = _policy(session, policy_code or PRESETS[preset], policy_version)
    app = Application(name=name.strip(), preset=preset, api_key_id=api_key_id, enabled=1, version=1, is_deleted=0)
    session.add(app)
    session.flush()
    session.add(ApplicationVersion(app_id=app.id, version=1, policy_code=policy.policy_code, policy_version=policy.version, revoked=0))
    session.flush()
    return app


def publish_version(session, app, policy_code, policy_version):
    policy = _policy(session, policy_code, policy_version)
    app.version += 1
    session.add(ApplicationVersion(app_id=app.id, version=app.version, policy_code=policy.policy_code, policy_version=policy.version, revoked=0))
    session.flush()


def serialize_application(session, app, *, since):
    versions = session.scalars(select(ApplicationVersion).where(ApplicationVersion.app_id == app.id).order_by(ApplicationVersion.version.desc())).all()
    usage = session.execute(
        select(
            func.coalesce(func.sum(ApplicationUsage.checked), 0),
            func.coalesce(func.sum(ApplicationUsage.changed), 0),
            func.coalesce(func.sum(ApplicationUsage.replacements), 0),
            func.coalesce(func.sum(ApplicationUsage.failed), 0),
            func.coalesce(func.sum(ApplicationUsage.imported), 0),
        ).where(ApplicationUsage.app_id == app.id, ApplicationUsage.create_time >= since)
    ).one()
    return {
        "id": app.id, "name": app.name, "enabled": bool(app.enabled), "preset": app.preset,
        "version": app.version, "api_key_id": app.api_key_id,
        "versions": [{"version": row.version, "revoked": bool(row.revoked), "policy_code": row.policy_code, "policy_version": row.policy_version} for row in versions],
        "checked": int(usage[0]), "changed": int(usage[1]), "replacements": int(usage[2]),
        "failed": int(usage[3]), "imported": int(usage[4]),
    }


def list_since(hours):
    return utcnow() - timedelta(hours=hours - 1)
