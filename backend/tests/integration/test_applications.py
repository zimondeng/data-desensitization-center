from __future__ import annotations

from typing import Any


def test_application_for_key_returns_bound_app_even_when_disabled_and_none_for_legacy(
    app: Any,
) -> None:
    from app.applications import application_for_key
    from app.db.base import new_uuid
    from app.db.base import Base
    from app.db.models import ApiKey, Application

    Base.metadata.create_all(app.state.db_engine)
    with app.state.session_factory() as session:
        bound_key = ApiKey(
            uuid=new_uuid(),
            key_name="bound",
            key_prefix="dsk_live_bound",
            key_sha256="bound-key-hash",
            default_policy_code="strict_general",
            status="ACTIVE",
            is_deleted=0,
        )
        legacy_key = ApiKey(
            uuid=new_uuid(),
            key_name="legacy",
            key_prefix="dsk_live_legacy",
            key_sha256="legacy-key-hash",
            default_policy_code="strict_general",
            status="ACTIVE",
            is_deleted=0,
        )
        session.add_all([bound_key, legacy_key])
        session.flush()

        application = Application(
            name="评测中心",
            preset="evaluation",
            api_key_id=bound_key.id,
            enabled=0,
            is_deleted=0,
        )
        session.add(application)
        session.commit()

        assert application_for_key(session, bound_key).id == application.id
        assert application_for_key(session, legacy_key) is None
