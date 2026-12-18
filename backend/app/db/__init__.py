"""Persistence layer (async SQLAlchemy 2.0; PostgreSQL in production, SQLite for local dev).

One module per kind of data. Everything is re-exported here, so callers keep using
`from app.db import get_scan` or `db.get_scan(...)`.
"""

from __future__ import annotations

from app.db._util import new_id, now_iso
from app.db.api_keys import (
    authenticate_api_key,
    create_api_key,
    list_api_keys,
    revoke_api_key,
)
from app.db.auth_sessions import (
    SessionRecord,
    count_recent_events,
    count_recent_failures,
    create_session,
    get_session_by_token,
    list_user_sessions,
    record_auth_event,
    revoke_session,
    revoke_user_sessions,
    set_session_org,
)
from app.db.events import (
    emit_event,
    list_trace_events,
    sse_stream,
    stream_events,
    subscribe,
    unsubscribe,
)
from app.db.findings import get_finding, list_findings, save_findings, update_finding
from app.db.jobs import (
    ClaimedJob,
    claim_job,
    complete_job,
    enqueue_job,
    extend_lease,
    fail_job,
    get_job,
    reap_expired_jobs,
)
from app.db.orgs import (
    DEFAULT_ORG_ID,
    create_org,
    ensure_default_org,
    get_org,
    get_org_monthly_spend_usd,
    update_org_billing,
)
from app.db.portfolio import get_portfolio_summary
from app.db.repos import (
    count_org_repositories,
    delete_repository,
    list_repositories,
    upsert_repository,
)
from app.db.scans import (
    create_scan,
    get_scan,
    get_scan_tenant_meta,
    list_scans,
    update_scan,
)
from app.db.schema import init_db
from app.db.session import DB_PATH, dispose_engines, is_postgres
from app.db.suppressions import (
    apply_suppressions_to_findings,
    create_suppression,
    delete_suppression,
    list_active_suppressions,
    list_suppressions,
)
from app.db.tls import (
    delete_tls_endpoint,
    get_tls_endpoint,
    list_tls_endpoints,
    list_tls_probes,
    save_tls_probe,
    upsert_tls_endpoint,
)
from app.db.users import (
    MembershipRecord,
    UserRecord,
    add_membership,
    count_users,
    create_first_admin,
    create_user,
    create_user_with_org,
    get_membership,
    get_user,
    get_user_by_email,
    list_memberships,
    mark_email_verified,
    record_login,
    update_user,
)
from app.db.vcs import (
    get_installation_by_github_id,
    list_vcs_installations,
    upsert_vcs_installation,
)

__all__ = [
    "SessionRecord",
    "count_recent_events",
    "count_recent_failures",
    "create_session",
    "get_session_by_token",
    "list_user_sessions",
    "record_auth_event",
    "revoke_session",
    "revoke_user_sessions",
    "set_session_org",
    "MembershipRecord",
    "UserRecord",
    "add_membership",
    "count_users",
    "create_first_admin",
    "create_user",
    "create_user_with_org",
    "get_membership",
    "get_user",
    "get_user_by_email",
    "list_memberships",
    "mark_email_verified",
    "record_login",
    "update_user",
    "ClaimedJob",
    "claim_job",
    "complete_job",
    "dispose_engines",
    "enqueue_job",
    "extend_lease",
    "fail_job",
    "get_job",
    "is_postgres",
    "reap_expired_jobs",
    "DB_PATH",
    "DEFAULT_ORG_ID",
    "apply_suppressions_to_findings",
    "authenticate_api_key",
    "count_org_repositories",
    "create_api_key",
    "create_org",
    "create_scan",
    "create_suppression",
    "delete_repository",
    "delete_suppression",
    "delete_tls_endpoint",
    "emit_event",
    "ensure_default_org",
    "get_finding",
    "get_installation_by_github_id",
    "get_org",
    "get_org_monthly_spend_usd",
    "get_portfolio_summary",
    "get_scan",
    "get_scan_tenant_meta",
    "get_tls_endpoint",
    "init_db",
    "list_active_suppressions",
    "list_api_keys",
    "list_findings",
    "list_repositories",
    "list_scans",
    "list_suppressions",
    "list_tls_endpoints",
    "list_tls_probes",
    "list_trace_events",
    "list_vcs_installations",
    "new_id",
    "now_iso",
    "revoke_api_key",
    "save_findings",
    "save_tls_probe",
    "sse_stream",
    "stream_events",
    "subscribe",
    "unsubscribe",
    "update_finding",
    "update_org_billing",
    "update_scan",
    "upsert_repository",
    "upsert_tls_endpoint",
    "upsert_vcs_installation",
]
