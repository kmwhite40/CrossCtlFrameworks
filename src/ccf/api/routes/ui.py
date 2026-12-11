"""Server-rendered UI (Jinja2 + HTMX + Tailwind)."""

from __future__ import annotations

import contextlib
import hashlib
import time
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ... import mfa, onboarding
from ...ai_actions.provenance import ai_written_poam_ids
from ...analytics import org_summary
from ...analytics.csf_leverage import CSF_FUNCTIONS, csf_leverage
from ...analytics.csf_sunburst import STATE_LABELS, csf_posture, layout_sunburst
from ...analytics.posture import org_system_subq
from ...assessment import FINDINGS, seed_assessment_results, summarize_results
from ...assessment.findings import objective_finding_options
from ...auth import Principal, sign_session
from ...capability import divergence
from ...config import get_settings, is_dev_env
from ...constants import POAM_ACTIVE_STATUSES, SSP_APPROVED_STATUSES, SSP_AUTHOR_STATUSES
from ...fedramp20x import cr26_display_label
from ...governance import automation as automation_engine
from ...governance import bus
from ...governance import conmon as conmon_engine
from ...governance import digest as digest_engine
from ...identity import mfa_service
from ...integrations.service import ENTITY_POAM, links_for_entities
from ...integrations.service import PROVIDERS as OUTBOUND_PROVIDERS
from ...models import (
    POAM,
    Assessment,
    AssessmentControlResult,
    AuditLog,
    Control,
    ControlFamily,
    ControlImplementation,
    Event,
    Evidence,
    Framework,
    FrameworkMapping,
    InformationType,
    IngestionRun,
    Interconnection,
    InventoryItem,
    Organization,
    Policy,
    RejectedRow,
    Risk,
    ScoringControl,
    ScoringStatus,
    SSPControlEntry,
    SSPProject,
    StatementTemplate,
    System,
    SystemComponent,
    SystemProfile,
    Task,
    User,
    Vendor,
    WorkbookVersion,
    Worksheet,
    WorksheetRow,
)
from ...models_grc import ConnectorConfig, ControlTest, ControlTestResult, ExternalIssueLink
from ...onboarding import onboarding_state
from ...posture.latest import latest_result_ids
from ...scoring.engine import STATES
from ...scoring.service import record_assessed_state
from ...ssp import constants as ssp_constants
from ...ssp.odp import render as render_template
from ...ssp.odp_defs import odp_definitions_for_project
from ...ssp.platforms import (
    NO_PLATFORM,
    PLATFORMS,
    environment_for,
    platform_label,
    services_for,
)
from ...ssp.seed import seed_80053_project, seed_project_entries
from ...ssp.statements import is_draft_narrative
from .. import navigation
from ..audit import record_event
from ..auth_deps import (
    MFA_PENDING_COOKIE,
    SESSION_COOKIE,
    get_principal,
    require_role,
    resolve_caller_org,
)
from ..deps import get_session
from ..limiter import limiter
from ..login_service import (
    MFA_PENDING_TTL_SECONDS,
    LoginResult,
    authenticate,
    complete_login,
    mint_mfa_pending,
    read_mfa_pending,
    record_failed_factor,
    revoke_sessions_for_request,
)
from .assessments import require_independent_recorder
from .diff import diff_workbook
from .scoring import compute_summary
from .ssp import FRAMEWORKS, require_platform
from .systems import require_system_in_scope

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
# CR26 (FR-14): fedramp20x-only display-label rename ("authorized" ->
# "Certified", "continuous_monitoring" -> "Ongoing Certification"). Registered
# as a filter — not a context value — because it needs to apply at several
# independent render sites inside fedramp20x.html (readiness status, profile
# status, dependency status) without duplicating that mapping logic in Python
# for each one. The underlying stored values are untouched; see
# ccf.fedramp20x.cr26_display_label.
templates.env.filters["cr26_label"] = cr26_display_label


def _asset_version() -> str:
    """Short hash of the CSS/JS so ``?v=`` busts the browser cache on any change."""
    h = hashlib.sha256()
    for rel in ("css/app.css", "js/app.js"):
        path = STATIC_DIR / rel
        if path.exists():
            h.update(path.read_bytes())
    return h.hexdigest()[:10]


# Inject settings.readonly + an asset-version token into every template's globals.
templates.env.globals["settings"] = get_settings()
templates.env.globals["asset_v"] = _asset_version()


def _shell_principal(request: Request | None) -> Any:
    """The signed-in user the chrome names, or None (auth off / anonymous).

    Read for display only: no authorization decision consults a template."""
    if request is None:
        return None
    principal = getattr(request.state, "principal", None)
    return principal if getattr(principal, "user_id", None) is not None else None


# The information architecture (ccf/api/navigation.py) for the shell.
templates.env.globals["nav"] = navigation.NAV
templates.env.globals["nav_pinned"] = navigation.PINNED
templates.env.globals["nav_locate"] = navigation.locate
templates.env.globals["nav_palette"] = navigation.palette_entries
templates.env.globals["shell_principal"] = _shell_principal
templates.env.globals["nav_visible"] = navigation.visible_to

router = APIRouter(include_in_schema=False)

# The guided onboarding path's state -> existing chip modifier. Presentation
# lives here rather than in ``ccf.onboarding`` so the service stays free of CSS
# class names, and as a dict rather than an ``{% if %}`` chain in the template
# so a test can assert what matters: every state in ``onboarding.STATES`` has a
# chip, and no two states share one.
#
# ``unknown`` and ``not_started`` must not look alike (spec §4). Collapsing them
# visually says "the platform knows nothing is there" when what is true is "the
# platform cannot see", which is the same false claim as collapsing the states
# themselves -- the reader only ever sees the chip.
ONBOARDING_CHIPS: dict[str, str] = {
    onboarding.DONE: "chip--ok",
    onboarding.IN_PROGRESS: "chip--warn",
    onboarding.NOT_STARTED: "chip--err",
    onboarding.UNKNOWN: "chip--info",
    onboarding.NOT_AVAILABLE: "chip--ghost",
}
#: The same states in the words a customer reads. ``unknown`` deliberately says
#: what Concord cannot do, not what the customer has not done.
ONBOARDING_STATE_LABELS: dict[str, str] = {
    onboarding.DONE: "Done",
    onboarding.IN_PROGRESS: "In progress",
    onboarding.NOT_STARTED: "Not started",
    onboarding.UNKNOWN: "Not enough information",
    onboarding.NOT_AVAILABLE: "Not available",
}


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _ctx(**extra: object) -> dict[str, object]:
    """Inject settings.readonly flag into every UI response."""
    return {"readonly": get_settings().readonly, **extra}


def _principal_org(request: Request) -> int | None:
    """Organization id to scope UI queries by.

    ``None`` means unscoped — auth disabled (no principal on the request state)
    or a global principal. Set by ``auth_gate_middleware`` when auth is enabled.
    """
    principal = getattr(request.state, "principal", None)
    return getattr(principal, "org_id", None) if principal is not None else None


def _actor_email(request: Request) -> str | None:
    """The signed-in principal's email, for an event's ``actor`` (None when auth is off)."""
    return getattr(getattr(request.state, "principal", None), "email", None)


def no_org_page(request: Request, active: str) -> HTMLResponse:
    """The page an unscoped session gets instead of totals added up across
    every tenant (``command_center`` and ``ui_history`` take the same stance).

    ``active`` is the navigation key: the heading is that entry's label, so
    the page and the rail cannot name it differently."""
    from .. import navigation  # noqa: PLC0415

    _, item = navigation.locate(active)
    return templates.TemplateResponse(
        request,
        "no_org.html",
        {"active": active, "page_title": item.label if item else "This page"},
    )


async def _scoped_project(
    session: AsyncSession, project_id: int, org: int | None
) -> SSPProject | None:
    """Return the SSP project iff visible to ``org`` (None = unscoped)."""
    proj = (
        await session.execute(select(SSPProject).where(SSPProject.id == project_id))
    ).scalar_one_or_none()
    if proj is None or (org is not None and proj.organization_id != org):
        return None
    return proj


@router.get("/", response_class=HTMLResponse)
async def landing(request: Request) -> HTMLResponse:
    """Public marketing front door — shown before the dashboard."""
    return templates.TemplateResponse(request, "landing.html", {"asset_v": _asset_version()})


@router.get("/dashboard", response_class=HTMLResponse)
async def home(request: Request, session: AsyncSession = Depends(get_session)) -> HTMLResponse:
    """The executive command center: posture, risk, remediation and activity.

    Composes recorded data only (``analytics.command_center``); nothing on the
    page is computed for display alone. "What is broken" -- the view this
    route used to serve -- is at ``/gaps``, one click away from the headline
    figure, and the operational overview is at ``/operations``.
    """
    from ...analytics.command_center import command_center  # noqa: PLC0415

    org = _principal_org(request)
    principal = getattr(request.state, "principal", None)
    email = getattr(principal, "email", None) or ""
    org_name = None
    if org is not None:
        org_name = (
            await session.execute(select(Organization.name).where(Organization.id == org))
        ).scalar_one_or_none()
    return templates.TemplateResponse(
        request,
        "command_center.html",
        {
            "active": "dashboard",
            "cc": await command_center(session, org),
            "org_name": org_name,
            # A display name from the address only; nothing is inferred from it.
            "first_name": email.split("@")[0].split(".")[0].capitalize() if email else "",
            "asset_v": _asset_version(),
        },
    )


@router.get("/gaps", response_class=HTMLResponse)
async def gaps_page(request: Request, session: AsyncSession = Depends(get_session)) -> HTMLResponse:
    """What this organization has to fix: every assessed control, failures first.

    Everything shown here was already recorded -- a scan writes a control test
    per check, a result per test, and a finding per resource -- but the answer
    was spread across `/control-tests`, `/posture`, `/governance` and `/poams`
    with no page rolling it up. This was `/dashboard` until the command center
    took that address; the command center's headline figure links here.
    """
    from ...analytics.gaps import compliance_gaps  # noqa: PLC0415

    return templates.TemplateResponse(
        request,
        "dashboard_gaps.html",
        {
            "active": "gaps",
            "g": await compliance_gaps(session, _principal_org(request)),
            "asset_v": _asset_version(),
        },
    )


@router.get("/workspace", response_class=HTMLResponse)
async def workspace(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    """The customer journey as one ordered thing, with a state per step.

    Concord had every part of this and no path through it: describe a system,
    connect a provider, scan, read findings, generate an SSP -- five unrelated
    pages, any order, nothing saying which step you were on. The tools existed;
    the workflow did not.
    """
    from ...analytics.workspace import customer_workspace  # noqa: PLC0415

    w = await customer_workspace(session, _principal_org(request))
    return templates.TemplateResponse(
        request,
        "workspace.html",
        {"active": "workspace", "w": w, "p": w.get("posture"), "asset_v": _asset_version()},
    )


@router.get("/operations", response_class=HTMLResponse)
async def operations(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    """Operational overview: compliance readiness, vulnerability response, ConMon ops."""
    from ...analytics.overview import dashboard_overview  # noqa: PLC0415

    overview = await dashboard_overview(session, org_id=_principal_org(request))
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "active": "operations",
            "overview": overview,
            "asset_v": _asset_version(),
        },
    )


@router.get("/controls", response_class=HTMLResponse)
async def controls_page(
    request: Request,
    *,
    session: AsyncSession = Depends(get_session),
    q: str | None = Query(None),
    family: str | None = Query(None),
    baseline: str | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> HTMLResponse:
    stmt = select(Control).options(selectinload(Control.family))
    count_stmt = select(func.count(Control.id))
    if family:
        stmt = stmt.join(Control.family).where(ControlFamily.code == family.upper())
        count_stmt = count_stmt.join(Control.family).where(ControlFamily.code == family.upper())
    if baseline:
        col = {"low": Control.fisma_low, "mod": Control.fisma_mod, "high": Control.fisma_high}[
            baseline
        ]
        stmt = stmt.where(col.is_(True))
        count_stmt = count_stmt.where(col.is_(True))
    if q:
        like = f"%{q}%"
        cond = (Control.identifier.ilike(like)) | (Control.control_name.ilike(like))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    stmt = (
        stmt.order_by(Control.sort_as.nulls_last(), Control.identifier).limit(limit).offset(offset)
    )
    total = (await session.execute(count_stmt)).scalar_one()
    rows = (await session.execute(stmt)).scalars().all()
    families = (
        (await session.execute(select(ControlFamily).order_by(ControlFamily.code))).scalars().all()
    )

    ctx = {
        "active": "controls",
        "rows": rows,
        "total": total,
        "families": families,
        "q": q or "",
        "family": family or "",
        "baseline": baseline or "",
        "limit": limit,
        "offset": offset,
    }
    tpl = "_controls_table.html" if _is_htmx(request) else "controls.html"
    return templates.TemplateResponse(request, tpl, ctx)


@router.get("/controls/{identifier}", response_class=HTMLResponse)
async def control_detail(
    identifier: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    ctl = (
        await session.execute(
            select(Control)
            .where(Control.identifier == identifier)
            .options(
                selectinload(Control.family),
                selectinload(Control.mappings).selectinload(FrameworkMapping.framework),
            )
        )
    ).scalar_one_or_none()
    if ctl is None:
        raise HTTPException(404, "control not found")

    grouped: dict[str, list[FrameworkMapping]] = {}
    for m in sorted(ctl.mappings, key=lambda x: x.column_key):
        fw = m.framework.name if m.framework else "Other"
        grouped.setdefault(fw, []).append(m)

    # Reverse FedRAMP 20x traceability: which KSIs does this control support?
    from ...fedramp20x import catalog as ksi_catalog  # noqa: PLC0415
    from ...fedramp20x.validation import normalize_control  # noqa: PLC0415

    norm = normalize_control(ctl.identifier)
    supporting_ksis = [
        k
        for k in await ksi_catalog.list_ksis(session)
        if any(normalize_control(c) == norm for c in (k.nist_refs or []))
    ]

    # What the organization's capabilities derive for this control, beside what
    # its SSP authors. Read-only: nothing here writes `status`, and a
    # derivation never becomes a claim. This is the only place an operator can
    # act on the divergence, so the contributing capabilities are named here --
    # capabilities have no UI of their own, so there is nothing to link to.
    derivations = await divergence.derivations_for_control(
        session, control_id=ctl.id, org_id=_principal_org(request)
    )

    return templates.TemplateResponse(
        request,
        "control_detail.html",
        {
            "active": "controls",
            "control": ctl,
            "grouped": grouped,
            "supporting_ksis": supporting_ksis,
            "derivations": derivations,
            "divergent": [d for d in derivations if d.divergent],
            "no_coverage_state": divergence.NO_COVERAGE,
        },
    )


@router.get("/frameworks", response_class=HTMLResponse)
async def frameworks_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    stmt = (
        select(
            Framework.id,
            Framework.code,
            Framework.name,
            Framework.family,
            Framework.description,
            func.count(FrameworkMapping.id).label("mappings"),
        )
        .join(FrameworkMapping, FrameworkMapping.framework_id == Framework.id, isouter=True)
        .group_by(Framework.id)
        .order_by(Framework.family, Framework.name)
    )
    rows = (await session.execute(stmt)).all()
    return templates.TemplateResponse(
        request,
        "frameworks.html",
        {
            "active": "frameworks",
            "rows": rows,
        },
    )


@router.get("/frameworks/{code}", response_class=HTMLResponse)
async def framework_detail(
    code: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(100),
    offset: int = Query(0),
) -> HTMLResponse:
    fw = (
        await session.execute(select(Framework).where(Framework.code == code.upper()))
    ).scalar_one_or_none()
    if fw is None:
        raise HTTPException(404, "framework not found")

    total = (
        await session.execute(
            select(func.count(FrameworkMapping.id)).where(FrameworkMapping.framework_id == fw.id)
        )
    ).scalar_one()
    rows = (
        await session.execute(
            select(
                Control.identifier,
                Control.control_name,
                FrameworkMapping.column_key,
                FrameworkMapping.value,
            )
            .join(FrameworkMapping, FrameworkMapping.control_id == Control.id)
            .where(FrameworkMapping.framework_id == fw.id)
            .order_by(Control.sort_as.nulls_last(), Control.identifier)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return templates.TemplateResponse(
        request,
        "framework_detail.html",
        {
            "active": "frameworks",
            "fw": fw,
            "rows": rows,
            "total": total,
            "limit": limit,
            "offset": offset,
        },
    )


@router.get("/worksheets", response_class=HTMLResponse)
async def worksheets_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    rows = (await session.execute(select(Worksheet).order_by(Worksheet.name))).scalars().all()
    return templates.TemplateResponse(
        request,
        "worksheets.html",
        {
            "active": "worksheets",
            "rows": rows,
        },
    )


@router.get("/worksheets/{slug}", response_class=HTMLResponse)
async def worksheet_detail(
    slug: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(100),
    offset: int = Query(0),
) -> HTMLResponse:
    sheet = (
        await session.execute(select(Worksheet).where(Worksheet.slug == slug))
    ).scalar_one_or_none()
    if sheet is None:
        raise HTTPException(404, "worksheet not found")

    total = (
        await session.execute(
            select(func.count(WorksheetRow.id)).where(WorksheetRow.worksheet_id == sheet.id)
        )
    ).scalar_one()
    rows = (
        (
            await session.execute(
                select(WorksheetRow)
                .where(WorksheetRow.worksheet_id == sheet.id)
                .order_by(WorksheetRow.row_index)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request,
        "worksheet_detail.html",
        {
            "active": "worksheets",
            "sheet": sheet,
            "rows": rows,
            "total": total,
            "limit": limit,
            "offset": offset,
        },
    )


@router.get("/systems", response_class=HTMLResponse)
async def systems_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    from ...analytics.live_scan import live_scan_by_system  # noqa: PLC0415

    org = _principal_org(request)
    orgs_stmt = select(Organization).where(Organization.deleted_at.is_(None)).order_by(
        Organization.name
    )
    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    if org is not None:
        orgs_stmt = orgs_stmt.where(Organization.id == org)
        sys_stmt = sys_stmt.where(System.organization_id == org)
    orgs = (await session.execute(orgs_stmt)).scalars().all()
    systems = (await session.execute(sys_stmt)).scalars().all()
    by_org: dict[int, list[System]] = {}
    for s in systems:
        by_org.setdefault(s.organization_id, []).append(s)
    return templates.TemplateResponse(
        request,
        "systems.html",
        {
            "active": "systems",
            "organizations": orgs,
            "systems": systems,
            "by_org": by_org,
            "live_scan": await live_scan_by_system(session, org_id=org),
        },
    )


@router.post("/systems/orgs")
async def create_org(
    request: Request,
    name: str = Form(...),
    description: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    # Tenant principals may not create new organizations.
    if _principal_org(request) is None and name.strip():
        session.add(Organization(name=name.strip(), description=(description or None)))
        await session.commit()
    return RedirectResponse("/systems", status_code=303)


@router.post("/systems/new")
async def create_system(
    request: Request,
    *,
    organization_id: int = Form(...),
    name: str = Form(...),
    description: str | None = Form(None),
    baseline: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    # Resolved before the name check: whether the caller may act for this
    # organization does not depend on an unrelated form field being filled in.
    org_id = resolve_caller_org(_principal_org(request), organization_id)
    if name.strip():
        obj = System(
            organization_id=org_id,
            name=name.strip(),
            description=(description or None),
            baseline=(baseline or None),
        )
        session.add(obj)
        await session.flush()
        # The API's event: the graph draws every system (and webhooks hear it).
        await bus.emit(
            session,
            verb="created",
            entity_type="system",
            entity_id=obj.id,
            summary=f"System {obj.name} created",
            org_id=obj.organization_id,
            actor=_actor_email(request),
        )
        await session.commit()
    return RedirectResponse("/systems", status_code=303)


@router.post("/systems/{system_id}/delete")
async def delete_system_ui(
    system_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    org = _principal_org(request)
    sys = (
        await session.execute(
            select(System).where(System.id == system_id, System.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    if sys is not None and (org is None or sys.organization_id == org):
        # DATA-04: soft-delete only — a hard DELETE here would CASCADE away
        # the system's POA&Ms/assessments/evidence/implementations/risks.
        sys.deleted_at = datetime.now(UTC)
        await bus.emit(
            session,
            verb="deleted",
            entity_type="system",
            entity_id=sys.id,
            summary=f"System {sys.name} deleted",
            org_id=sys.organization_id,
            actor=_actor_email(request),
            payload={"hard": False},
        )
        await session.commit()
    return RedirectResponse("/systems", status_code=303)


@router.get("/poams", response_class=HTMLResponse)
async def poams_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    status: str | None = Query(None),
    severity: str | None = Query(None),
    system_id: int | None = Query(None),
) -> HTMLResponse:
    org = _principal_org(request)
    today = datetime.now(UTC).date()
    stmt = (
        select(POAM)
        .options(selectinload(POAM.milestones))
        .order_by(POAM.due_on.nulls_last(), POAM.id.desc())
    )
    # Live systems only, scoped or not: a deleted system's POA&Ms were counted
    # here (41 open) while the command center and posture said 37 -- the same
    # organization, two numbers. org_system_subq is the one definition.
    stmt = stmt.where(POAM.system_id.in_(org_system_subq(org)))
    if status:
        stmt = stmt.where(POAM.status == status)
    if severity:
        stmt = stmt.where(POAM.severity == severity)
    if system_id is not None:
        stmt = stmt.where(POAM.system_id == system_id)
    poams = (await session.execute(stmt)).scalars().all()
    ai_remediation_ids = await ai_written_poam_ids(session, list(poams))

    rows: list[dict[str, Any]] = []
    metrics = {"total": 0, "open": 0, "overdue": 0, "high": 0}
    for p in poams:
        ms = list(p.milestones or [])
        done = sum(1 for m in ms if m.status == "completed")
        overdue = (
            p.due_on is not None and p.due_on < today and p.status in POAM_ACTIVE_STATUSES
        )
        metrics["total"] += 1
        if p.status in POAM_ACTIVE_STATUSES:
            metrics["open"] += 1
        if overdue:
            metrics["overdue"] += 1
        if p.severity in ("high", "critical"):
            metrics["high"] += 1
        rows.append(
            {
                "obj": p,
                "overdue": overdue,
                "milestone_total": len(ms),
                "milestone_done": done,
                "progress": round(100 * done / len(ms)) if ms else None,
                "ai_remediation": p.id in ai_remediation_ids,
            }
        )

    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    if org is not None:
        sys_stmt = sys_stmt.where(System.organization_id == org)
    systems = (await session.execute(sys_stmt)).scalars().all()

    # Where each shown POA&M has already been filed. Loaded in one query rather
    # than per row, and only for this org: a link is tenant data, and an
    # unscoped read here would put another customer's issue key on the page.
    links: dict[int, dict[str, ExternalIssueLink]] = {}
    if org is not None and rows:
        links = await links_for_entities(
            session, org, ENTITY_POAM, [r["obj"].id for r in rows]
        )
    for row in rows:
        row["links"] = links.get(row["obj"].id, {})

    # Whether the button should be offered at all. A push with nothing
    # configured is a 409 the operator can do nothing useful with from here.
    ready_providers: list[str] = []
    if org is not None:
        configured = set(
            (
                await session.execute(
                    select(ConnectorConfig.connector_type).where(
                        ConnectorConfig.organization_id == org,
                        ConnectorConfig.connector_type.in_(OUTBOUND_PROVIDERS),
                        ConnectorConfig.encrypted_credential.is_not(None),
                    )
                )
            ).scalars().all()
        )
        ready_providers = [p for p in OUTBOUND_PROVIDERS if p in configured]

    return templates.TemplateResponse(
        request,
        "poams.html",
        {
            "active": "poams",
            "rows": rows,
            "metrics": metrics,
            "systems": systems,
            "f_status": status or "",
            "f_severity": severity or "",
            "f_system": system_id,
            "ready_providers": ready_providers,
            "provider_labels": {"jira": "Jira", "emass": "eMASS"},
        },
    )


@router.get("/ingestions", response_class=HTMLResponse)
async def ingestions_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    rows = (
        (await session.execute(select(IngestionRun).order_by(IngestionRun.id.desc()).limit(50)))
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request,
        "ingestions.html",
        {
            "active": "ingestions",
            "rows": rows,
        },
    )


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "active": "settings",
        },
    )


@router.get("/settings/security", response_class=HTMLResponse)
async def security_settings_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
    enrolled: str | None = Query(None),
    error: str | None = Query(None),
) -> HTMLResponse:
    """Where a person turns a second factor on.

    The API endpoints under ``/api/auth/mfa`` do the same work for a client
    that has one; this exists because the browser is how an actual user enrols,
    and a feature reachable only by curl is not shipped.
    """
    user = await session.get(User, principal.user_id) if principal.user_id else None
    cred = (
        await mfa_service.credential_for(session, principal.user_id)
        if principal.user_id
        else None
    )
    return templates.TemplateResponse(
        request,
        "settings_security.html",
        {
            "active": "settings",
            "active_mfa": cred is not None and cred.activated_at is not None,
            "pending_mfa": cred is not None and cred.activated_at is None,
            "required": (
                await mfa_service.policy_requires_enrolment(session, user) if user else False
            ),
            "recovery_remaining": (
                await mfa_service.unused_recovery_code_count(session, principal.user_id)
                if principal.user_id
                else 0
            ),
            # Never carried here: the codes are rendered once, by the handler
            # that generated them, and never survive a redirect -- a value in a
            # session store or a query string is a value in a log.
            "recovery_codes": None,
            "enrolled": enrolled,
            "error": error,
        },
    )


@router.post("/settings/security/enroll")
async def security_enroll(
    request: Request,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> Response:
    user = await session.get(User, principal.user_id) if principal.user_id else None
    if user is None:
        return RedirectResponse("/login", status_code=303)
    try:
        secret, uri = await mfa_service.begin_enrolment(session, user)
    except ValueError:
        return RedirectResponse("/settings/security?error=active", status_code=303)
    await session.commit()
    # Rendered directly rather than redirected to: the secret is shown once and
    # must not travel in a URL, where it would land in history and access logs.
    return templates.TemplateResponse(
        request,
        "settings_security.html",
        {
            "active": "settings",
            "active_mfa": False,
            "pending_mfa": True,
            "required": await mfa_service.policy_requires_enrolment(session, user),
            "recovery_remaining": 0,
            "secret": secret,
            "manual_entry": mfa.format_for_manual_entry(secret),
            "otpauth_uri": uri,
        },
    )


@router.post("/settings/security/activate")
async def security_activate(
    request: Request,
    code: str = Form(...),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> Response:
    user = await session.get(User, principal.user_id) if principal.user_id else None
    if user is None:
        return RedirectResponse("/login", status_code=303)
    codes = await mfa_service.activate(session, user, code, now=time.time())
    if codes is None:
        return RedirectResponse("/settings/security?error=code", status_code=303)
    await record_event(
        session,
        actor=user.email,
        action="mfa_activate",
        entity_type="identity",
        entity_id=str(user.id),
        diff={"event": "mfa_activate"},
        organization_id=user.organization_id,
    )
    await session.commit()
    # Shown here and nowhere else -- only digests are stored.
    return templates.TemplateResponse(
        request,
        "settings_security.html",
        {
            "active": "settings",
            "active_mfa": True,
            "pending_mfa": False,
            "required": await mfa_service.policy_requires_enrolment(session, user),
            "recovery_remaining": len(codes),
            "recovery_codes": codes,
        },
    )


@router.post("/settings/security/disable")
async def security_disable(
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> RedirectResponse:
    user = await session.get(User, principal.user_id) if principal.user_id else None
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if await mfa_service.policy_requires_enrolment(session, user):
        return RedirectResponse("/settings/security?error=required", status_code=303)
    cred = await mfa_service.credential_for(session, user.id)
    if cred is not None:
        await session.delete(cred)
        # See the API path: the codes are keyed on the user and nothing
        # cascades, so they have to be retired explicitly.
        revoked = await mfa_service.revoke_recovery_codes(session, user.id)
        await record_event(
            session,
            actor=user.email,
            action="mfa_disable",
            entity_type="identity",
            entity_id=str(user.id),
            diff={"event": "mfa_disable", "recovery_codes_revoked": revoked},
            organization_id=user.organization_id,
        )
        await session.commit()
    return RedirectResponse("/settings/security", status_code=303)


@router.get("/systems/{system_id}", response_class=HTMLResponse)
async def system_detail(
    system_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> HTMLResponse:
    # ``require_system_in_scope`` rather than the org check this handler used to
    # open-code: it is the same rule (out of org, or soft-deleted, is 404) with
    # one home, and ``ccf.api.routes.ui_boundary`` already takes the system for
    # its own per-system page this way. No new role gate -- a viewer could open
    # this page before and still can.
    from ...analytics.findings import system_finding_rollup  # noqa: PLC0415

    sys = await require_system_in_scope(session, system_id, principal)
    # The guided onboarding path (docs/superpowers/specs/
    # 2026-09-21-guided-onboarding-design.md). Rendered above the counts below
    # rather than on a page of its own: four of the signals it needs are
    # already on this page as bare numbers with no state and no next action, so
    # those counts become the evidence behind the steps instead of a parallel
    # display.
    onboarding_steps = await onboarding_state(session, sys)
    impl_counts = (
        await session.execute(
            select(ControlImplementation.status, func.count())
            .where(ControlImplementation.system_id == system_id)
            .group_by(ControlImplementation.status)
        )
    ).all()
    poams = (
        (
            await session.execute(
                select(POAM).where(POAM.system_id == system_id).order_by(POAM.due_on.nulls_last())
            )
        )
        .scalars()
        .all()
    )
    evidence_count = (
        await session.execute(
            select(func.count(Evidence.id))
            .join(ControlImplementation, ControlImplementation.id == Evidence.implementation_id)
            .where(ControlImplementation.system_id == system_id)
        )
    ).scalar_one()
    # Read-only boundary counts for the summary card (full CRUD lives on the
    # dedicated /systems/{id}/boundary page — see ccf.api.routes.ui_boundary).
    boundary_counts = {
        "components": (
            await session.execute(
                select(func.count(SystemComponent.id)).where(
                    SystemComponent.system_id == system_id
                )
            )
        ).scalar_one(),
        "inventory": (
            await session.execute(
                select(func.count(InventoryItem.id)).where(
                    InventoryItem.system_id == system_id
                )
            )
        ).scalar_one(),
        "info_types": (
            await session.execute(
                select(func.count(InformationType.id)).where(
                    InformationType.system_id == system_id
                )
            )
        ).scalar_one(),
        "interconnections": (
            await session.execute(
                select(func.count(Interconnection.id)).where(
                    Interconnection.system_id == system_id
                )
            )
        ).scalar_one(),
    }
    from .posture import get_live_audit_workflow  # noqa: PLC0415

    live_audit_workflow = await get_live_audit_workflow(
        system_id,
        session=session,
        principal=principal,
    )
    profile = (
        await session.execute(
            select(SystemProfile).where(SystemProfile.system_id == system_id)
        )
    ).scalars().first()
    return templates.TemplateResponse(
        request,
        "system_detail.html",
        {
            "active": "systems",
            "sys": sys,
            "environment": profile.cloud_platform if profile is not None else None,
            "environment_options": ENVIRONMENT_OPTIONS,
            "can_set_environment": principal.is_global
            or principal.role in ENVIRONMENT_SETTER_ROLES,
            "impl_counts": {s: n for s, n in impl_counts},
            "poams": poams,
            "evidence_count": evidence_count,
            "boundary_counts": boundary_counts,
            "onboarding_steps": onboarding_steps,
            "onboarding_chips": ONBOARDING_CHIPS,
            "onboarding_state_labels": ONBOARDING_STATE_LABELS,
            "live_audit_workflow": live_audit_workflow,
            # One reconciled answer to "what is this system's finding status",
            # across all four places a determination is recorded. The module
            # computing it existed and nothing called it, so the page showed
            # implementation counts from one source and said nothing about the
            # other three -- including the machine scans, which now produce most
            # of the determinations.
            "finding_rollup": await system_finding_rollup(session, system_id),
        },
    )


#: The environments a system can be measured as, with the label the page shows.
#: The codes are the intake questionnaire's ``cloud_platform`` options, read from
#: it rather than restated, so the two cannot drift; ``none`` is a deliberate
#: "this system uses no cloud" and measures nothing.
_ENVIRONMENT_LABELS: dict[str, str] = {
    "m365_gcc_high": "Microsoft 365 (GCC High)",
    "azure_gov": "Azure Government",
    "aws_govcloud": "AWS GovCloud",
    "gcp": "Google Cloud",
    "none": "No cloud",
}
ENVIRONMENT_OPTIONS: tuple[tuple[str, str], ...] = tuple(
    (code, _ENVIRONMENT_LABELS.get(code, code))
    for code in next(
        q["options"]
        for q in automation_engine.QUESTIONNAIRE
        if q["id"] == "cloud_platform"
    )
)
#: Choosing the environment decides which provider's checks a system is measured
#: against, so it is an administrator's decision -- the same tier that binds the
#: connectors themselves.
ENVIRONMENT_SETTER_ROLES = ("admin",)


@router.post("/systems/{system_id}/environment")
async def system_set_environment(
    system_id: int,
    cloud_platform: str = Form(...),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require_role(*ENVIRONMENT_SETTER_ROLES)),
) -> RedirectResponse:
    """Choose which environment -- and so which connector -- a system is measured as.

    ``ccf.posture.scope`` makes this answer authoritative: an M365 system is
    assessed against Microsoft Graph and nothing else, whatever other connectors
    the organization has bound for its other systems. Before this route the
    answer could be given once, at intake, and never changed.
    """
    sys = await require_system_in_scope(session, system_id, principal)
    value = cloud_platform.strip()
    if value not in {code for code, _ in ENVIRONMENT_OPTIONS}:
        # Refused rather than stored: an unrecognised code resolves to no platform
        # in ``scope._platform_for_system``, which would silently fall back to
        # org configuration -- a typo changing what is measured.
        raise HTTPException(400, f"unknown environment {value!r}")
    profile = (
        await session.execute(
            select(SystemProfile).where(SystemProfile.system_id == sys.id)
        )
    ).scalars().first()
    previous = profile.cloud_platform if profile is not None else None
    if profile is None:
        # Systems created outside the intake flow have no profile at all.
        profile = SystemProfile(system_id=sys.id, answers={})
        session.add(profile)
    profile.cloud_platform = value
    # Keep the stored questionnaire answers in step, so the intake record and the
    # column agree on what this system is.
    profile.answers = {**(profile.answers or {}), "cloud_platform": value}
    await session.flush()
    # Applied now, not at the next scan: verdicts from a provider this
    # environment no longer uses must stop crediting it the moment the choice
    # changes, or the posture page is wrong until somebody presses "Run audit".
    from ...posture.scope import apply_provider_scope  # noqa: PLC0415

    applied = await apply_provider_scope(session, system=sys, actor=principal.email)
    await record_event(
        session,
        actor=principal.email,
        action="system_environment_set",
        entity_type="system",
        entity_id=str(sys.id),
        diff={
            "cloud_platform": {"from": previous, "to": value},
            "retired_checks": len(applied["retired"]),
            "withdrawn_checks": len(applied["withdrawn"]),
        },
        organization_id=sys.organization_id,
    )
    await session.commit()
    return RedirectResponse(f"/systems/{system_id}", status_code=303)


@router.post("/systems/{system_id}/live-audit/verify")
async def system_live_audit_verify(
    system_id: int,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> RedirectResponse:
    from .posture import check_system_provider_readiness  # noqa: PLC0415

    await check_system_provider_readiness(system_id, session=session, principal=principal)
    return RedirectResponse(f"/systems/{system_id}", status_code=303)


@router.post("/systems/{system_id}/live-audit/scan")
async def system_live_audit_scan(
    system_id: int,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> RedirectResponse:
    from .posture import scan_system_all_connectors  # noqa: PLC0415

    await scan_system_all_connectors(system_id, session=session, principal=principal)
    return RedirectResponse(f"/systems/{system_id}", status_code=303)


@router.get("/systems/{system_id}/live-audit", response_class=HTMLResponse)
async def system_live_audit_page(
    system_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> HTMLResponse:
    from ...posture.evaluations import control_evaluations_for_system  # noqa: PLC0415
    from ...ssp.sync import project_scan_sync  # noqa: PLC0415
    from .posture import get_live_audit_workflow  # noqa: PLC0415

    sys = await require_system_in_scope(session, system_id, principal)
    workflow = await get_live_audit_workflow(
        system_id,
        session=session,
        principal=principal,
    )
    evaluations = await control_evaluations_for_system(
        session,
        system_id=system_id,
        org_id=principal.org_id,
    )
    project = (
        await session.execute(
            select(SSPProject)
            .where(SSPProject.system_id == system_id)
            .order_by(SSPProject.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if (
        project is not None
        and principal.org_id is not None
        and project.organization_id != principal.org_id
    ):
        project = None
    ssp_sync = await project_scan_sync(session, project) if project is not None else None
    return templates.TemplateResponse(
        request,
        "live_audit.html",
        {
            "active": "systems",
            "sys": sys,
            "workflow": workflow,
            "evaluations": evaluations,
            "ssp_project": project,
            "ssp_sync": ssp_sync,
        },
    )


@router.post("/systems/{system_id}/live-audit/control-tests/{test_id}/poam")
async def system_live_audit_open_poam(
    system_id: int,
    test_id: int,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> RedirectResponse:
    from ...governance.control_tests import ensure_poam_for_control_test  # noqa: PLC0415

    await require_system_in_scope(session, system_id, principal)
    test = (
        await session.execute(
            select(ControlTest).where(
                ControlTest.id == test_id,
                ControlTest.system_id == system_id,
            )
        )
    ).scalar_one_or_none()
    if test is None or (
        principal.org_id is not None and test.organization_id != principal.org_id
    ):
        raise HTTPException(404, "control test not found")
    latest = (
        await session.execute(
            select(ControlTestResult)
            .where(ControlTestResult.control_test_id == test.id)
            .order_by(ControlTestResult.run_at.desc(), ControlTestResult.id.desc())
            .limit(1)
        )
    ).scalars().first()
    if latest is None or latest.status not in {"fail", "warn", "manual_review_required"}:
        raise HTTPException(409, "latest evaluation does not need a POA&M")
    await ensure_poam_for_control_test(session, test, latest.detail or latest.status)
    await session.commit()
    return RedirectResponse(f"/systems/{system_id}/live-audit", status_code=303)


@router.get("/risks", response_class=HTMLResponse)
async def risks_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    register: str | None = Query(None),
) -> HTMLResponse:
    """The register: enterprise and cyber risks are two registers over one
    table (``Risk.register``, 0100); ``?register=`` picks one, none lists both.

    Scoped by ``governance.risk.risk_in_scope``: risks on the organization's
    live systems and system-less (enterprise) risks it owns; never a risk on a
    soft-deleted system."""
    from ...governance.risk import (  # noqa: PLC0415
        IMPACT_LABELS,
        LIKELIHOOD_LABELS,
        SCALE,
        appetite_placements,
        band,
        effective_scores,
        risk_in_scope,
    )

    org = _principal_org(request)
    if register not in ("enterprise", "cyber"):
        register = None
    risk_stmt = (
        select(Risk, System.name.label("system"))
        .outerjoin(System, System.id == Risk.system_id)
        .where(risk_in_scope(org))
        .order_by(Risk.created_at.desc())
    )
    if register is not None:
        risk_stmt = risk_stmt.where(Risk.register == register)
    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    if org is not None:
        sys_stmt = sys_stmt.where(System.organization_id == org)
    rows = (await session.execute(risk_stmt)).all()
    systems = (await session.execute(sys_stmt)).scalars().all()
    placements = (
        await appetite_placements(session, org, risk_ids=[r.Risk.id for r in rows])
        if org is not None
        else {}
    )
    return templates.TemplateResponse(
        request,
        "risks.html",
        {
            "active": "risks_cyber" if register == "cyber" else "risks",
            "register": register,
            "rows": rows,
            "systems": systems,
            "scale": SCALE,
            "lk_labels": LIKELIHOOD_LABELS,
            "im_labels": IMPACT_LABELS,
            "effective": effective_scores,
            "band": band,
            "placements": placements,
            "scoped": org is not None,
        },
    )


@router.get("/users", response_class=HTMLResponse)
async def users_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    org = _principal_org(request)
    user_stmt = select(User).order_by(User.email)
    orgs_stmt = select(Organization).order_by(Organization.name)
    if org is not None:
        user_stmt = user_stmt.where(User.organization_id == org)
        orgs_stmt = orgs_stmt.where(Organization.id == org)
    rows = (await session.execute(user_stmt)).scalars().all()
    orgs = (await session.execute(orgs_stmt)).scalars().all()
    return templates.TemplateResponse(
        request,
        "users.html",
        {
            "active": "users",
            "rows": rows,
            "organizations": orgs,
        },
    )


@router.get("/mappings", response_class=HTMLResponse)
async def mappings_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    q: str | None = Query(None),
    framework: str | None = Query(None),
) -> HTMLResponse:
    frameworks = (
        (await session.execute(select(Framework).order_by(Framework.family, Framework.name)))
        .scalars()
        .all()
    )
    results: Sequence[Any] = ()
    q = q.strip() if q else q
    if q:
        stmt = (
            select(
                Control.identifier,
                Control.control_name,
                Framework.code.label("framework_code"),
                Framework.name.label("framework_name"),
                FrameworkMapping.column_key,
                FrameworkMapping.value,
            )
            .select_from(FrameworkMapping)
            .join(Control, Control.id == FrameworkMapping.control_id)
            .join(Framework, Framework.id == FrameworkMapping.framework_id, isouter=True)
            .where(FrameworkMapping.value.ilike(f"%{q}%"))
            .order_by(Control.sort_as.nulls_last(), Control.identifier)
            .limit(100)
        )
        if framework:
            stmt = stmt.where(Framework.code == framework.upper())
        results = (await session.execute(stmt)).all()
    return templates.TemplateResponse(
        request,
        "mappings.html",
        {
            "active": "mappings",
            "q": q or "",
            "framework": framework or "",
            "frameworks": frameworks,
            "results": results,
        },
    )


@router.get("/coverage/csf", response_class=HTMLResponse)
async def csf_leverage_page(
    request: Request,
    function: str | None = Query(None),
    system_id: int | None = Query(None),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> HTMLResponse:
    """"Bang for your buck": the fewest controls that reach the most CSF 2.0 outcomes.

    With a system, what it already addresses counts as covered, so the chart
    answers "what next". See ``ccf.analytics.csf_leverage`` for the rules.
    """
    if function is not None and function not in CSF_FUNCTIONS:
        raise HTTPException(422, f"function must be one of {', '.join(CSF_FUNCTIONS)}")
    system = (
        await require_system_in_scope(session, system_id, principal)
        if system_id is not None
        else None
    )
    stmt = select(System.id, System.name).where(System.deleted_at.is_(None)).order_by(System.name)
    if principal.org_id is not None:
        stmt = stmt.where(System.organization_id == principal.org_id)
    systems = (await session.execute(stmt)).all()
    result = await csf_leverage(session, function=function, system_id=system_id, limit=40)
    posture = await csf_posture(session, function=function, system_id=system_id)
    return templates.TemplateResponse(
        request,
        "csf_leverage.html",
        {
            "active": "csf_leverage",
            "functions": CSF_FUNCTIONS,
            "function": function,
            "system": system,
            "systems": systems,
            "r": result,
            "posture": posture,
            "wedges": layout_sunburst(posture),
            "state_labels": STATE_LABELS,
        },
    )


@router.get("/coverage", response_class=HTMLResponse)
async def coverage_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    cells = (
        await session.execute(
            select(
                Framework.code.label("framework"),
                ControlFamily.code.label("family"),
                func.count(func.distinct(Control.id)).label("controls"),
            )
            .select_from(FrameworkMapping)
            .join(Framework, Framework.id == FrameworkMapping.framework_id)
            .join(Control, Control.id == FrameworkMapping.control_id)
            .join(ControlFamily, ControlFamily.id == Control.family_id, isouter=True)
            .group_by(Framework.code, ControlFamily.code)
        )
    ).all()
    frameworks = sorted({c.framework for c in cells})
    families = sorted({c.family for c in cells if c.family})
    grid = {(c.framework, c.family): c.controls for c in cells}
    max_v = max((c.controls for c in cells), default=1)
    return templates.TemplateResponse(
        request,
        "coverage.html",
        {
            "active": "coverage",
            "frameworks": frameworks,
            "families": families,
            "grid": grid,
            "max_v": max_v,
        },
    )


@router.get("/diff", response_class=HTMLResponse)
async def diff_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    a: str | None = Query(None),
    b: str | None = Query(None),
) -> HTMLResponse:
    versions = (
        (
            await session.execute(
                select(WorkbookVersion).order_by(WorkbookVersion.imported_at.desc())
            )
        )
        .scalars()
        .all()
    )
    result = None
    if a and b:
        try:
            result = await diff_workbook(a=a, b=b, session=session)
        except HTTPException:
            result = {"error": "one or both SHA-256 values not found"}
    return templates.TemplateResponse(
        request,
        "diff.html",
        {
            "active": "diff",
            "versions": versions,
            "a": a or "",
            "b": b or "",
            "result": result,
        },
    )


@router.get("/quarantine", response_class=HTMLResponse)
async def quarantine_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    rows = (
        (
            await session.execute(
                select(RejectedRow).order_by(RejectedRow.rejected_at.desc()).limit(200)
            )
        )
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request,
        "quarantine.html",
        {
            "active": "ingestions",
            "rows": rows,
        },
    )


@router.get("/reports", response_class=HTMLResponse)
async def reports_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    framework: str | None = Query(None),
) -> HTMLResponse:
    organizations = (
        (await session.execute(select(Organization).order_by(Organization.name))).scalars().all()
    )
    systems = (
        (
            await session.execute(
                # See /governance above: a deleted system is not offered in a list.
                select(System).where(System.deleted_at.is_(None)).order_by(System.name)
            )
        )
        .scalars()
        .all()
    )
    families = (
        (await session.execute(select(ControlFamily).order_by(ControlFamily.code))).scalars().all()
    )
    frameworks = (
        (await session.execute(select(Framework).order_by(Framework.family, Framework.name)))
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "active": "reports",
            "organizations": organizations,
            "systems": systems,
            "families": families,
            "frameworks": frameworks,
            "selected_framework": (framework or "").upper(),
        },
    )


@router.get("/search", response_class=HTMLResponse)
async def search_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    q: str | None = Query(None),
) -> HTMLResponse:
    results: Sequence[Any] = ()
    if q and len(q) >= 2:
        tsq = func.plainto_tsquery("english", q)
        rows = (
            await session.execute(
                select(
                    Control.identifier,
                    Control.control_name,
                    Control.description,
                    func.ts_rank(Control.search_vector, tsq).label("rank"),
                )
                .where(Control.search_vector.op("@@")(tsq))
                .order_by(func.ts_rank(Control.search_vector, tsq).desc())
                .limit(50)
            )
        ).all()
        results = rows
    return templates.TemplateResponse(
        request,
        "search.html",
        {
            "active": "search",
            "q": q or "",
            "results": results,
        },
    )


# ---------------------------------------------------------------------------
# Live CMMC L2 scoring matrix
# ---------------------------------------------------------------------------

_DOMAIN_BARS = ["AC", "AT", "AU", "CM", "IA", "IR", "MA", "MP", "PE", "PS", "RA", "CA", "SC", "SI"]


async def _scoring_rows(
    session: AsyncSession,
    system_id: int,
    *,
    domain: str | None = None,
    point_value: str | None = None,
    coverage: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(ScoringControl).order_by(ScoringControl.sort_order)
    if domain:
        stmt = stmt.where(ScoringControl.domain == domain.upper())
    if point_value:
        stmt = stmt.where(ScoringControl.point_value == point_value)
    if coverage:
        stmt = stmt.where(ScoringControl.m365_coverage_status == coverage)
    controls = (await session.execute(stmt)).scalars().all()
    states = {
        cid: (st, notes)
        for cid, st, notes in (
            await session.execute(
                select(ScoringControl.control_id, ScoringStatus.state, ScoringStatus.notes)
                .join(ScoringStatus, ScoringStatus.scoring_control_id == ScoringControl.id)
                .where(ScoringStatus.system_id == system_id)
            )
        ).all()
    }
    rows: list[dict[str, Any]] = []
    for c in controls:
        st, notes = states.get(c.control_id, ("not_assessed", None))
        rows.append({"c": c, "state": st, "notes": notes})
    return rows


@router.get("/scoring", response_class=HTMLResponse)
async def scoring_page(
    request: Request,
    *,
    session: AsyncSession = Depends(get_session),
    system_id: int | None = Query(None),
    domain: str | None = Query(None),
    point_value: str | None = Query(None),
    coverage: str | None = Query(None),
) -> HTMLResponse:
    org = _principal_org(request)
    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    orgs_stmt = select(Organization).order_by(Organization.name)
    if org is not None:
        sys_stmt = sys_stmt.where(System.organization_id == org)
        orgs_stmt = orgs_stmt.where(Organization.id == org)
    systems = (await session.execute(sys_stmt)).scalars().all()
    organizations = (await session.execute(orgs_stmt)).scalars().all()
    total_controls = (await session.execute(select(func.count(ScoringControl.id)))).scalar_one()
    ctx: dict[str, Any] = {
        "active": "scoring",
        "systems": systems,
        "organizations": organizations,
        "system_id": system_id,
        "total_controls": total_controls,
        "states": STATES,
        "domains": _DOMAIN_BARS,
        "domain": domain or "",
        "point_value": point_value or "",
        "coverage": coverage or "",
    }
    if system_id is not None and total_controls:
        sys = (
            await session.execute(select(System).where(System.id == system_id))
        ).scalar_one_or_none()
        if sys is not None and (org is None or sys.organization_id == org):
            ctx["system"] = sys
            ctx["summary"] = await compute_summary(session, system_id)
            ctx["rows"] = await _scoring_rows(
                session, system_id, domain=domain, point_value=point_value, coverage=coverage
            )
    return templates.TemplateResponse(request, "scoring.html", ctx)


@router.post("/scoring/{system_id}/state", response_class=HTMLResponse)
async def scoring_set_state(
    system_id: int,
    request: Request,
    control_id: str = Form(...),
    state: str = Form(...),
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    org = _principal_org(request)
    if org is not None:
        sys = (
            await session.execute(select(System).where(System.id == system_id))
        ).scalar_one_or_none()
        if sys is None or sys.organization_id != org:
            raise HTTPException(404, "system not found")
    if state in STATES:
        ctrl = (
            await session.execute(
                select(ScoringControl).where(ScoringControl.control_id == control_id)
            )
        ).scalar_one_or_none()
        if ctrl is not None:
            status = (
                await session.execute(
                    select(ScoringStatus)
                    .where(ScoringStatus.system_id == system_id)
                    .where(ScoringStatus.scoring_control_id == ctrl.id)
                )
            ).scalar_one_or_none()
            if status is None:
                status = ScoringStatus(system_id=system_id, scoring_control_id=ctrl.id)
                session.add(status)
            record_assessed_state(status, state)
            await session.commit()
    summary = await compute_summary(session, system_id)
    return templates.TemplateResponse(
        request,
        "_scoring_score.html",
        {"summary": summary, "system_id": system_id, "domains": _DOMAIN_BARS},
    )


@router.post("/scoring/systems/new")
async def scoring_create_system(
    request: Request,
    organization_name: str = Form(...),
    system_name: str = Form(...),
    baseline: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    """Create (or reuse) an org + system and jump straight into scoring it."""
    principal_org = _principal_org(request)
    org_name = organization_name.strip()
    sys_name = system_name.strip()
    if not sys_name or (principal_org is None and not org_name):
        return RedirectResponse("/scoring", status_code=303)
    if principal_org is not None:
        # Tenant principals are pinned to their own organization.
        org = (
            await session.execute(select(Organization).where(Organization.id == principal_org))
        ).scalar_one_or_none()
        if org is None:
            return RedirectResponse("/scoring", status_code=303)
    else:
        org = (
            await session.execute(select(Organization).where(Organization.name == org_name))
        ).scalar_one_or_none()
        if org is None:
            org = Organization(name=org_name)
            session.add(org)
            await session.flush()
    sysm = (
        await session.execute(
            select(System).where(System.organization_id == org.id, System.name == sys_name)
        )
    ).scalar_one_or_none()
    if sysm is None:
        sysm = System(organization_id=org.id, name=sys_name, baseline=(baseline or None))
        session.add(sysm)
        await session.flush()
        await bus.emit(
            session,
            verb="created",
            entity_type="system",
            entity_id=sysm.id,
            summary=f"System {sysm.name} created",
            org_id=sysm.organization_id,
            actor=_actor_email(request),
        )
    sid = sysm.id
    await session.commit()
    return RedirectResponse(f"/scoring?system_id={sid}", status_code=303)


# ---------------------------------------------------------------------------
# SSP builder
# ---------------------------------------------------------------------------


@router.get("/ssp", response_class=HTMLResponse)
async def ssp_page(request: Request, session: AsyncSession = Depends(get_session)) -> HTMLResponse:
    from ...analytics.live_scan import live_scan_by_system  # noqa: PLC0415

    org = _principal_org(request)
    proj_stmt = select(SSPProject).order_by(SSPProject.created_at.desc())
    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    orgs_stmt = select(Organization).order_by(Organization.name)
    if org is not None:
        proj_stmt = proj_stmt.where(SSPProject.organization_id == org)
        sys_stmt = sys_stmt.where(System.organization_id == org)
        orgs_stmt = orgs_stmt.where(Organization.id == org)
    projects = (await session.execute(proj_stmt)).scalars().all()
    systems = (await session.execute(sys_stmt)).scalars().all()
    orgs = (await session.execute(orgs_stmt)).scalars().all()
    have_controls = (await session.execute(select(func.count(ScoringControl.id)))).scalar_one()
    return templates.TemplateResponse(
        request,
        "ssp.html",
        {
            "active": "ssp",
            "projects": projects,
            "systems": systems,
            "organizations": orgs,
            "have_controls": have_controls,
            "platforms": PLATFORMS,
            "frameworks": FRAMEWORKS,
            "live_scan": await live_scan_by_system(session, org_id=org),
        },
    )


@router.post("/ssp/new")
async def ssp_create(
    request: Request,
    *,
    customer_name: str = Form(...),
    system_id: str | None = Form(None),
    system_name: str | None = Form(None),
    platform: str = Form(NO_PLATFORM),
    framework: str = Form("cmmc-800-171"),
    prepared_by: str | None = Form(None),
    version: str = Form("0.1"),
    document_date: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    if not customer_name.strip() or framework not in FRAMEWORKS:
        return RedirectResponse("/ssp", status_code=303)
    stored_platform = require_platform(platform)
    org = _principal_org(request)
    sid = int(system_id) if system_id and system_id.isdigit() else None
    sname = system_name
    if sid is not None:
        sys = (await session.execute(select(System).where(System.id == sid))).scalar_one_or_none()
        if sys is None or (org is not None and sys.organization_id != org):
            return RedirectResponse("/ssp", status_code=303)
        sname = sname or sys.name
        if org is None:
            org = sys.organization_id
    doc_date: date | None = None
    if document_date:
        with contextlib.suppress(ValueError):
            doc_date = date.fromisoformat(document_date)
    proj = SSPProject(
        organization_id=org,
        system_id=sid,
        customer_name=customer_name.strip(),
        system_name=(sname or None),
        platform=stored_platform,
        framework=framework,
        prepared_by=(prepared_by or None),
        version=version or "0.1",
        document_date=doc_date,
    )
    session.add(proj)
    await session.flush()
    if framework == "nist-800-53r5":
        try:
            await seed_80053_project(session, proj)
        except ValueError:
            await session.rollback()
            return RedirectResponse("/ssp", status_code=303)
        await session.commit()
    else:
        await seed_project_entries(session, proj)
    return RedirectResponse(f"/ssp/{proj.id}", status_code=303)


@router.post("/ssp/{project_id}/regenerate")
async def ssp_regenerate(
    project_id: int,
    request: Request,
    platform: str = Form(...),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    """Switch the target platform and regenerate every control's sample statement."""
    stored_platform = require_platform(platform)
    proj = await _scoped_project(session, project_id, _principal_org(request))
    if proj is not None:
        proj.platform = stored_platform
        await session.flush()
        await seed_project_entries(session, proj, overwrite=True, platform=proj.platform)
    return RedirectResponse(f"/ssp/{project_id}", status_code=303)


@router.get("/ssp/{project_id}", response_class=HTMLResponse)
async def ssp_detail(
    project_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
    domain: str | None = Query(None),
) -> HTMLResponse:
    from ...analytics.live_scan import live_scan_for_system  # noqa: PLC0415
    from ...ssp.completeness_query import project_completeness  # noqa: PLC0415
    from ...ssp.sync import project_scan_sync  # noqa: PLC0415

    proj = await _scoped_project(session, project_id, _principal_org(request))
    if proj is None:
        raise HTTPException(404, "SSP project not found")
    stmt = (
        select(SSPControlEntry)
        .where(SSPControlEntry.project_id == project_id)
        .order_by(SSPControlEntry.sort_order)
    )
    entries = (await session.execute(stmt)).scalars().all()
    by_domain: dict[str, list[SSPControlEntry]] = {}
    for e in entries:
        by_domain.setdefault(e.domain or "?", []).append(e)
    ordered = [d for d in ssp_constants.DOMAIN_ORDER if d in by_domain]
    ordered += [d for d in by_domain if d not in ssp_constants.DOMAIN_ORDER]

    # ODP fill-in slots (reference) and the canned statement library. Resolved
    # per framework by ssp/odp_defs.py -- the ScoringControl join this replaces
    # is the CMMC L2 matrix, so an 800-53 project's parameters rendered as bare
    # keys with no label, guidance or choice list.
    odp_map = await odp_definitions_for_project(
        session, proj, [e.control_id for e in entries]
    )
    template_rows = (
        (await session.execute(select(StatementTemplate).order_by(StatementTemplate.sort_order)))
        .scalars()
        .all()
    )

    def odp_defs_for(control_id: str) -> list[dict[str, Any]]:
        return list(odp_map.get(control_id) or [])

    def templates_for(control_id: str, dom: str | None) -> list[StatementTemplate]:
        out = []
        for t in template_rows:
            if (
                (t.scope == "control" and t.control_id == control_id)
                or (t.scope == "domain" and t.domain == dom)
                or t.scope == "global"
            ):
                out.append(t)
        return out

    return templates.TemplateResponse(
        request,
        "ssp_detail.html",
        {
            "active": "ssp",
            "project": proj,
            "author_statuses": SSP_AUTHOR_STATUSES,
            "approved_statuses": SSP_APPROVED_STATUSES,
            "by_domain": by_domain,
            "ordered_domains": ordered,
            "domain_name": ssp_constants.domain_name,
            "section_number": ssp_constants.section_number,
            "status_options": ssp_constants.IMPLEMENTATION_STATUS_OPTIONS,
            "origination_options": ssp_constants.CONTROL_ORIGINATION_OPTIONS,
            "entry_count": len(entries),
            "platforms": PLATFORMS,
            "odp_defs_for": odp_defs_for,
            "templates_for": templates_for,
            "is_draft_entry": lambda e: is_draft_narrative(e.part_narratives),
            "scan_sync": await project_scan_sync(session, proj),
            "completeness": await project_completeness(session, proj),
            "live_scan": (
                await live_scan_for_system(
                    session,
                    system_id=proj.system_id,
                    org_id=_principal_org(request),
                )
                if proj.system_id is not None
                else None
            ),
        },
    )


@router.post("/ssp/{project_id}/meta")
async def ssp_save_meta(
    project_id: int,
    request: Request,
    *,
    customer_name: str = Form(...),
    system_name: str | None = Form(None),
    prepared_by: str | None = Form(None),
    version: str = Form("0.1"),
    document_date: str | None = Form(None),
    status: str = Form("draft"),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    proj = await _scoped_project(session, project_id, _principal_org(request))
    if proj is not None:
        proj.customer_name = customer_name.strip() or proj.customer_name
        proj.system_name = system_name or None
        proj.prepared_by = prepared_by or None
        proj.version = version or "0.1"
        # An approved plan keeps its approval: the form has no status control
        # for one, and the decision is a reviewer's, not the author's. Anything
        # outside the author vocabulary is ignored rather than stored.
        if proj.status not in SSP_APPROVED_STATUSES and status in SSP_AUTHOR_STATUSES:
            proj.status = status
        if document_date:
            with contextlib.suppress(ValueError):
                proj.document_date = date.fromisoformat(document_date)
        await session.commit()
    return RedirectResponse(f"/ssp/{project_id}", status_code=303)


@router.post("/ssp/{project_id}/entry/{entry_id}", response_class=HTMLResponse)
async def ssp_save_entry(
    project_id: int,
    entry_id: int,
    request: Request,
    responsible_role: str = Form(""),
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    proj = await _scoped_project(session, project_id, _principal_org(request))
    if proj is None:
        raise HTTPException(404, "entry not found")
    entry = (
        await session.execute(
            select(SSPControlEntry)
            .where(SSPControlEntry.id == entry_id)
            .where(SSPControlEntry.project_id == project_id)
        )
    ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(404, "entry not found")
    form = await request.form()
    entry.responsible_role = responsible_role or None
    entry.implementation_status = [
        s for s in ssp_constants.IMPLEMENTATION_STATUS_OPTIONS if f"status::{s}" in form
    ]
    entry.control_origination = [
        o for o in ssp_constants.CONTROL_ORIGINATION_OPTIONS if f"orig::{o}" in form
    ]
    narratives: list[dict[str, str]] = []
    for part in entry.part_narratives or []:
        label = part.get("label", "")
        narratives.append(
            {"label": label, "text": str(form.get(f"part::{label}", part.get("text", "")))}
        )
    # Persist organization-defined parameter fill-ins (odp::<key> fields).
    odp_values = {
        k[len("odp::") :]: str(v).strip()
        for k, v in form.multi_items()
        if k.startswith("odp::") and str(v).strip()
    }
    entry.odp_values = odp_values

    # Optionally apply a canned statement template, rendered with the ODP values.
    apply_key = str(form.get("apply_template") or "").strip()
    if apply_key:
        tmpl = (
            await session.execute(
                select(StatementTemplate).where(StatementTemplate.key == apply_key)
            )
        ).scalar_one_or_none()
        if tmpl is not None:
            # Raw, not normalized first: each helper reports an unrecognized
            # value as itself, and resolving it here would lose the string they
            # need in order to say what was declared.
            context = {
                "environment": environment_for(proj.platform),
                "platform": platform_label(proj.platform),
                "services": services_for(proj.platform, entry.domain),
            }
            text, _missing = render_template(tmpl.body, odp_values, context)
            narratives.append({"label": tmpl.title, "text": text})
    entry.part_narratives = narratives
    await session.commit()
    await session.refresh(entry)

    # Re-render the whole entry form so an applied canned statement (and any
    # other change) is reflected immediately — the previous chip-only response
    # left the form showing stale narratives, so applies looked like no-ops.
    odp_definitions = (
        await odp_definitions_for_project(session, proj, [entry.control_id])
    ).get(entry.control_id)
    template_rows = (
        (await session.execute(select(StatementTemplate).order_by(StatementTemplate.sort_order)))
        .scalars()
        .all()
    )

    def odp_defs_for(_control_id: str) -> list[dict[str, Any]]:
        return list(odp_definitions or [])

    def templates_for(_control_id: str, dom: str | None) -> list[StatementTemplate]:
        return [
            t
            for t in template_rows
            if (t.scope == "control" and t.control_id == entry.control_id)
            or (t.scope == "domain" and t.domain == dom)
            or t.scope == "global"
        ]

    return templates.TemplateResponse(
        request,
        "_ssp_entry.html",
        {
            "project": proj,
            "e": entry,
            "status_options": ssp_constants.IMPLEMENTATION_STATUS_OPTIONS,
            "origination_options": ssp_constants.CONTROL_ORIGINATION_OPTIONS,
            "odp_defs_for": odp_defs_for,
            "templates_for": templates_for,
            "just_saved": True,
            "is_draft_entry": lambda e: is_draft_narrative(e.part_narratives),
        },
    )


# ---------------------------------------------------------------------------
# Enterprise posture command center + audit trail
# ---------------------------------------------------------------------------


@router.get("/posture", response_class=HTMLResponse)
async def posture_page(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    from ...analytics.framework_posture import org_framework_posture  # noqa: PLC0415

    org = _principal_org(request)
    summary = await org_summary(session, today=datetime.now(UTC).date(), org_id=org)
    # Posture in the units of the framework each system is held to. The SPRS
    # scorecard below answers a different question -- a self-assessment score
    # out of 110 -- and having only that on this page left "where do we stand
    # against the framework" answerable nowhere in the UI for a system without a
    # FIPS-199 baseline.
    return templates.TemplateResponse(
        request,
        "posture.html",
        {"active": "posture", "s": summary, "fw": await org_framework_posture(session, org)},
    )


@router.get("/governance", response_class=HTMLResponse)
async def governance_page(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    """Governance command center — ConMon health, tasks, alerts, activity, diagrams."""
    org = _principal_org(request)
    today = datetime.now(UTC).date()
    health = await conmon_engine.health_summary(session, today=today, org_id=org)

    def _scoped(stmt: Any, col: Any) -> Any:
        return stmt.where(col == org) if org is not None else stmt

    tasks = (
        (
            await session.execute(
                _scoped(
                    select(Task).where(Task.status.in_(("open", "in_progress", "blocked"))),
                    Task.organization_id,
                )
                .order_by(Task.due_on.nulls_last(), Task.id.desc())
                .limit(25)
            )
        )
        .scalars()
        .all()
    )
    from ...analytics.live_scan import live_scan_for_org  # noqa: PLC0415

    latest = latest_result_ids()
    # Scoped in SQL, not after the fact. Fetching every tenant's latest scan
    # result and then dropping the ones that do not belong is a row count that
    # grows with the whole platform for a page that shows one organization, and
    # it puts the tenant boundary in a list comprehension a later edit can walk
    # past -- the predicate belongs where the database can also enforce it.
    scan_stmt = (
        select(ControlTest, ControlTestResult)
        .join(latest, latest.c.control_test_id == ControlTest.id)
        .join(ControlTestResult, ControlTestResult.id == latest.c.result_id)
        .where(ControlTest.check_key.is_not(None))
        .order_by(ControlTestResult.run_at.desc(), ControlTest.id.desc())
    )
    if org is not None:
        scan_stmt = scan_stmt.where(ControlTest.organization_id == org)
    scan_rows = (await session.execute(scan_stmt)).all()
    scan_attention = [
        (t, r)
        for t, r in scan_rows
        if r.status in {"fail", "warn", "manual_review_required"}
    ]
    represented_task_keys = {
        t.dedupe_key
        for t in tasks
        if t.dedupe_key
    } | {
        f"ctltest-fix:{t.entity_id}"
        for t in tasks
        if t.entity_type == "control_test" and t.entity_id
    }
    scan_work_items = [
        {
            "id": f"scan-{test.id}",
            "priority": "critical" if result.status == "fail" else "high",
            "title": f"Review failed live check: {test.name}",
            "kind": "live_audit",
            "status": result.status,
            "source": "scan",
            "due_on": None,
            "url": (
                f"/systems/{test.system_id}/live-audit"
                if test.system_id is not None
                else f"/control-tests/{test.id}"
            ),
            "detail": result.detail,
        }
        for test, result in scan_attention
        if f"ctltest-fix:{test.id}" not in represented_task_keys
    ][:25]
    # The caller's inbox and their own read state -- the same definition the
    # notifications API uses (ccf.governance.inbox).
    from ...auth import SYSTEM_PRINCIPAL  # noqa: PLC0415
    from ...governance import inbox  # noqa: PLC0415

    viewer_principal = getattr(request.state, "principal", None) or SYSTEM_PRINCIPAL
    notifs = list(
        (await session.execute(inbox.visible(viewer_principal).limit(25))).scalars().all()
    )
    notif_read = await inbox.read_ids(session, viewer_principal, notifs)
    events = (
        (
            await session.execute(
                _scoped(select(Event), Event.organization_id).order_by(Event.id.desc()).limit(25)
            )
        )
        .scalars()
        .all()
    )
    systems = (
        (
            await session.execute(
                # A deleted system must not appear in a list either: DATA-04 says
                # its id can no longer scope new scans, evidence or POA&Ms, so
                # offering it in a picker is an invitation to try. Swept by
                # tests/test_deleted_systems_are_not_listed.py.
                _scoped(select(System), System.organization_id)
                .where(System.deleted_at.is_(None))
                .order_by(System.name)
            )
        )
        .scalars()
        .all()
    )
    counts = {
        "policies": (
            await session.execute(_scoped(select(func.count(Policy.id)), Policy.organization_id))
        ).scalar_one(),
        "vendors": (
            await session.execute(_scoped(select(func.count(Vendor.id)), Vendor.organization_id))
        ).scalar_one(),
        "open_tasks": len(tasks) + len(scan_work_items),
        "unread_alerts": await inbox.unread_count(session, viewer_principal),
    }
    # The shared rollup, not a second one computed here. This page divided
    # passing checks by *every* result, while `live_scan_for_org` divides by the
    # ones that actually judged a control -- so a tenant with any
    # `not_applicable` result (an unlicensed M365 fleet produces them by the
    # hundred) saw one health number on /governance and a different one on
    # /systems and /ssp, with neither page saying which it was showing.
    live = await live_scan_for_org(session, org_id=org)
    display_health = dict(health)
    if live["total"]:
        display_health.update(
            {
                "health_pct": live["health_pct"],
                "total": live["total"],
                "assessed": live["assessed"],
                "source": "live_scan",
                "findings": live["attention"],
                # Implementation health does not vanish because scans exist.
                # A tenant running both has two populations, and replacing one
                # with the other silently drops whichever the page did not pick.
                "implementations_total": health["total"],
                "implementations_health_pct": health["health_pct"],
            }
        )
    else:
        display_health["source"] = "implementation"
        display_health["assessed"] = health["total"]
    return templates.TemplateResponse(
        request,
        "governance.html",
        {
            "active": "governance",
            "health": display_health,
            "tasks": tasks,
            "scan_work_items": scan_work_items,
            "notifs": notifs,
            "notif_read": notif_read,
            "events": events,
            "systems": systems,
            "counts": counts,
        },
    )


@router.post("/governance/scan")
async def governance_scan(
    request: Request, session: AsyncSession = Depends(get_session)
) -> RedirectResponse:
    """Trigger a ConMon scan + alert digest from the command center."""
    org = _principal_org(request)
    today = datetime.now(UTC).date()
    await conmon_engine.scan(session, today=today, org_id=org)
    # The same split as POST /api/notifications/scan: an org's own alerts, or --
    # unscoped -- the platform's plus every organization's. ``run(org_id=None)``
    # raises platform alerts only, so calling it here dropped every org alert.
    if org is not None:
        await digest_engine.run(session, today=today, org_id=org)
    else:
        await digest_engine.run_all(session, today=today)
    await session.commit()
    return RedirectResponse("/governance", status_code=303)


@router.get("/intake", response_class=HTMLResponse)
async def intake_page(request: Request) -> HTMLResponse:
    """The system-definition questionnaire that kicks off automated derivation."""
    return templates.TemplateResponse(
        request,
        "intake.html",
        {"active": "intake", "questions": automation_engine.QUESTIONNAIRE, "result": None},
    )


@router.post("/intake", response_class=HTMLResponse)
async def intake_submit(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    """Create the system + profile from the answers, derive, and show the result."""
    form = await request.form()
    name = str(form.get("system_name") or "").strip()
    if not name:
        raise HTTPException(400, "system name is required")
    multi = {"data_types", "endpoint_scope", "workloads", "frameworks"}
    single = {"environment_type", "cloud_platform", "identity_model", "connectivity"}
    answers: dict[str, Any] = {"system_name": name}
    prof: dict[str, Any] = {}
    for key in multi:
        prof[key] = form.getlist(key)
        answers[key] = prof[key]
    for key in single:
        val = str(form.get(key) or "").strip() or None
        prof[key] = val
        answers[key] = val

    org = _principal_org(request)
    if org is None:
        # This used to fall back to "the most recently created organization",
        # creating a Default Organization if there were none. An intake
        # submitted without a principal therefore wrote a system -- with its
        # derived baseline and a generated SSP -- into whichever tenant
        # happened to sort last. A system belongs to an organization; the
        # absence of one is not a licence to guess which.
        return templates.TemplateResponse(
            request,
            "intake.html",
            {
                "active": "intake",
                "questions": automation_engine.QUESTIONNAIRE,
                "error": (
                    "No organization in this session. A system belongs to an "
                    "organization, so sign in as a member of one to submit intake."
                ),
                "system_name": name,
            },
            status_code=400,
        )

    system = System(organization_id=org, name=name)
    session.add(system)
    try:
        await session.flush()
    except IntegrityError:
        # `uq_system_org_name` is UNIQUE (organization_id, name). A pre-check
        # cannot close this race, and the 500 it produced said nothing an
        # operator could act on -- the same shape as the SCIM external-identity
        # conflict. Reported as a form error naming the collision instead.
        await session.rollback()
        return templates.TemplateResponse(
            request,
            "intake.html",
            {
                "active": "intake",
                "questions": automation_engine.QUESTIONNAIRE,
                "error": (
                    f"This organization already has a system named {name!r}. "
                    "Choose a different name, or open the existing system. "
                    "A deleted system still holds its name."
                ),
                "system_name": name,
            },
            status_code=409,
        )
    profile = SystemProfile(system_id=system.id, answers=answers, **prof)
    session.add(profile)
    await session.flush()
    result = await automation_engine.derive_system(
        session, system_id=system.id, org_id=org, profile=profile
    )
    # One-click: also auto-generate the SSP seeded from the derivation.
    ssp_project_id = await automation_engine.generate_ssp(
        session, system=system, profile=profile
    )
    await session.commit()
    return templates.TemplateResponse(
        request,
        "intake.html",
        {
            "active": "intake",
            "questions": automation_engine.QUESTIONNAIRE,
            "result": result,
            "system_id": system.id,
            "system_name": name,
            "ssp_project_id": ssp_project_id,
        },
    )


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str | None = Query(None)) -> Response:
    if not get_settings().auth_enabled:
        return RedirectResponse("/", status_code=303)
    # "locked" renders the AC-7 lockout notice; any other truthy value is the
    # generic invalid-credentials banner (which must not reveal whether the
    # account exists).
    return templates.TemplateResponse(
        request,
        "login.html",
        {"error": bool(error), "locked": error == "locked"},
    )


@router.post("/login")
@limiter.limit("10/minute")
async def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    # AC-7/SC-5: the form login goes through the same lockout + rate-limit path
    # as POST /api/auth/login. Enforcing it on only one surface would let an
    # attacker spray the other one freely.
    user, result = await authenticate(session, email, password)
    if result is LoginResult.LOCKED:
        return RedirectResponse("/login?error=locked", status_code=303)
    settings = get_settings()
    if result is LoginResult.MFA_REQUIRED and user is not None:
        # No session cookie here. The pending cookie is signed with a derived
        # key (login_service._mfa_pending_secret), so presenting it under the
        # session cookie's name fails signature verification rather than
        # depending on a reader remembering to check an audience claim.
        pending = RedirectResponse("/login/mfa", status_code=303)
        pending.set_cookie(
            MFA_PENDING_COOKIE,
            mint_mfa_pending(user),
            max_age=MFA_PENDING_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=not is_dev_env(settings),
        )
        return pending
    # Tested against OK rather than ``user is None``: MFA_REQUIRED carries a
    # user too, and a truthiness check here would sign them straight in.
    if result is not LoginResult.OK or user is None:
        return RedirectResponse("/login?error=1", status_code=303)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        SESSION_COOKIE,
        sign_session(
            user.id,
            settings.auth_session_secret,
            ttl_hours=settings.auth_session_ttl_hours,
            session_version=user.session_version or 0,
        ),
        max_age=settings.auth_session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=not is_dev_env(settings),
    )
    return resp


@router.get("/login/mfa")
async def login_mfa_page(request: Request, error: str | None = Query(None)) -> Response:
    """The code prompt. Reachable only with a valid pending cookie."""
    if read_mfa_pending(request.cookies.get(MFA_PENDING_COOKIE) or "") is None:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(
        request,
        "login_mfa.html",
        {"error": bool(error), "locked": error == "locked"},
    )


@router.post("/login/mfa")
@limiter.limit("10/minute")
async def login_mfa_submit(
    request: Request,
    code: str = Form(...),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    claims = read_mfa_pending(request.cookies.get(MFA_PENDING_COOKIE) or "")
    if claims is None:
        return RedirectResponse("/login?error=1", status_code=303)
    user_id, session_version = claims
    user = await session.get(User, user_id)
    if user is None or not user.active or (user.session_version or 0) != session_version:
        return RedirectResponse("/login?error=1", status_code=303)
    if user.locked_until is not None and user.locked_until > datetime.now(UTC):
        return RedirectResponse("/login?error=locked", status_code=303)

    now = time.time()
    method = "totp"
    ok = await mfa_service.verify_code(session, user.id, code, now=now)
    if not ok:
        method = "recovery_code"
        ok = await mfa_service.consume_recovery_code(session, user.id, code)
    if not ok:
        failed = await record_failed_factor(session, user)
        where = "/login?error=locked" if failed is LoginResult.LOCKED else "/login/mfa?error=1"
        return RedirectResponse(where, status_code=303)

    await record_event(
        session,
        actor=user.email,
        action="mfa_verify",
        entity_type="identity",
        entity_id=str(user.id),
        diff={"event": "mfa_verify", "method": method},
        organization_id=user.organization_id,
    )
    await complete_login(session, user)
    settings = get_settings()
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        SESSION_COOKIE,
        sign_session(
            user.id,
            settings.auth_session_secret,
            ttl_hours=settings.auth_session_ttl_hours,
            session_version=user.session_version or 0,
        ),
        max_age=settings.auth_session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=not is_dev_env(settings),
    )
    resp.delete_cookie(MFA_PENDING_COOKIE)
    return resp


@router.get("/logout")
async def logout_ui(
    request: Request, session: AsyncSession = Depends(get_session)
) -> RedirectResponse:
    # AC-12: revoke server-side as well as clearing the browser's cookie.
    await revoke_sessions_for_request(request, session)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@router.get("/audit", response_class=HTMLResponse)
async def audit_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    entity_type: str | None = Query(None),
    action: str | None = Query(None),
    _principal: Principal = Depends(require_role("admin", "assessor")),
) -> HTMLResponse:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(200)
    if entity_type:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    rows = (await session.execute(stmt)).scalars().all()
    entity_types = (await session.execute(select(AuditLog.entity_type).distinct())).scalars().all()
    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "active": "audit",
            "rows": rows,
            "entity_types": sorted(t for t in entity_types if t),
            "entity_type": entity_type or "",
            "action": action or "",
        },
    )


# ---------------------------------------------------------------------------
# Assessment workflow (CMMC L2)
# ---------------------------------------------------------------------------

_FINDING_META = [
    ("not_assessed", "Not assessed", "chip--ghost"),
    ("satisfied", "Satisfied", "chip--ok"),
    ("other_than_satisfied", "Other than satisfied", "chip--err"),
    ("not_applicable", "N/A", "chip--info"),
]

@router.get("/assessments", response_class=HTMLResponse)
async def assessments_page(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    org = _principal_org(request)
    a_stmt = select(Assessment).order_by(Assessment.id.desc())
    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    if org is not None:
        a_stmt = a_stmt.join(System, System.id == Assessment.system_id).where(
            System.organization_id == org
        )
        sys_stmt = sys_stmt.where(System.organization_id == org)
    assessments = (await session.execute(a_stmt)).scalars().all()
    systems = (await session.execute(sys_stmt)).scalars().all()
    sys_names = {s.id: s.name for s in systems}
    have_controls = (await session.execute(select(func.count(ScoringControl.id)))).scalar_one()
    # progress per assessment
    progress: dict[int, dict[str, Any]] = {}
    for a in assessments:
        rows = (
            (
                await session.execute(
                    select(AssessmentControlResult).where(
                        AssessmentControlResult.assessment_id == a.id
                    )
                )
            )
            .scalars()
            .all()
        )
        progress[a.id] = summarize_results(rows)
    return templates.TemplateResponse(
        request,
        "assessments.html",
        {
            "active": "assessments",
            "assessments": assessments,
            "systems": systems,
            "sys_names": sys_names,
            "have_controls": have_controls,
            "progress": progress,
        },
    )


@router.post("/assessments/new")
async def assessment_create_ui(
    request: Request,
    *,
    system_id: int = Form(...),
    name: str = Form("CMMC L2 Assessment"),
    kind: str = Form("self"),
    assessor: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    org = _principal_org(request)
    sys = (await session.execute(select(System).where(System.id == system_id))).scalar_one_or_none()
    if sys is None or (org is not None and sys.organization_id != org):
        return RedirectResponse("/assessments", status_code=303)
    a = Assessment(
        system_id=system_id,
        name=name.strip() or "CMMC L2 Assessment",
        kind=kind if kind in ("self", "internal", "3pao", "ig", "audit") else "self",
        assessor=(assessor or None),
        started_on=datetime.now(UTC).date(),
    )
    session.add(a)
    await session.flush()
    await seed_assessment_results(session, a)
    return RedirectResponse(f"/assessments/{a.id}", status_code=303)


async def _scoped_assessment(
    session: AsyncSession, assessment_id: int, org: int | None
) -> Assessment | None:
    a = (
        await session.execute(select(Assessment).where(Assessment.id == assessment_id))
    ).scalar_one_or_none()
    if a is None:
        return None
    sys = (
        await session.execute(select(System).where(System.id == a.system_id))
    ).scalar_one_or_none()
    if sys is None or (org is not None and sys.organization_id != org):
        return None
    return a


@router.get("/assessments/{assessment_id}", response_class=HTMLResponse)
async def assessment_detail(
    assessment_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    a = await _scoped_assessment(session, assessment_id, _principal_org(request))
    if a is None:
        raise HTTPException(404, "assessment not found")
    sys = (await session.execute(select(System).where(System.id == a.system_id))).scalar_one()
    results = (
        (
            await session.execute(
                select(AssessmentControlResult)
                .where(AssessmentControlResult.assessment_id == assessment_id)
                .order_by(AssessmentControlResult.sort_order)
            )
        )
        .scalars()
        .all()
    )
    by_domain: dict[str, list[AssessmentControlResult]] = {}
    for r in results:
        by_domain.setdefault(r.domain or "?", []).append(r)
    ordered = [d for d in ssp_constants.DOMAIN_ORDER if d in by_domain]
    ordered += [d for d in by_domain if d not in ssp_constants.DOMAIN_ORDER]
    return templates.TemplateResponse(
        request,
        "assessment_detail.html",
        {
            "active": "assessments",
            "assessment": a,
            "system": sys,
            "by_domain": by_domain,
            "ordered_domains": ordered,
            "domain_name": ssp_constants.domain_name,
            "section_number": ssp_constants.section_number,
            "summary": summarize_results(results),
            "findings": FINDINGS,
            "finding_meta": _FINDING_META,
            "objective_finding_options": objective_finding_options,
        },
    )


@router.post("/assessments/{assessment_id}/result/{result_id}", response_class=HTMLResponse)
async def assessment_save_result(
    assessment_id: int,
    result_id: int,
    request: Request,
    *,
    finding: str = Form("not_assessed"),
    examine_note: str = Form(""),
    interview_note: str = Form(""),
    test_note: str = Form(""),
    assessor_note: str = Form(""),
    evidence_ref: str = Form(""),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> HTMLResponse:
    assessment = await _scoped_assessment(session, assessment_id, _principal_org(request))
    if assessment is None:
        raise HTTPException(404, "assessment not found")
    require_independent_recorder(assessment, principal)
    result = (
        await session.execute(
            select(AssessmentControlResult)
            .where(AssessmentControlResult.id == result_id)
            .where(AssessmentControlResult.assessment_id == assessment_id)
        )
    ).scalar_one_or_none()
    if result is None:
        raise HTTPException(404, "result not found")
    form = await request.form()

    # Objective findings are resolved and VALIDATED BEFORE anything is
    # assigned, so a refusal below leaves this ORM object untouched rather
    # than half-written. Persistence is already safe without the ordering --
    # ``get_session`` closes without committing when a handler raises, and a
    # mutation test confirms the ordering alone is not what prevents the
    # partial write -- but the ordering keeps "a save we cannot honour writes
    # nothing" readable HERE instead of resting on a fact about a dependency
    # three modules away, and it holds if this handler ever gains an earlier
    # flush or a second session.
    #
    # Rebuilding each part from scratch here used to erase everything the
    # acceptance projection carries (rationale, gaps, contradictions,
    # citations, the dissent record) on the first save an assessor made after
    # accepting a proposal -- silently, and on the row the SAR is built from.
    # The form only ever owns one field per part; everything else is copied
    # forward untouched.
    objs: list[dict[str, Any]] = []
    for part in result.objective_findings or []:
        label = part.get("label", "")
        stored = str(part.get("finding") or "not_assessed")
        posted = form.get(f"obj::{label}")
        # An absent field is not a cleared field: a caller that does not send
        # this objective at all keeps whatever is stored.
        of = stored if posted is None else str(posted)
        if of not in {key for key, _label, _cls in objective_finding_options(stored)}:
            # REFUSE, never substitute. The page could not have offered this
            # value for this objective, so the submission cannot be read as an
            # assessor's determination -- and the two ways of carrying on are
            # both the defect shape this codebase keeps finding: writing it
            # stores a determination nobody made, and quietly keeping the old
            # value reports "Saved" over something else. Refusing is the only
            # honest answer, and it is the one `capability.rollup.roll_up`
            # (None for "no contributors") and `trust_corroboration`
            # ("unsupported") already give. Unreachable from the rendered form
            # -- `objective_finding_options` always contains `stored` -- which
            # is the point: this makes a future drift between the page and the
            # handler loud instead of silent.
            raise HTTPException(
                422,
                f"objective {label!r}: {of!r} is not a finding this form offers "
                f"(recorded: {stored!r}). Nothing was saved.",
            )
        objs.append({**part, "label": label, "text": part.get("text", ""), "finding": of})

    result.finding = finding if finding in FINDINGS else "not_assessed"
    result.examine_note = examine_note or None
    result.interview_note = interview_note or None
    result.test_note = test_note or None
    result.assessor_note = assessor_note or None
    result.evidence_ref = evidence_ref or None
    result.reviewed = "reviewed" in form
    result.objective_findings = objs
    result.observed_on = datetime.now(UTC).date()
    await session.commit()
    return HTMLResponse(
        '<span class="chip chip--ok"><i data-lucide="check"></i> Saved</span>'
        "<script>if(window.lucide)lucide.createIcons();</script>"
    )


@router.post("/assessments/{assessment_id}/poams")
async def assessment_make_poams_ui(
    assessment_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    a = await _scoped_assessment(session, assessment_id, _principal_org(request))
    if a is not None:
        results = (
            (
                await session.execute(
                    select(AssessmentControlResult).where(
                        AssessmentControlResult.assessment_id == assessment_id
                    )
                )
            )
            .scalars()
            .all()
        )
        existing = {
            t
            for (t,) in (
                await session.execute(select(POAM.title).where(POAM.system_id == a.system_id))
            ).all()
        }
        today = datetime.now(UTC).date()
        for r in results:
            if r.finding != "other_than_satisfied":
                continue
            title = f"{r.control_id} — {r.title or 'Other than satisfied'}"
            if title in existing:
                continue
            poam = POAM(
                system_id=a.system_id,
                title=title,
                weakness=(
                    f"Practice {r.control_id} ({r.nist_id}) assessed Other Than Satisfied. "
                    f"{r.assessor_note or ''}"
                ).strip(),
                severity="moderate",
                status="open",
                identified_on=today,
            )
            session.add(poam)
            await session.flush()
            await bus.emit(
                session,
                verb="created",
                entity_type="poam",
                entity_id=poam.id,
                summary=f"POA&M opened from assessment finding: {poam.title}",
                org_id=await bus.system_org(session, a.system_id),
                actor=getattr(getattr(request.state, "principal", None), "email", None),
                payload={"system_id": a.system_id},
            )
        await session.commit()
    return RedirectResponse(f"/assessments/{assessment_id}", status_code=303)


# ---------------------------------------------------------------------------
# FedRAMP 20x — KSI catalog, readiness, reliability
# ---------------------------------------------------------------------------


@router.get("/fedramp20x", response_class=HTMLResponse)
async def fedramp20x_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    system_id: int | None = None,
) -> HTMLResponse:
    from ...fedramp20x import catalog as ksi_catalog  # noqa: PLC0415
    from ...fedramp20x import frr_scope, marketplace  # noqa: PLC0415
    from ...fedramp20x import readiness as ksi_readiness  # noqa: PLC0415
    from ...fedramp20x.applicability import system_scope  # noqa: PLC0415
    from ...fedramp20x.rules import load_rules  # noqa: PLC0415
    from ...models import (  # noqa: PLC0415
        KSI,
        FedRAMP20xProfile,
        FedRAMPDependency,
        KSIException,
        KSIState,
    )

    org = _principal_org(request)
    ksis = await ksi_catalog.list_ksis(session)
    # Group KSIs by category for display.
    by_category: dict[str, list[KSI]] = {}
    for k in ksis:
        by_category.setdefault(k.category_name or k.category, []).append(k)

    sys_stmt = select(System).where(System.deleted_at.is_(None)).order_by(System.name)
    if org is not None:
        sys_stmt = sys_stmt.where(System.organization_id == org)
    systems = (await session.execute(sys_stmt)).scalars().all()

    readiness = None
    states: dict[int, str] = {}
    assessor: dict[int, str] = {}
    profile = None
    dependencies: list[FedRAMPDependency] = []
    exceptions: list[KSIException] = []
    ksi_names: dict[int, str] = {k.id: k.identifier for k in ksis}
    applicability: dict[int, str] = {}
    dep_marketplace: dict[int, dict[str, Any]] = {}
    requirements: dict[str, Any] | None = None
    if system_id is not None:
        readiness = await ksi_readiness.score_system(session, system_id=system_id, persist=False)
        scope = await system_scope(session, system_id)
        applicability = {k.id: scope.status(k.identifier) for k in ksis}
        system_row = await session.get(System, system_id)
        if system_row is not None:
            requirements = frr_scope.scope(
                load_rules(), system_row.certification_class, system_row.certification_path
            )
            counts: dict[str, int] = {}
            for r in requirements["owed"]:
                key = r["force"] or "unstated"
                counts[key] = counts.get(key, 0) + 1
            requirements["by_force"] = sorted(counts.items(), key=lambda kv: -kv[1])
        for s in (
            await session.execute(select(KSIState).where(KSIState.system_id == system_id))
        ).scalars():
            states[s.ksi_id] = s.status
            assessor[s.ksi_id] = s.assessor_status
        profile = (
            await session.execute(
                select(FedRAMP20xProfile).where(FedRAMP20xProfile.system_id == system_id)
            )
        ).scalar_one_or_none()
        dependencies = list(
            (
                await session.execute(
                    select(FedRAMPDependency).where(FedRAMPDependency.system_id == system_id)
                )
            )
            .scalars()
            .all()
        )
        products = await marketplace.products_by_id(
            session, {d.marketplace_id for d in dependencies if d.marketplace_id}
        )
        for d in dependencies:
            product = products.get(d.marketplace_id or "")
            dep_marketplace[d.id] = {
                "product": marketplace.product_out(product) if product else None,
                "findings": [f.as_dict() for f in marketplace.compare(d, product)],
            }
        exceptions = list(
            (
                await session.execute(
                    select(KSIException)
                    .where(
                        KSIException.system_id == system_id,
                        KSIException.ksi_id.in_(ksi_catalog.current_ksi_ids()),
                    )
                    .order_by(KSIException.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
    return templates.TemplateResponse(
        request,
        "fedramp20x.html",
        {
            "active": "fedramp20x",
            "asset_v": _asset_version(),
            "by_category": by_category,
            "ksi_total": len(ksis),
            "ksis": ksis,
            "ksi_names": ksi_names,
            "applicability": applicability,
            "systems": systems,
            "system_id": system_id,
            "readiness": readiness,
            "states": states,
            "assessor": assessor,
            "profile": profile,
            "dependencies": dependencies,
            "dep_marketplace": dep_marketplace,
            "requirements": requirements,
            # The seed endpoint needs an unscoped principal; a tenant user's
            # click was a silent 403, so they get the CLI command instead.
            "can_seed": getattr(getattr(request.state, "principal", None), "is_global", True),
            "exceptions": exceptions,
        },
    )


@router.post("/fedramp20x/{system_id}/profile")
async def fedramp20x_save_profile(
    request: Request,
    system_id: int,
    *,
    service_name: str = Form(""),
    deployment_model: str = Form(""),
    cloud_environment: str = Form(""),
    boundary_description: str = Form(""),
    cryptographic_boundary: str = Form(""),
    logging_boundary: str = Form(""),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    """Upsert the FedRAMP 20x Cloud Service Offering profile for a system."""
    from ...models import FedRAMP20xProfile  # noqa: PLC0415

    if not await _fedramp20x_system_visible(request, session, system_id):
        return RedirectResponse("/fedramp20x", status_code=303)
    profile = (
        await session.execute(
            select(FedRAMP20xProfile).where(FedRAMP20xProfile.system_id == system_id)
        )
    ).scalar_one_or_none()
    created = profile is None
    if profile is None:
        profile = FedRAMP20xProfile(system_id=system_id)
        session.add(profile)
    values = {
        "service_name": service_name.strip() or None,
        "deployment_model": deployment_model.strip() or None,
        "cloud_environment": cloud_environment.strip() or None,
        "boundary_description": boundary_description.strip() or None,
        "cryptographic_boundary": cryptographic_boundary.strip() or None,
        "logging_boundary": logging_boundary.strip() or None,
    }
    changed = created or any(getattr(profile, k) != v for k, v in values.items())
    for k, v in values.items():
        setattr(profile, k, v)
    if changed:  # a re-save of the same form is not a change (ruling R26)
        await session.flush()
        await bus.emit(
            session,
            verb="updated",
            entity_type="fedramp20x_profile",
            entity_id=system_id,
            summary=f"20x CSO profile updated for system {system_id}",
            org_id=await bus.system_org(session, system_id),
            actor=_actor_email(request),
        )
    await session.commit()
    return RedirectResponse(f"/fedramp20x?system_id={system_id}", status_code=303)


@router.post("/fedramp20x/{system_id}/dependencies")
async def fedramp20x_add_dependency(
    request: Request,
    system_id: int,
    *,
    name: str = Form(...),
    provider: str = Form(""),
    service_type: str = Form(""),
    fedramp_status: str = Form("unknown"),
    dependency_risk: str = Form(""),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    """Add a FedRAMP-authorized (or not) dependency to a system."""
    from ...models import FedRAMPDependency  # noqa: PLC0415

    if name.strip() and await _fedramp20x_system_visible(request, session, system_id):
        dep = FedRAMPDependency(
            system_id=system_id,
            name=name.strip(),
            provider=provider.strip() or None,
            service_type=service_type.strip() or None,
            fedramp_status=fedramp_status.strip() or "unknown",
            dependency_risk=dependency_risk.strip() or None,
        )
        session.add(dep)
        await session.flush()
        await bus.emit(
            session,
            verb="created",
            entity_type="fedramp_dependency",
            entity_id=dep.id,
            summary=f"Dependency '{dep.name}' ({dep.fedramp_status})",
            org_id=await bus.system_org(session, system_id),
            actor=_actor_email(request),
            payload={"system_id": system_id},
        )
        await session.commit()
    return RedirectResponse(f"/fedramp20x?system_id={system_id}", status_code=303)


@router.post("/fedramp20x/{system_id}/dependencies/{dependency_id}/marketplace")
async def fedramp20x_link_marketplace(
    request: Request,
    system_id: int,
    dependency_id: int,
    *,
    marketplace_id: str = Form(""),
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    """Link (or, with an empty id, unlink) a dependency -- the API's own path."""
    from ...fedramp20x import marketplace  # noqa: PLC0415
    from ...models import FedRAMPDependency  # noqa: PLC0415

    principal = getattr(request.state, "principal", None)
    if await _fedramp20x_system_visible(request, session, system_id):
        dep = await session.get(FedRAMPDependency, dependency_id)
        if dep is not None and dep.system_id == system_id:
            try:
                await marketplace.link(
                    session,
                    dep,
                    marketplace_id,
                    actor=getattr(principal, "email", None),
                    org_id=getattr(principal, "org_id", None),
                )
            except LookupError:
                # Refused, not stored; the page shows the dependency unchanged.
                pass
            else:
                await session.commit()
    return RedirectResponse(f"/fedramp20x?system_id={system_id}", status_code=303)


@router.post("/fedramp20x/{system_id}/assessor-review")
async def fedramp20x_record_review(
    request: Request,
    system_id: int,
    *,
    ksi_id: int = Form(...),
    status: str = Form(...),
    assessor: str = Form(""),
    notes: str = Form(""),
    session: AsyncSession = Depends(get_session),
    # The same gate as ``POST /api/fedramp/20x/assessor-reviews``. Without it
    # any signed-in user -- a viewer -- could record an "accepted" 3PAO review
    # through the form that the API refuses them.
    principal: Principal = Depends(require_role("admin", "assessor")),
) -> RedirectResponse:
    """Record an assessor review for one KSI -- the same path as the API."""
    from ...fedramp20x import ASSESSOR_STATUSES, records  # noqa: PLC0415

    if (
        status in ASSESSOR_STATUSES
        and await _fedramp20x_system_visible(request, session, system_id)
        and await _ksi_is_current(session, ksi_id)
    ):
        await records.record_review(
            session,
            principal=principal,
            fields={
                "system_id": system_id,
                "ksi_id": ksi_id,
                "assessor": assessor.strip() or None,
                "status": status,
                "notes": notes.strip() or None,
            },
        )
        await session.commit()
    return RedirectResponse(f"/fedramp20x?system_id={system_id}", status_code=303)


@router.post("/fedramp20x/{system_id}/exception")
async def fedramp20x_add_exception(
    request: Request,
    system_id: int,
    *,
    ksi_id: int = Form(...),
    rationale: str = Form(...),
    status: str = Form("open"),
    session: AsyncSession = Depends(get_session),
    # The same gate as ``POST /api/fedramp/20x/exceptions``.
    principal: Principal = Depends(require_role("admin")),
) -> RedirectResponse:
    """Record a KSI exception / deviation for a system -- the same path as the API."""
    from ...fedramp20x import records  # noqa: PLC0415

    if (
        rationale.strip()
        and status in ("open", "accepted", "closed")
        and await _fedramp20x_system_visible(request, session, system_id)
        and await _ksi_is_current(session, ksi_id)
    ):
        await records.record_exception(
            session,
            principal=principal,
            system_id=system_id,
            ksi_id=ksi_id,
            rationale=rationale.strip(),
            status=status,
        )
        await session.commit()
    return RedirectResponse(f"/fedramp20x?system_id={system_id}", status_code=303)


async def _ksi_is_current(session: AsyncSession, ksi_id: int) -> bool:
    """A form write may only target a KSI FedRAMP's current rules define."""
    from ...fedramp20x.catalog import current_ksi_ids  # noqa: PLC0415
    from ...models import KSI  # noqa: PLC0415

    stmt = current_ksi_ids().where(KSI.id == ksi_id)
    return (await session.execute(stmt)).first() is not None


async def _fedramp20x_system_visible(
    request: Request, session: AsyncSession, system_id: int
) -> bool:
    """True if the system exists and is in the caller's org (or caller is unscoped)."""
    org = _principal_org(request)
    stmt = select(System.id).where(System.id == system_id)
    if org is not None:
        stmt = stmt.where(System.organization_id == org)
    return (await session.execute(stmt)).scalar_one_or_none() is not None


@router.get("/admin/reliability", response_class=HTMLResponse)
async def reliability_page(
    request: Request,
    session: AsyncSession = Depends(get_session),
    _admin: Principal = Depends(require_role("admin")),
) -> HTMLResponse:
    from ...events import retention  # noqa: PLC0415
    from ...reliability import run_checks, summarize  # noqa: PLC0415

    summary = summarize(await run_checks(session))
    org = _principal_org(request)
    failed_consumers = await retention.failed_counts(session, org_id=org)
    return templates.TemplateResponse(
        request,
        "reliability.html",
        {
            "active": "reliability",
            "asset_v": _asset_version(),
            "summary": summary,
            "failed_consumers": failed_consumers,
        },
    )


@router.post("/admin/reliability/outbox/{consumer}/requeue")
async def reliability_outbox_requeue(
    consumer: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require_role("admin")),
) -> RedirectResponse:
    """Put a consumer's dead-lettered jobs back on the queue.

    A tenant admin requeues only their own organization's jobs (the explicit
    filter is the guard; RLS is the backstop). An unscoped platform admin
    requeues every organization's. The prior error is kept in ``result`` so the
    history of why the job died is not lost, and the action is audited.
    """
    from ...events import retention  # noqa: PLC0415

    org = _principal_org(request)
    requeued = await retention.requeue_failed(session, consumer=consumer, org_id=org)
    await record_event(
        session,
        actor=principal.email,
        action="outbox.requeue",
        entity_type="outbox_consumer",
        entity_id=consumer,
        diff={"requeued": requeued},
        organization_id=org,
    )
    await session.commit()
    return RedirectResponse("/admin/reliability", status_code=303)
