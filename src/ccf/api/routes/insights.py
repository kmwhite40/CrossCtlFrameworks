"""GRC insights API — data quality, unified controls, executive rollup, export."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from ...analytics import csf_leverage as leverage
from ...analytics import csf_sunburst as sunburst
from ...analytics.csf_leverage import CSF_FUNCTIONS
from ...auth import Principal
from ...governance import exporter, insights
from ..auth_deps import get_principal
from ..deps import get_session
from .systems import require_system_in_scope

router = APIRouter(prefix="/api", tags=["insights"])


@router.get("/admin/data-quality")
async def data_quality(
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """GRC data-completeness checks (systems, evidence, POA&M, risk, vendor, policy)."""
    return await insights.data_quality(session, org_id=principal.org_id)


@router.get("/mappings/unified")
async def unified(
    limit: int = Query(25, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """Implement-once, satisfy-many: controls ranked by cross-framework coverage."""
    return await insights.unified_controls(session, limit=limit)


@router.get("/mappings/csf-leverage")
async def csf_leverage(
    function: str | None = Query(None, description="CSF 2.0 function: GV|ID|PR|DE|RS|RC"),
    system_id: int | None = Query(None),
    limit: int = Query(15, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """Fewest controls reaching the most CSF 2.0 subcategories (greedy set cover).

    With ``system_id``, controls the system already addresses count as covered,
    so the list is what to do next.
    """
    if function is not None and function not in CSF_FUNCTIONS:
        raise HTTPException(422, f"function must be one of {', '.join(CSF_FUNCTIONS)}")
    if system_id is not None:
        await require_system_in_scope(session, system_id, principal)
    return await leverage.csf_leverage(
        session, function=function, system_id=system_id, limit=limit
    )


@router.get("/mappings/csf-posture")
async def csf_posture(
    function: str | None = Query(None, description="CSF 2.0 function: GV|ID|PR|DE|RS|RC"),
    system_id: int | None = Query(None),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """CSF 2.0 outcomes as a Function -> Category -> Outcome tree, each with a state.

    With ``system_id``, an outcome's state is the best implementation status
    among its mapped controls; without it, whether any control maps to it.
    """
    if function is not None and function not in CSF_FUNCTIONS:
        raise HTTPException(422, f"function must be one of {', '.join(CSF_FUNCTIONS)}")
    if system_id is not None:
        await require_system_in_scope(session, system_id, principal)
    return await sunburst.csf_posture(session, function=function, system_id=system_id)


@router.get("/reports/executive")
async def executive(
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """Consolidated executive rollup (posture, risk bands, POA&M aging, data quality)."""
    return await insights.executive(session, org_id=principal.org_id)


@router.get("/export/{dataset}", response_model=None)
async def export_dataset(
    dataset: str,
    fmt: str = Query("csv"),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> Response:
    """Export a register (poams|risks|vendors|policies) as csv|json|md."""
    try:
        content, media, filename = await exporter.export(
            session, dataset=dataset, fmt=fmt, org_id=principal.org_id
        )
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _infer_fmt(filename: str | None, explicit: str | None) -> str:
    if explicit:
        return explicit.lower()
    name = (filename or "").lower()
    if name.endswith(".json"):
        return "json"
    return "csv"


@router.post("/import/{dataset}")
async def import_dataset(
    dataset: str,
    file: UploadFile = File(...),
    fmt: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict[str, Any]:
    """Import a register (poams|risks|vendors|policies) from csv|json.

    Round-trips with ``GET /api/export/{dataset}``: rows with a known ``id`` are
    updated, others created. Returns ``{created, updated, skipped, errors}``.
    """
    content = await file.read()
    try:
        summary = await exporter.import_rows(
            session,
            dataset=dataset,
            content=content,
            fmt=_infer_fmt(file.filename, fmt),
            org_id=principal.org_id,
        )
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    # The request session rolls back what is not committed: without this the
    # response reported rows created that the register never received.
    await session.commit()
    return {"dataset": dataset, **summary}
