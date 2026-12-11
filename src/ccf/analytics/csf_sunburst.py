"""CSF 2.0 posture sunburst: Function -> Category -> Outcome, each outcome shaded.

One picture of where a system stands against all 106 CSF 2.0 outcomes. The
rings are the catalog's own hierarchy; only the outer ring carries status, so
the inner rings are navigation, not a second encoding.

The rules are the leverage chart's (:mod:`ccf.analytics.csf_leverage`):

* The outcomes are NIST's live subcategories. Categories that held only
  withdrawn CSF 1.1 ids (PR.AC, ID.BE, ...) are not drawn at all, rather than
  as empty wedges.
* Controls are folded from catalog rows before anything is counted.
* An outcome's state is the best status among its *mapped* controls. The
  mapping is NIST's informative reference and the status is the system's own
  implementation record, so "implemented" here is a claim about records, not a
  test result. The payload says so.

Geometry is computed here, not in the template: Jinja has no trigonometry, and
a vendored chart library for three fixed rings would be weight without benefit.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..catalog.csf import load_csf_catalog
from ..models import Control, ControlImplementation
from .csf_leverage import CSF_FUNCTIONS, csf_mapping
from .framework_posture import fold_to_control

#: Outcome states with a system, darkest (most done) first.
SYSTEM_STATES: tuple[str, ...] = ("implemented", "partial", "not_addressed", "no_mapping")
#: Outcome states for the catalog alone.
CATALOG_STATES: tuple[str, ...] = ("mapped", "no_mapping")

STATE_LABELS: dict[str, str] = {
    "implemented": "Implemented or inherited",
    "partial": "Partial",
    "not_addressed": "Not addressed",
    "no_mapping": "No mapped control",
    "mapped": "Has a mapped control",
}

_RANK = {"implemented": 3, "inherited": 3, "partial": 2}


def control_statuses(rows: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Folded control -> its best implementation status across catalog rows."""
    out: dict[str, str] = {}
    for identifier, status in rows:
        control = fold_to_control(identifier)
        if not control:
            continue
        current = out.get(control)
        if current is None or _RANK.get(status, 0) > _RANK.get(current, 0):
            out[control] = status
    return out


def outcome_state(controls: set[str], statuses: Mapping[str, str] | None) -> str:
    """The state of one outcome given its mapped controls.

    ``statuses`` is ``None`` for the catalog view (no system chosen).
    """
    if not controls:
        return "no_mapping"
    if statuses is None:
        return "mapped"
    best = max((_RANK.get(statuses.get(c, ""), 0) for c in controls), default=0)
    return {3: "implemented", 2: "partial"}.get(best, "not_addressed")


def build_posture(
    mapping: Mapping[str, Iterable[str]],
    *,
    function: str | None = None,
    statuses: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The live CSF 2.0 tree with each outcome's state and counts rolled up."""
    if function is not None and function not in CSF_FUNCTIONS:
        raise ValueError(f"unknown CSF function {function!r}")

    by_outcome: dict[str, set[str]] = {}
    for control, subs in mapping.items():
        for s in subs:
            by_outcome.setdefault(s, set()).add(control)

    states = SYSTEM_STATES if statuses is not None else CATALOG_STATES
    catalog = load_csf_catalog()
    functions: dict[str, dict[str, Any]] = {}
    for sub in catalog.subcategories.values():  # catalog order is NIST's order
        if sub.withdrawn or (function is not None and sub.function_id != function):
            continue
        f = functions.setdefault(
            sub.function_id,
            {
                "id": sub.function_id,
                "name": CSF_FUNCTIONS.get(sub.function_id, sub.function_title.title()),
                "categories": {},
            },
        )
        c = f["categories"].setdefault(
            sub.category_id,
            {"id": sub.category_id, "name": sub.category_title, "outcomes": []},
        )
        controls = by_outcome.get(sub.id, set())
        c["outcomes"].append(
            {
                "id": sub.id,
                "statement": sub.statement or sub.title,
                "controls": sorted(controls),
                "state": outcome_state(controls, statuses),
            }
        )

    def counts(outcomes: list[dict[str, Any]]) -> dict[str, int]:
        tally = dict.fromkeys(states, 0)
        for o in outcomes:
            tally[o["state"]] += 1
        return tally

    out_functions = []
    every: list[dict[str, Any]] = []
    for f in functions.values():
        cats = []
        f_outcomes: list[dict[str, Any]] = []
        for c in f["categories"].values():
            cats.append({**c, "total": len(c["outcomes"]), "counts": counts(c["outcomes"])})
            f_outcomes.extend(c["outcomes"])
        out_functions.append(
            {
                "id": f["id"],
                "name": f["name"],
                "total": len(f_outcomes),
                "counts": counts(f_outcomes),
                "categories": cats,
            }
        )
        every.extend(f_outcomes)

    return {
        "function": function,
        "function_name": CSF_FUNCTIONS.get(function or ""),
        "states": list(states),
        "total": len(every),
        "mapped": sum(1 for o in every if o["controls"]),
        "counts": counts(every),
        "functions": out_functions,
    }


# --------------------------------------------------------------- geometry

#: Ring radii in viewBox units: (inner, outer).
RINGS: dict[str, tuple[float, float]] = {
    "function": (62.0, 104.0),
    "category": (106.0, 152.0),
    "outcome": (154.0, 200.0),
}
SIZE = 420.0
CENTER = SIZE / 2


def _point(r: float, deg: float) -> tuple[float, float]:
    # 0 degrees is twelve o'clock, increasing clockwise.
    rad = math.radians(deg - 90)
    return CENTER + r * math.cos(rad), CENTER + r * math.sin(rad)


def _sector(r0: float, r1: float, a0: float, a1: float) -> str:
    large = 1 if a1 - a0 > 180 else 0
    (x0, y0), (x1, y1) = _point(r1, a0), _point(r1, a1)
    (x2, y2), (x3, y3) = _point(r0, a1), _point(r0, a0)
    return (
        f"M{x0:.2f} {y0:.2f}A{r1} {r1} 0 {large} 1 {x1:.2f} {y1:.2f}"
        f"L{x2:.2f} {y2:.2f}A{r0} {r0} 0 {large} 0 {x3:.2f} {y3:.2f}Z"
    )


def _annular(r0: float, r1: float, a0: float, a1: float) -> str:
    # An SVG arc whose end is its start draws nothing, so a full ring is two halves.
    if a1 - a0 >= 360 - 1e-9:
        mid = a0 + 180
        return _sector(r0, r1, a0, mid) + _sector(r0, r1, mid, a1)
    return _sector(r0, r1, a0, a1)


def _label_at(ring: str, a0: float, a1: float) -> tuple[float, float]:
    r0, r1 = RINGS[ring]
    return _point((r0 + r1) / 2, (a0 + a1) / 2)


def _count_phrase(counts: Mapping[str, int], total: int, system: bool) -> str:
    if system:
        done = counts.get("implemented", 0) + counts.get("partial", 0)
        return f"{done} of {total} outcomes addressed"
    return f"{counts.get('mapped', 0)} of {total} outcomes with a mapped control"


def layout_sunburst(posture: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One wedge per function, category and outcome, with path, state and tooltip."""
    total = posture["total"]
    if not total:
        return []
    system = "implemented" in posture["states"]
    step = 360 / total
    wedges: list[dict[str, Any]] = []
    angle = 0.0
    for f in posture["functions"]:
        f0 = angle
        for c in f["categories"]:
            c0 = angle
            for o in c["outcomes"]:
                a0, a1 = angle, angle + step
                via = ", ".join(o["controls"]) if o["controls"] else "none"
                wedges.append(
                    {
                        "ring": "outcome",
                        "id": o["id"],
                        "state": o["state"],
                        "start": a0,
                        "end": a1,
                        "d": _annular(*RINGS["outcome"], a0, a1),
                        "tip": f"{o['id']} · {STATE_LABELS[o['state']]} · mapped controls: {via}"
                        f" · {o['statement'][:140]}",
                    }
                )
                angle = a1
            wedges.append(
                {
                    "ring": "category",
                    "id": c["id"],
                    "label": c["id"].split(".", 1)[1],
                    "start": c0,
                    "end": angle,
                    "d": _annular(*RINGS["category"], c0, angle),
                    "xy": _label_at("category", c0, angle),
                    "tip": f"{c['id']} · {c['name']} · "
                    + _count_phrase(c["counts"], c["total"], system),
                }
            )
        wedges.append(
            {
                "ring": "function",
                "id": f["id"],
                "label": f["id"],
                "start": f0,
                "end": angle,
                "d": _annular(*RINGS["function"], f0, angle),
                "xy": _label_at("function", f0, angle)
                if angle - f0 < 360 - 1e-9
                else _point(sum(RINGS["function"]) / 2, 0),
                "tip": f"{f['name']} · " + _count_phrase(f["counts"], f["total"], system),
            }
        )
    # Built leaf-first; emitted ring by ring so the document reads Function,
    # Category, Outcome, each in clockwise order.
    order = {"function": 0, "category": 1, "outcome": 2}
    wedges.sort(key=lambda w: (order[w["ring"]], w["start"]))
    return wedges


# --------------------------------------------------------------- loading


async def system_statuses(session: AsyncSession, system_id: int) -> dict[str, str]:
    rows = await session.execute(
        select(Control.identifier, ControlImplementation.status)
        .join(Control, Control.id == ControlImplementation.control_id)
        .where(ControlImplementation.system_id == system_id)
    )
    return control_statuses((i, s) for i, s in rows.all())


async def implementation_record_count(session: AsyncSession, system_id: int) -> int:
    return int(
        await session.scalar(
            select(func.count())
            .select_from(ControlImplementation)
            .where(ControlImplementation.system_id == system_id)
        )
        or 0
    )


async def csf_posture(
    session: AsyncSession, *, function: str | None, system_id: int | None = None
) -> dict[str, Any]:
    """The posture tree for the API and page. The caller must already have scoped ``system_id``."""
    mapping = await csf_mapping(session)
    records = (
        await implementation_record_count(session, system_id) if system_id is not None else None
    )
    # No records at all is not "nothing is addressed": shading every outcome
    # grey would read as a finding. Show the catalog view and say why.
    statuses = (
        await system_statuses(session, system_id) if records and system_id is not None else None
    )
    result = build_posture(mapping, function=function, statuses=statuses)
    result["system_id"] = system_id
    result["implementation_records"] = records
    result["note"] = (
        "Each outcome takes the best status among its mapped 800-53 controls. The mapping "
        "is NIST's informative reference, not proof the CSF outcome is achieved."
        + (
            " Status is the system's own implementation records, not test results."
            if statuses is not None
            else ""
        )
    )
    return result
