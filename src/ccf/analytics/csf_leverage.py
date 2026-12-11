"""CSF 2.0 leverage: the fewest 800-53 controls that reach the most CSF outcomes.

"Bang for your buck" is a set-cover question. Ranking controls by raw reach
puts several controls that map to the same few subcategories at the top, and
the second of them adds nothing. So the ranking is greedy: each step is the
control that reaches the most subcategories nothing above it has reached yet,
and the list ends when no control adds anything.

Three honesty rules shape the output:

* The denominator is CSF 2.0's own outcomes, from NIST's published catalog
  (106 live subcategories; the 79 withdrawn CSF 1.1 ids are not outcomes). It
  is not "the subcategories something happens to map to", which would let the
  chart reach 100% while an outcome had no control at all. Those outcomes are
  listed as ``unmapped``.
* The unit is a **control**, not a catalog row. ``ccf.controls`` holds
  assessment objectives and ODP rows as well (HANDBOOK 4.1), so every row is
  folded with :func:`fold_to_control` before anything is counted.
* "Covered" means *at least one mapped control is addressed*. The mapping is
  NIST's informative reference, not evidence that a CSF outcome is achieved,
  and with a system the "addressed" set is the system's own implementation
  records, not test results. The payload says both.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..catalog.csf import extract_ids, load_csf_catalog
from ..models import Control, ControlImplementation, FrameworkMapping
from .framework_posture import ADDRESSED_STATUSES, fold_to_control

#: The workbook column holding each control's CSF 2.0 subcategory ids, one per line.
SUBCATEGORY_COLUMN = "NIST CSF 2.0 Subcategory"

CSF_FUNCTIONS: dict[str, str] = {
    "GV": "Govern",
    "ID": "Identify",
    "PR": "Protect",
    "DE": "Detect",
    "RS": "Respond",
    "RC": "Recover",
}

_CONTROL_KEY = re.compile(r"^([A-Z]{2,3})-(\d+)(?:\((\d+)\))?$")


def active_outcomes(function: str | None = None) -> set[str]:
    """CSF 2.0's live subcategories, optionally for one Function."""
    return {
        s.id
        for s in load_csf_catalog().subcategories.values()
        if not s.withdrawn and (function is None or s.function_id == function)
    }


def _control_order(control: str) -> tuple[str, int, int, str]:
    m = _CONTROL_KEY.match(control)
    if not m:
        return ("~", 0, 0, control)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0), control)


def rank_leverage(
    mapping: Mapping[str, Iterable[str]],
    *,
    function: str | None = None,
    outcomes: Iterable[str] | None = None,
    addressed: Iterable[str] = (),
    limit: int | None = None,
) -> dict[str, Any]:
    """Greedy cover of CSF subcategories by controls.

    ``mapping`` is control -> subcategory ids. ``outcomes`` is the set being
    covered (the catalog's, in production); ``None`` means whatever is mapped.
    ``addressed`` controls count as already covering their subcategories.
    """
    if function is not None and function not in CSF_FUNCTIONS:
        raise ValueError(f"unknown CSF function {function!r}")

    allowed = set(outcomes) if outcomes is not None else None

    def in_scope(subs: Iterable[str]) -> set[str]:
        return {
            s
            for s in subs
            if (function is None or s.startswith(f"{function}."))
            and (allowed is None or s in allowed)
        }

    reach = {control: in_scope(subs) for control, subs in mapping.items()}
    total_reach = {control: len(set(subs)) for control, subs in mapping.items()}
    mapped: set[str] = set().union(*reach.values()) if reach else set()
    universe = in_scope(allowed) if allowed is not None else mapped

    done = set(addressed)
    covered: set[str] = set().union(*(reach.get(c, set()) for c in done)) if done else set()
    already_covered = len(covered)
    # Addressed controls need no exclusion: their outcomes are already covered,
    # so they can never add anything and are never picked.
    candidates = {c for c, subs in reach.items() if subs}

    steps: list[dict[str, Any]] = []
    while candidates and (limit is None or len(steps) < limit):
        best = min(
            candidates,
            key=lambda c: (-len(reach[c] - covered), -total_reach[c], _control_order(c)),
        )
        adds = reach[best] - covered
        if not adds:
            break
        covered |= adds
        candidates.discard(best)
        steps.append(
            {
                "control": best,
                "subcategories": sorted(reach[best]),
                "new_subcategories": sorted(adds),
                "adds": len(adds),
                "cumulative_covered": len(covered),
                "cumulative_pct": round(100 * len(covered) / len(universe), 1),
            }
        )

    return {
        "function": function,
        "function_name": CSF_FUNCTIONS.get(function or ""),
        "subcategories_in_scope": len(universe),
        "already_covered": already_covered,
        "coverage_pct": round(100 * len(covered) / len(universe), 1) if universe else None,
        "unmapped": sorted(universe - mapped),
        #: Outcomes any mapped control reaches. Zero means there is no data to
        #: rank, which the page must say rather than draw a 0% chart.
        "mapped_in_scope": len(mapped & universe),
        "steps": steps,
    }


async def csf_mapping(session: AsyncSession) -> dict[str, set[str]]:
    """Control -> live CSF 2.0 subcategories, with catalog rows folded into controls.

    Ids the catalog does not know, or knows as withdrawn, are dropped: they are
    not CSF 2.0 outcomes and must not be counted as reaching one.
    """
    live = active_outcomes()
    out: dict[str, set[str]] = {}
    rows = await session.execute(
        select(Control.identifier, FrameworkMapping.value)
        .join(Control, Control.id == FrameworkMapping.control_id)
        .where(FrameworkMapping.column_key == SUBCATEGORY_COLUMN)
    )
    for identifier, value in rows.all():
        control = fold_to_control(identifier)
        subs = set(extract_ids(value)) & live
        if control and subs:
            out.setdefault(control, set()).update(subs)
    return out


async def addressed_controls(session: AsyncSession, system_id: int) -> set[str]:
    """Controls the system's implementation records call implemented, partial or inherited."""
    rows = await session.execute(
        select(Control.identifier, ControlImplementation.status)
        .join(Control, Control.id == ControlImplementation.control_id)
        .where(ControlImplementation.system_id == system_id)
    )
    return {
        folded
        for identifier, status in rows.all()
        if status in ADDRESSED_STATUSES and (folded := fold_to_control(identifier))
    }


async def csf_leverage(
    session: AsyncSession,
    *,
    function: str | None,
    system_id: int | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """The ranking for the API. The caller must already have scoped ``system_id``."""
    mapping = await csf_mapping(session)
    addressed = await addressed_controls(session, system_id) if system_id is not None else set()
    result = rank_leverage(
        mapping,
        function=function,
        outcomes=active_outcomes(function),
        addressed=addressed,
        limit=limit,
    )
    result["system_id"] = system_id
    result["mapped_controls"] = len(mapping)
    result["note"] = (
        "Covered means at least one mapped 800-53 control is addressed. The mapping is "
        "NIST's informative reference, not proof the CSF outcome is achieved."
        + (
            " Addressed is the system's own implementation records (implemented, partial "
            "or inherited), not test results."
            if system_id is not None
            else ""
        )
    )
    return result
