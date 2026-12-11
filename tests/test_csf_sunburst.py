"""CSF 2.0 posture sunburst: Function -> Category -> Outcome, shaded by status.

The ring rules mirror the leverage chart's honesty rules: the outcomes are the
catalog's live ones (withdrawn CSF 1.1 ids and their emptied categories are not
drawn), catalog rows fold into controls, and a system with no implementation
records gets a statement, not a 0% figure.
"""

from __future__ import annotations

import math
import re

import pytest

from ccf.analytics.csf_sunburst import (
    build_posture,
    control_statuses,
    layout_sunburst,
    outcome_state,
)

# --------------------------------------------------------------- outcome state


def test_an_implemented_control_beats_a_partial_one() -> None:
    statuses = {"AC-2": "implemented", "IA-2": "partial"}
    assert outcome_state({"AC-2", "IA-2"}, statuses) == "implemented"


def test_inherited_counts_as_implemented() -> None:
    assert outcome_state({"AC-2"}, {"AC-2": "inherited"}) == "implemented"


def test_only_partial_controls_make_the_outcome_partial() -> None:
    assert outcome_state({"AC-2", "IA-2"}, {"IA-2": "partial", "AC-2": "planned"}) == "partial"


def test_mapped_but_unaddressed_is_not_addressed() -> None:
    # Planned, not applicable, or no record at all: none of them covers the outcome.
    statuses = {"AC-2": "planned", "IA-2": "not_applicable"}
    assert outcome_state({"AC-2", "IA-2", "SC-7"}, statuses) == "not_addressed"


def test_an_outcome_with_no_mapped_control_is_no_mapping() -> None:
    assert outcome_state(set(), {"AC-2": "implemented"}) == "no_mapping"
    assert outcome_state(set(), None) == "no_mapping"


def test_without_a_system_the_only_states_are_mapped_and_no_mapping() -> None:
    assert outcome_state({"AC-2"}, None) == "mapped"


def test_control_statuses_fold_rows_and_keep_the_best() -> None:
    rows = [
        ("AC-02", "planned"),
        ("AC-02a.[01]", "implemented"),  # objective row of AC-2: folds in
        ("IA-02", "partial"),
        ("IA-02", "not_implemented"),
        ("SC-07", "planned"),
    ]
    assert control_statuses(rows) == {"AC-2": "implemented", "IA-2": "partial", "SC-7": "planned"}


# --------------------------------------------------------------- tree


def test_the_tree_is_the_live_catalog_in_nist_order() -> None:
    p = build_posture({})
    assert [f["id"] for f in p["functions"]] == ["GV", "ID", "PR", "DE", "RS", "RC"]
    assert p["total"] == 106
    cats = [c["id"] for f in p["functions"] for c in f["categories"]]
    # Categories that only held withdrawn CSF 1.1 ids are gone, not drawn empty.
    assert "PR.AC" not in cats and "ID.BE" not in cats
    assert len(cats) == 22
    cat_nodes = [c for f in p["functions"] for c in f["categories"]]
    assert all(c["total"] == len(c["outcomes"]) > 0 for c in cat_nodes)


def test_counts_roll_up_from_outcomes() -> None:
    mapping = {"AC-2": {"PR.AA-01", "PR.AA-02"}, "IA-2": {"PR.AA-03"}}
    p = build_posture(mapping, statuses={"AC-2": "implemented", "IA-2": "partial"})
    pr = next(f for f in p["functions"] if f["id"] == "PR")
    aa = next(c for c in pr["categories"] if c["id"] == "PR.AA")
    assert aa["counts"]["implemented"] == 2
    assert aa["counts"]["partial"] == 1
    assert aa["counts"]["no_mapping"] == aa["total"] - 3
    assert p["counts"]["implemented"] == 2
    assert sum(p["counts"].values()) == 106
    assert p["mapped"] == 3


def test_outcomes_carry_their_mapped_controls_sorted() -> None:
    p = build_posture({"IA-2": {"PR.AA-01"}, "AC-2": {"PR.AA-01"}})
    out = next(
        o
        for f in p["functions"]
        for c in f["categories"]
        for o in c["outcomes"]
        if o["id"] == "PR.AA-01"
    )
    assert out["controls"] == ["AC-2", "IA-2"]
    assert out["state"] == "mapped"


def test_function_filter_keeps_one_function() -> None:
    p = build_posture({}, function="PR")
    assert [f["id"] for f in p["functions"]] == ["PR"]
    assert p["total"] == 22
    assert p["function_name"] == "Protect"


def test_unknown_function_is_refused() -> None:
    with pytest.raises(ValueError):
        build_posture({}, function="XX")


# --------------------------------------------------------------- layout

_ARC = re.compile(r"A\s*[\d.]+")


def _span(w: dict) -> float:
    return w["end"] - w["start"]


def test_every_outcome_gets_an_equal_slice_and_rings_close() -> None:
    wedges = layout_sunburst(build_posture({}))
    outer = [w for w in wedges if w["ring"] == "outcome"]
    assert len(outer) == 106
    assert math.isclose(sum(_span(w) for w in outer), 360, abs_tol=1e-6)
    assert all(math.isclose(_span(w), 360 / 106, abs_tol=1e-6) for w in outer)
    for ring in ("function", "category"):
        assert math.isclose(sum(_span(w) for w in wedges if w["ring"] == ring), 360, abs_tol=1e-6)


def test_a_category_spans_exactly_its_outcomes() -> None:
    wedges = layout_sunburst(build_posture({}))
    aa = next(w for w in wedges if w["id"] == "PR.AA")
    kids = [w for w in wedges if w["ring"] == "outcome" and w["id"].startswith("PR.AA-")]
    assert math.isclose(aa["start"], min(k["start"] for k in kids), abs_tol=1e-6)
    assert math.isclose(aa["end"], max(k["end"] for k in kids), abs_tol=1e-6)


def test_a_full_circle_wedge_is_drawn_as_two_arcs_not_a_degenerate_one() -> None:
    # One Function fills the whole ring; an SVG arc from a point to itself draws nothing.
    wedges = layout_sunburst(build_posture({}, function="DE"))
    de = next(w for w in wedges if w["ring"] == "function")
    assert math.isclose(_span(de), 360, abs_tol=1e-6)
    assert len(_ARC.findall(de["d"])) >= 4


def test_wedges_carry_state_and_a_tooltip() -> None:
    p = build_posture({"AC-2": {"PR.AA-01"}}, statuses={"AC-2": "implemented"})
    w = next(w for w in layout_sunburst(p) if w["id"] == "PR.AA-01")
    assert w["state"] == "implemented"
    assert w["tip"].startswith("PR.AA-01 · Implemented or inherited")
    assert "AC-2" in w["tip"]
    assert w["d"].startswith("M")


# --------------------------------------------------------------- DB, API, page

from ccf.analytics.csf_leverage import SUBCATEGORY_COLUMN  # noqa: E402
from tests.test_csf_leverage import (  # noqa: E402
    _Api,
    _seed_mapping,
    _two_orgs_with_a_system_each,
)

pytestmark_db = pytest.mark.usefixtures("fresh_engine")


async def _record(system_id: int, identifier: str, status: str) -> None:
    from sqlalchemy import select  # noqa: PLC0415

    from ccf.db import session_scope  # noqa: PLC0415
    from ccf.models import Control, ControlImplementation  # noqa: PLC0415

    async with session_scope() as s:
        control = (
            await s.execute(select(Control).where(Control.identifier == identifier))
        ).scalar_one()
        s.add(ControlImplementation(system_id=system_id, control_id=control.id, status=status))


@pytestmark_db
async def test_system_statuses_fold_rows_from_the_database() -> None:
    from ccf.analytics.csf_sunburst import system_statuses  # noqa: PLC0415
    from ccf.db import session_scope  # noqa: PLC0415

    await _seed_mapping(
        [("QX-04", SUBCATEGORY_COLUMN, "PR.DS-01"), ("QX-04a.[01]", SUBCATEGORY_COLUMN, "")]
    )
    _, my_sys, _ = await _two_orgs_with_a_system_each()
    await _record(my_sys, "QX-04", "planned")
    await _record(my_sys, "QX-04a.[01]", "implemented")
    async with session_scope() as s:
        assert (await system_statuses(s, my_sys))["QX-4"] == "implemented"


@pytestmark_db
async def test_posture_api_scopes_the_system_and_refuses_a_bad_function() -> None:
    org_id, my_sys, their_sys = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        own = await c.get(f"/api/mappings/csf-posture?function=PR&system_id={my_sys}")
        other = await c.get(f"/api/mappings/csf-posture?system_id={their_sys}")
        bad = await c.get("/api/mappings/csf-posture?function=XX")
    assert own.status_code == 200, own.text
    assert own.json()["total"] == 22
    assert other.status_code == 404
    assert bad.status_code == 422


@pytestmark_db
async def test_page_draws_the_sunburst_shaded_by_the_systems_records() -> None:
    await _seed_mapping([("QX-05", SUBCATEGORY_COLUMN, "PR.PS-05")])
    org_id, my_sys, _ = await _two_orgs_with_a_system_each()
    await _record(my_sys, "QX-05", "implemented")
    async with _Api(org_id).client() as c:
        r = await c.get(f"/coverage/csf?function=PR&system_id={my_sys}")
    assert r.status_code == 200, r.text
    body = r.text
    assert 'id="csf-sunburst"' in body
    assert 'data-tip="PR.PS-05 · Implemented or inherited · mapped controls: QX-5' in body
    assert "1 of 22 outcomes addressed" in body
    assert "Not addressed" in body  # legend
    assert "not proof the CSF outcome is achieved" in body


@pytestmark_db
async def test_a_system_without_records_gets_a_statement_not_a_zero() -> None:
    await _seed_mapping([("QX-06", SUBCATEGORY_COLUMN, "PR.PS-06")])
    org_id, my_sys, _ = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        r = await c.get(f"/coverage/csf?function=PR&system_id={my_sys}")
    assert r.status_code == 200
    assert "has no implementation records yet" in r.text
    assert "outcomes addressed" not in r.text


@pytestmark_db
async def test_without_a_system_the_sunburst_shows_mapping_coverage() -> None:
    await _seed_mapping([("QX-07", SUBCATEGORY_COLUMN, "PR.PS-01")])
    org_id, _, _ = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        r = await c.get("/coverage/csf?function=PR")
    assert r.status_code == 200
    assert 'id="csf-sunburst"' in r.text
    assert "outcomes with a mapped control" in r.text
