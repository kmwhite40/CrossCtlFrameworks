"""CSF 2.0 leverage: the fewest controls that reach the most CSF outcomes.

"Bang for your buck" is a set-cover question, not a popularity contest. A
ranking by raw reach puts five controls that all map to the same three
subcategories at the top and calls that progress; the second one adds nothing.
So each step is ranked by the subcategories it adds that nothing above it
already reached, and the list stops when no control adds anything.

With a system, the controls its implementation records already address count
as covered before ranking starts, which turns the chart into "what next".
"""

from __future__ import annotations

import itertools

import pytest
from httpx import ASGITransport, AsyncClient

from ccf.analytics.csf_leverage import (
    SUBCATEGORY_COLUMN,
    active_outcomes,
    csf_mapping,
    rank_leverage,
)

# ---------------------------------------------------------------- ranking

MAPPING = {
    "AC-2": {"PR.AA-01", "PR.AA-05", "DE.CM-03"},
    "IA-2": {"PR.AA-01", "PR.AA-03"},
    "AC-3": {"PR.AA-05"},
    "SI-4": {"DE.CM-01", "DE.CM-03", "DE.CM-09"},
}


def test_first_pick_is_the_control_reaching_the_most_outcomes() -> None:
    result = rank_leverage(MAPPING)
    assert result["steps"][0]["control"] in {"AC-2", "SI-4"}
    assert result["steps"][0]["adds"] == 3


def test_later_picks_are_credited_only_for_outcomes_not_already_reached() -> None:
    result = rank_leverage(MAPPING, function="PR")
    # PR universe: AA-01, AA-03, AA-05. AC-2 reaches AA-01 + AA-05;
    # IA-2 then adds only AA-03, and AC-3 adds nothing so it is not listed.
    assert [(s["control"], s["adds"]) for s in result["steps"]] == [("AC-2", 2), ("IA-2", 1)]
    assert result["subcategories_in_scope"] == 3
    assert [s["cumulative_pct"] for s in result["steps"]] == [66.7, 100.0]


def test_a_wide_but_redundant_control_loses_to_a_narrow_new_one() -> None:
    # Y reaches two outcomes but X already reached both; Z reaches one nobody has.
    # Ranked by raw reach, Y would come second and Z would never appear.
    mapping = {
        "AC-1": {"PR.AA-01", "PR.AA-02", "PR.AA-03"},
        "AC-2": {"PR.AA-01", "PR.AA-02"},
        "AC-3": {"PR.AA-04"},
    }
    steps = rank_leverage(mapping)["steps"]
    assert [s["control"] for s in steps] == ["AC-1", "AC-3"]
    assert steps[-1]["cumulative_pct"] == 100.0


def test_function_filter_limits_outcomes_to_that_function() -> None:
    result = rank_leverage(MAPPING, function="DE")
    assert result["subcategories_in_scope"] == 3
    assert result["steps"][0]["control"] == "SI-4"
    assert result["steps"][0]["subcategories"] == ["DE.CM-01", "DE.CM-03", "DE.CM-09"]


def test_addressed_controls_are_counted_as_covered_and_not_ranked() -> None:
    result = rank_leverage(MAPPING, function="PR", addressed={"AC-2"})
    assert result["already_covered"] == 2
    assert [s["control"] for s in result["steps"]] == ["IA-2"]
    assert result["steps"][0]["adds"] == 1
    assert result["steps"][0]["cumulative_pct"] == 100.0


def test_ties_are_broken_by_total_reach_then_control_order() -> None:
    mapping = {
        "AC-10": {"PR.AA-01"},
        "AC-9": {"PR.AA-01"},
        "AC-1": {"PR.AA-01", "GV.PO-01"},
    }
    # In PR all three add one; AC-1 reaches more overall, so it wins.
    assert rank_leverage(mapping, function="PR")["steps"][0]["control"] == "AC-1"
    del mapping["AC-1"]
    # Natural order, not string order: AC-9 before AC-10.
    assert rank_leverage(mapping, function="PR")["steps"][0]["control"] == "AC-9"


def test_outcomes_no_control_reaches_keep_coverage_below_100_and_are_named() -> None:
    # The denominator is the framework's outcomes, not the ones that happen to
    # be mapped: otherwise the chart reaches 100% while an outcome has no control.
    outcomes = {"PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.AA-06"}
    result = rank_leverage(MAPPING, function="PR", outcomes=outcomes)
    assert result["subcategories_in_scope"] == 4
    assert result["unmapped"] == ["PR.AA-06"]
    assert result["coverage_pct"] == 75.0


def test_mapped_ids_outside_the_outcome_set_are_not_counted() -> None:
    result = rank_leverage({"AC-1": {"PR.AA-01", "PR.AC-01"}}, outcomes={"PR.AA-01"})
    assert result["steps"][0]["subcategories"] == ["PR.AA-01"]


def test_active_outcomes_are_the_106_live_csf_2_subcategories() -> None:
    assert len(active_outcomes()) == 106
    assert "PR.AC-01" not in active_outcomes()  # withdrawn in CSF 2.0
    assert len(active_outcomes("DE")) == 11


def test_unknown_function_is_refused() -> None:
    with pytest.raises(ValueError):
        rank_leverage(MAPPING, function="XX")


def test_an_empty_catalog_says_so_instead_of_reporting_zero_percent() -> None:
    result = rank_leverage({})
    assert result["subcategories_in_scope"] == 0
    assert result["steps"] == []
    assert result["coverage_pct"] is None


# ---------------------------------------------------------------- loading

pytestmark_db = pytest.mark.usefixtures("fresh_engine")
_SEQ = itertools.count()


async def _seed_mapping(rows: list[tuple[str, str, str]]) -> None:
    """Insert mapping rows the way ingest does: each carries its classified framework.

    A row with no framework is not something ingest writes, and it breaks
    ``apply_reclassification`` for every later test that shares the database.
    """
    from sqlalchemy import select  # noqa: PLC0415

    from ccf.db import session_scope  # noqa: PLC0415
    from ccf.etl.frameworks import FRAMEWORKS, classify_header  # noqa: PLC0415
    from ccf.models import Control, Framework, FrameworkMapping  # noqa: PLC0415

    specs = {f.code: f for f in FRAMEWORKS}
    async with session_scope() as s:

        async def framework_id(column: str) -> int:
            code = classify_header(column)
            assert code is not None, f"{column!r} is a core header, not a crosswalk"
            found = (
                await s.execute(select(Framework).where(Framework.code == code))
            ).scalar_one_or_none()
            if found is None:
                spec = specs[code]
                found = Framework(
                    code=code, name=spec.name, family=spec.family, description=spec.description
                )
                s.add(found)
                await s.flush()
            return found.id

        for identifier, column, value in rows:
            control = (
                await s.execute(select(Control).where(Control.identifier == identifier))
            ).scalar_one_or_none()
            if control is None:
                control = Control(identifier=identifier)
                s.add(control)
                await s.flush()
            s.add(
                FrameworkMapping(
                    control_id=control.id,
                    framework_id=await framework_id(column),
                    column_key=column,
                    value=value,
                )
            )


@pytestmark_db
async def test_loader_folds_catalog_rows_into_controls() -> None:
    # Letters only: a control family is two or three letters, and `fold_to_control`
    # rightly refuses anything else.
    tag = "QZ"
    await _seed_mapping(
        [
            (f"{tag}-02", SUBCATEGORY_COLUMN, "PR.AA-01\nPR.AA-05"),
            # An assessment-objective row of the same control: folds into it.
            (f"{tag}-02a.[01]", SUBCATEGORY_COLUMN, "DE.CM-03"),
            # A withdrawn CSF 1.1 id and a non-existent one are not CSF 2.0 outcomes.
            (f"{tag}-03", SUBCATEGORY_COLUMN, "PR.AC-01\nZZ.ZZ-01"),
            # Another CSF column on the same control is not a subcategory list.
            (f"{tag}-02", "NIST CSF 2.0 Category", "Protect: Data Security (PR.DS)"),
        ]
    )
    from ccf.db import session_scope  # noqa: PLC0415

    async with session_scope() as s:
        mapping = await csf_mapping(s)
    assert mapping[f"{tag}-2"] == {"PR.AA-01", "PR.AA-05", "DE.CM-03"}
    assert not any(k.startswith(f"{tag}-02") for k in mapping)
    assert f"{tag}-3" not in mapping


# ---------------------------------------------------------------- API


class _Api:
    def __init__(self, org_id: int) -> None:
        from ccf.api.auth_deps import get_principal, get_principal_optional  # noqa: PLC0415
        from ccf.api.main import create_app  # noqa: PLC0415
        from ccf.auth import Principal  # noqa: PLC0415

        self.app = create_app()
        principal = Principal(user_id=1, email="u@org.gov", org_id=org_id, role="viewer")
        self.app.dependency_overrides[get_principal] = lambda: principal
        self.app.dependency_overrides[get_principal_optional] = lambda: principal

    def client(self) -> AsyncClient:
        return AsyncClient(transport=ASGITransport(app=self.app), base_url="http://test")


async def _two_orgs_with_a_system_each() -> tuple[int, int, int]:
    from ccf.db import session_scope  # noqa: PLC0415
    from ccf.models import Organization, System  # noqa: PLC0415

    tag = next(_SEQ)
    async with session_scope() as s:
        mine = Organization(name=f"CSF Leverage Mine {tag}")
        theirs = Organization(name=f"CSF Leverage Theirs {tag}")
        s.add_all([mine, theirs])
        await s.flush()
        my_sys = System(organization_id=mine.id, name=f"mine-{tag}", baseline="moderate")
        their_sys = System(organization_id=theirs.id, name=f"theirs-{tag}", baseline="moderate")
        s.add_all([my_sys, their_sys])
        await s.flush()
        return mine.id, my_sys.id, their_sys.id


@pytestmark_db
async def test_api_ranks_for_own_system_and_hides_another_orgs_system() -> None:
    org_id, my_sys, their_sys = await _two_orgs_with_a_system_each()
    api = _Api(org_id)
    async with api.client() as c:
        own = await c.get(f"/api/mappings/csf-leverage?function=PR&system_id={my_sys}")
        other = await c.get(f"/api/mappings/csf-leverage?function=PR&system_id={their_sys}")
    # The 200 first: a 404 alone could come from anything.
    assert own.status_code == 200, own.text
    assert own.json()["function"] == "PR"
    assert other.status_code == 404


@pytestmark_db
async def test_api_refuses_an_unknown_function() -> None:
    org_id, _, _ = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        r = await c.get("/api/mappings/csf-leverage?function=XX")
    assert r.status_code == 422


# ---------------------------------------------------------------- page


@pytestmark_db
async def test_page_draws_the_ranked_controls_with_a_table_view() -> None:
    await _seed_mapping(
        [
            ("QY-07", SUBCATEGORY_COLUMN, "PR.PS-01\nPR.PS-02\nPR.PS-03"),
            ("QY-08", SUBCATEGORY_COLUMN, "PR.PS-01\nPR.PS-04"),
        ]
    )
    org_id, my_sys, _ = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        r = await c.get(f"/coverage/csf?function=PR&system_id={my_sys}")
    assert r.status_code == 200, r.text
    body = r.text
    # Ranked: QY-7 first (3 new), then QY-8 credited with only its 1 new outcome.
    assert body.index("QY-7") < body.index("QY-8")
    assert 'data-tip="QY-8 · adds 1' in body
    assert "View as table" in body
    # The caveat travels with the chart.
    assert "not proof the CSF outcome is achieved" in body


@pytestmark_db
async def test_page_refuses_another_orgs_system() -> None:
    org_id, my_sys, their_sys = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        own = await c.get(f"/coverage/csf?system_id={my_sys}")
        other = await c.get(f"/coverage/csf?system_id={their_sys}")
    assert own.status_code == 200
    assert other.status_code == 404


@pytestmark_db
async def test_page_says_when_a_function_has_no_mappings() -> None:
    org_id, _, _ = await _two_orgs_with_a_system_each()
    async with _Api(org_id).client() as c:
        r = await c.get("/coverage/csf?function=RC")
    assert r.status_code == 200
    assert "No CSF 2.0 mappings" in r.text
    # No chart and no coverage figure over nothing: an empty catalog is not 0%.
    assert 'id="csf-leverage-chart"' not in r.text
    assert "% of the" not in r.text


def test_the_page_is_in_the_compliance_navigation() -> None:
    from ccf.api.navigation import NAV  # noqa: PLC0415

    compliance = next(g for g in NAV if g.key == "compliance")
    assert "/coverage/csf" in [i.href for i in compliance.items]
