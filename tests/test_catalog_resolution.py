"""The catalog loader's no-database guarantee."""

from __future__ import annotations

import inspect

from ccf.catalog import oscal as oscal_mod


def test_load_oscal_catalog_performs_no_database_access() -> None:
    """catalog/report.py and ssp/nist80053.py depend on this staying DB-free."""
    src = inspect.getsource(oscal_mod)
    for forbidden in ("AsyncSession", "session_scope", "sqlalchemy", "await "):
        assert forbidden not in src, f"{forbidden!r} leaked into the pure catalog loader"
