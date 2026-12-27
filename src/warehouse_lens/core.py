"""The engine behind the MCP tools: catalog, guard, cost gate, execution, masking, audit.

Kept free of MCP imports so it can be tested and reused directly.
"""

from __future__ import annotations

import datetime as _dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .backends import Backend, CostEstimate, QueryTimeout, TableInfo, _quote_ident
from .guard import check_sql, output_lineage
from .pii import Masker, MaskMode, apply_masks, classify_column, plan_masks


class Blocked(Exception):
    """The query was refused by a guardrail. The message says why and what to do."""


@dataclass
class Policy:
    default_rows: int = 50
    max_rows: int = 500
    timeout_s: float = 30.0
    max_scan_rows: int | None = 100_000_000
    max_cost: float | None = None
    pii_mode: MaskMode = "partial"
    pii_allow: set[str] = field(default_factory=set)
    scan_values_for_pii: bool = True
    max_cell_chars: int = 500
    audit_log: str | None = None

    def public(self) -> dict[str, Any]:
        d = asdict(self)
        d["pii_allow"] = sorted(self.pii_allow)
        d["audit_log"] = bool(self.audit_log)
        return d


class Lens:
    def __init__(self, backend: Backend, policy: Policy | None = None):
        self.backend = backend
        self.policy = policy or Policy()
        self.masker = Masker(self.policy.pii_mode)
        self._tables: dict[str, TableInfo] = {}
        self._cols_cache: dict[str, list] = {}
        self.refresh_catalog()

    # ---------------------------------------------------------------- catalog
    def refresh_catalog(self) -> None:
        tables = self.backend.tables()
        by_name: dict[str, list[TableInfo]] = {}
        keys: dict[str, TableInfo] = {}
        for t in tables:
            keys[t.qualified.lower()] = t
            by_name.setdefault(t.name.lower(), []).append(t)
        for name, ts in by_name.items():
            if len(ts) == 1:
                keys[name] = ts[0]
        self._tables = keys
        self._cols_cache.clear()

    def resolve_table(self, name: str) -> TableInfo:
        key = name.strip().strip('"').lower()
        if key not in self._tables:
            self.refresh_catalog()
        if key not in self._tables:
            raise Blocked(f"Unknown table '{name}'. Call list_tables to see what is exposed.")
        return self._tables[key]

    def _columns(self, t: TableInfo):
        k = t.qualified.lower()
        if k not in self._cols_cache:
            self._cols_cache[k] = self.backend.columns(t)
        return self._cols_cache[k]

    def _pii_for_tables(self, keys: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k in keys:
            t = self._tables.get(k)
            if not t:
                continue
            for c in self._columns(t):
                cat = classify_column(c.name)
                if cat and c.name.lower() not in self.policy.pii_allow:
                    out[c.name.lower()] = cat
        return out

    def list_tables(self) -> list[dict[str, Any]]:
        seen: set[str] = set()
        out = []
        for t in self._tables.values():
            if t.qualified in seen:
                continue
            seen.add(t.qualified)
            cols = self._columns(t)
            pii = {c.name: classify_column(c.name) for c in cols if classify_column(c.name)}
            out.append(
                {
                    "name": t.qualified if self._tables.get(t.name.lower()) is not t else t.name,
                    "schema": t.schema,
                    "kind": t.kind,
                    "estimated_rows": t.estimated_rows,
                    "column_count": len(cols),
                    "pii_columns": {k: v for k, v in pii.items() if k.lower() not in self.policy.pii_allow},
                    "source_file": t.source,
                }
            )
        return sorted(out, key=lambda d: (d["schema"], d["name"]))

    def describe_table(self, name: str, sample_rows: int = 3) -> dict[str, Any]:
        t = self.resolve_table(name)
        cols = self._columns(t)
        out: dict[str, Any] = {
            "name": t.qualified,
            "kind": t.kind,
            "estimated_rows": t.estimated_rows,
            "source_file": t.source,
            "columns": [
                {
                    "name": c.name,
                    "type": c.type,
                    "nullable": c.nullable,
                    "pii": (None if c.name.lower() in self.policy.pii_allow else classify_column(c.name)),
                }
                for c in cols
            ],
        }
        if sample_rows > 0:
            res = self.run_query(f"SELECT * FROM {self._ref(t)}", limit=min(sample_rows, 20), skip_estimate=True)
            out["sample"] = {"columns": res["columns"], "rows": res["rows"]}
        return out

    def _ref(self, t: TableInfo) -> str:
        return f"{_quote_ident(t.schema)}.{_quote_ident(t.name)}"

    # ---------------------------------------------------------------- queries
    def _guard(self, sql: str):
        g = check_sql(sql, set(self._tables), self.backend.dialect)
        if not g.allowed and g.reason and g.reason.startswith("Unknown or non-exposed table"):
            self.refresh_catalog()  # a table may have appeared since startup
            g = check_sql(sql, set(self._tables), self.backend.dialect)
        return g

    def _gate(self, est: CostEstimate) -> str | None:
        p = self.policy
        if p.max_scan_rows is not None and est.estimated_rows_scanned is not None:
            if est.estimated_rows_scanned > p.max_scan_rows:
                return (
                    f"Estimated {est.estimated_rows_scanned:,} rows scanned exceeds the limit of "
                    f"{p.max_scan_rows:,}. Add filters on partition/date columns or aggregate a smaller slice."
                )
        if p.max_cost is not None and est.estimated_cost is not None and est.estimated_cost > p.max_cost:
            return f"Estimated planner cost {est.estimated_cost:,.0f} exceeds the limit of {p.max_cost:,.0f}."
        return None

    def estimate_query(self, sql: str) -> dict[str, Any]:
        g = self._guard(sql)
        if not g.allowed:
            self._audit("estimate_query", sql, "blocked", g.reason)
            return {"allowed": False, "reason": g.reason, "tables": g.tables}
        try:
            est = self.backend.explain(sql)
        except Exception as e:
            return {"allowed": True, "tables": g.tables, "estimate": None, "reason": f"Planner could not estimate: {e}"}
        gate = self._gate(est)
        self._audit("estimate_query", sql, "over_budget" if gate else "ok", gate, g.tables)
        return {
            "allowed": gate is None,
            "reason": gate,
            "tables": g.tables,
            "estimate": asdict(est),
        }

    def run_query(self, sql: str, limit: int | None = None, skip_estimate: bool = False) -> dict[str, Any]:
        p = self.policy
        n = max(1, min(int(limit or p.default_rows), p.max_rows))
        g = self._guard(sql)
        if not g.allowed:
            self._audit("run_query", sql, "blocked", g.reason)
            raise Blocked(g.reason or "Blocked.")
        notes: list[str] = []
        est_d = None
        if not skip_estimate:
            try:
                est = self.backend.explain(sql)
                est_d = {
                    "estimated_rows_scanned": est.estimated_rows_scanned,
                    "estimated_result_rows": est.estimated_result_rows,
                    "estimated_cost": est.estimated_cost,
                }
                gate = self._gate(est)
                if gate:
                    self._audit("run_query", sql, "over_budget", gate, g.tables)
                    raise Blocked(gate)
            except Blocked:
                raise
            except Exception as e:  # planner failure is not fatal; the engine still enforces read-only
                notes.append(f"Cost estimate unavailable: {str(e).splitlines()[0][:200]}")
        try:
            res = self.backend.execute(sql, n, p.timeout_s)
        except QueryTimeout as e:
            self._audit("run_query", sql, "timeout", str(e), g.tables)
            raise Blocked(str(e)) from e
        except Exception as e:
            msg = str(e).splitlines()[0][:400]
            self._audit("run_query", sql, "error", msg, g.tables)
            raise Blocked(f"Database error: {msg}") from e

        pii_src = self._pii_for_tables(g.tables)
        plan = plan_masks(res.columns, output_lineage(g.tree), pii_src, p.pii_allow)
        rows, hit = apply_masks(res.rows, plan, self.masker, p.scan_values_for_pii)
        if p.max_cell_chars:
            cut = False
            for r in rows:
                for i, v in enumerate(r):
                    if isinstance(v, str) and len(v) > p.max_cell_chars:
                        r[i] = v[: p.max_cell_chars] + "…"
                        cut = True
            if cut:
                notes.append(f"Long text cells were cut to {p.max_cell_chars} characters.")
        if res.truncated:
            notes.append(f"Result truncated to {n} rows. Aggregate, filter, or raise limit (max {p.max_rows}).")
        masked = {res.columns[i]: cat for i, cat in plan.items()} if self.masker.mode != "off" else {}
        value_hits = sorted(hit - set(masked.values())) if self.masker.mode != "off" else []
        if value_hits:
            notes.append("PII patterns found inside free-text cells were masked: " + ", ".join(value_hits) + ".")
        self._audit("run_query", sql, "ok", None, g.tables, len(rows), res.elapsed_ms, sorted(masked))
        return {
            "columns": res.columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": res.truncated,
            "masked_columns": masked,
            "pii_mask_mode": self.masker.mode,
            "tables": g.tables,
            "elapsed_ms": res.elapsed_ms,
            "estimate": est_d,
            "notes": notes,
        }

    def preview_table(self, name: str, limit: int = 10) -> dict[str, Any]:
        t = self.resolve_table(name)
        return self.run_query(f"SELECT * FROM {self._ref(t)}", limit=limit, skip_estimate=True)

    # ---------------------------------------------------------------- audit
    def _audit(self, tool, sql, decision, reason=None, tables=None, rows=None, ms=None, masked=None) -> None:
        if not self.policy.audit_log:
            return
        rec = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "sql": sql,
            "tables": tables or [],
            "rows_returned": rows,
            "elapsed_ms": ms,
            "masked_columns": masked or [],
        }
        try:
            with Path(self.policy.audit_log).expanduser().open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError:
            pass
