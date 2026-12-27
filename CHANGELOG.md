# Changelog

## 0.1.0 (unreleased)

- First version: DuckDB file, Parquet/CSV/JSON folder and PostgreSQL backends.
- Guardrails: parse-level SELECT-only guard, catalog allowlist, ~70 denied functions, engine-level read-only, EXPLAIN-based scan/cost budget, row/time/cell caps.
- PII masking by column name, lineage and value (partial / hash / redact / off).
- Optional JSONL audit log.
