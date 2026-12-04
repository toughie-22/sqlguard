# SQLGuard

SQLGuard is a Go CLI that generates secure, production-ready SQL and Go database code, and scans existing Go code for SQL injection risks.

## Security Promise

Every generated query is parameterized and context-aware. No SQL string concatenation. No `SELECT *`. No `fmt.Sprintf` SQL.

## Installation

```bash
go install github.com/toughie-22/sqlguard/cmd/sqlguard@latest
```

Or build locally:

```bash
git clone https://github.com/toughie-22/sqlguard.git
cd sqlguard
go build -o sqlguard ./cmd/sqlguard
```

## Requirements

- Go 1.22+
- Supported target databases: Postgres (priority), MySQL, SQLite

## Commands

### 1) Initialize a project

```bash
sqlguard init
```

Creates `sqlguard.json` interactively. It validates table names (snake_case), enforces primary keys, auto-adds `created_at`/`updated_at`, and converts `password` columns to `password_hash` (sensitive).

### 2) Generate secure code

```bash
sqlguard generate
```

Reads `sqlguard.json` and generates:

- `schema.sql` (secure schema + indexes)
- `db/<table>.go` (parameterized Go CRUD code)
- `migrations/000001_create_<project>.up.sql` / `.down.sql`
- `roles.sql` (least-privilege roles)
- `SECURITY.md` (security suggestions/checklist)

### 3) Scan for SQL risks

```bash
sqlguard check
```

Scans `.go` files recursively (skips `vendor/`, `.git/`, `testdata/`) and reports:

- **HIGH**: `fmt.Sprintf` used with SQL, SQL string concatenation, `password` column (not `password_hash`)
- **MEDIUM**: `SELECT *`, `db.Query(` without Context
- **LOW**: `SELECT` listing queries without `LIMIT`

Exit code is `1` when any HIGH issue is found.

## Example

```bash
sqlguard init
sqlguard generate
sqlguard check
```

Example scanner output:

```text
[ HIGH ] main.go:42 - Possible SQL injection via fmt.Sprintf
  Suggestion: Use db.QueryRowContext/ExecContext with parameterized placeholders ($1 or ?)

[ MEDIUM ] db/users.go:15 - SELECT * detected
  Suggestion: List explicit columns
```

## Generated Go Code Rules

- Uses `database/sql` only (no ORM)
- Uses `context.Context` as first parameter
- Uses `QueryContext` / `QueryRowContext` / `ExecContext`
- Uses parameterized placeholders (`$1` for Postgres, `?` for MySQL/SQLite)
- Never uses `SELECT *`
- Includes pagination guardrails (`LIMIT` default 50, max 100)

## Security Features

- Secure-by-default schema generation (PKs, NOT NULL, UNIQUE, FK indexes, email index)
- Password column hardening (`password` -> `password_hash`)
- Least-privilege SQL roles (`app_read`, `app_write`)
- Migration generation
- Static scan for common SQL injection patterns

## Roadmap

- Configurable output directory
- More dialect-aware type mappings
- Optional audit-table generation
- CI-friendly JSON/SARIF scan output
- Additional static rules for dynamic SQL builders

