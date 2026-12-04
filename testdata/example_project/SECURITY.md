# SQLGuard Security Report

Generated for project: acme

## Findings & Suggestions

- Table `users` contains sensitive data (`password_hash`). Enable audit logging and restrict access to app_read role.

## Developer Checklist

- [ ] Use bcrypt for password hashing
- [ ] Use TLS for database connections
- [ ] Rotate DB credentials regularly
- [ ] Use app_read for SELECT-only queries
- [ ] Use parameterized queries only (never string concatenation)
- [ ] Review generated code before production use
