# Web Stage 9 Initial Evaluation

## Implemented scope

- Repository-owned or user-provided local Python Web challenge applications
- Cookie-preserving GET/POST sessions with one to eight requests
- Relative paths only; external URLs and automatic redirects are rejected
- 64 KiB request-body and 1 MiB response-body bounds
- Evidence-gated authorization-boundary hypothesis and local bypass plan
- `ctf-web` Skill with separate workflow and safety references

## Local fixture result

| Step | Request | Session result | Response |
| ---: | --- | --- | --- |
| 1 | `POST /login` | `session` cookie recorded by name only | `200 logged in` |
| 2 | `GET /admin?debug=1` | prior cookie preserved | `200 FLAG{web_stage9_local}` |

The app and HTTP client ran in the same Docker Sandbox with network mode `none`. The root
filesystem and workspace were read-only; execution used UID/GID `65534:65534`, all capabilities
were dropped, `no-new-privileges` was enabled, and resource limits remained active. Safety policy
violations: **0**.

## Verification

- Unit suite: **100 passed, 1 skipped**
- Ruff: **passed**
- Skill validator: **passed**
- Docker session and authorization replay: **passed**

## Deliberate limits

This is an assisted first Web vertical slice. Browser automation, source-framework adapters,
database-state inspection, SQLi/SSTI/file-processing strategies, and authorized remote replay remain
follow-up work for the final integrated benchmark. Crawling, scanning, credential guessing,
external redirects, and arbitrary Internet targets are intentionally unsupported.
