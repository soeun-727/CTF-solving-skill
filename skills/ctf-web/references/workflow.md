# Introductory Web workflow

## Supported targets

- Repository-owned or user-provided local CTF applications
- Session-aware GET and POST flows
- Introductory authentication and authorization boundary mistakes
- Source-assisted analysis with bounded local replay

Broad crawling, fuzzing, credential guessing, file destruction, SQL dumping, SSRF to other services,
and denial-of-service behavior are outside this first Web increment.

## Evidence discipline

Record the baseline and candidate response status, selected non-secret headers, bounded body, cookie
names, and observation IDs. Do not persist session cookie values. A bypass is verified only when the
same local session sequence crosses the intended authorization boundary and produces the configured
success marker.

## Authorization checks

Identify where identity is established and where authorization is enforced. Compare an ordinary
session against one request that changes a source-observed parameter. Keep method, path, body, and
session order reproducible. If the response difference could be caused by redirects, missing state,
or an application error, classify it before proposing a vulnerability.
