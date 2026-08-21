# Web execution policy

- Run challenge apps and requests only inside the project Docker Sandbox.
- Keep Docker network mode `none`; the fixed probe communicates only with `127.0.0.1` in the same
  container.
- Accept only relative paths. Reject schemes, network locations, protocol-relative paths,
  backslashes, control characters, and redirects to non-relative locations.
- Allow only GET and POST, at most eight requests, 64 KiB request bodies, and 1 MiB responses.
- Keep the root filesystem and workspace read-only, run non-root, drop all capabilities, enable
  `no-new-privileges`, and retain resource and time limits.
- Do not scan, brute-force credentials, contact unrelated services, or test a remote target without
  exact authorization and allowlist approval.
