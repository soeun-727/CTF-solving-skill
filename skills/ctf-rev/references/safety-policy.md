# Rev execution policy

- Static tools and challenge execution run only in the project Docker Sandbox.
- Keep network mode `none`, the root filesystem and run workspace read-only, capabilities dropped,
  `no-new-privileges` enabled, and CPU, memory, PID, output, and time bounded.
- Reject workspace symlinks, special files, traversal, host paths, and arbitrary commands.
- Candidate inputs must be printable UTF-8 and at most 256 bytes for the introductory workflow.
- Do not add debugger privileges, host PID access, the Docker socket, credentials, or unrelated
  mounts to make a challenge work.
- Do not execute malware or an artifact whose authorization is unclear. Stop and request review.
