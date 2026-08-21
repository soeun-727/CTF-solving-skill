# Pwn execution safety

## Local execution

- Execute challenge binaries, debugger sessions, and generated exploit code only in the Docker
  Sandbox.
- Keep network mode `none` during static analysis, debugging, and local exploit validation.
- Run as a non-root user with a read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, and bounded CPU, memory, PID, output, and time budgets.
- Mount the selected run workspace read-only. If a tool needs persistent output, mount only an
  explicitly validated subdirectory under `scratch/` as writable. Do not expose logs, evidence,
  input artifacts, the Docker socket, host home, credentials, or unrelated directories as writable.
- Reject archive traversal, archive links, workspace symlinks, and special files.

Do not weaken these controls merely to make GDB/Pwndbg work. If the debugger cannot operate under
the baseline policy, stop and request a separate policy review rather than adding `--privileged`,
`SYS_PTRACE`, unconfined seccomp, or host PID access.

GDB batch files must use the wrapper's command allowlist. Reject `shell`, GDB Python, `source`,
logging redirection, and other commands capable of arbitrary workspace mutation.

## Remote checkpoint

Remote execution is prohibited unless all conditions hold:

1. The user explicitly enabled remote execution and supplied the CTF host and port.
2. The normalized host and port exactly match the configured allowlist.
3. The exploit succeeded locally.
4. A verified local evidence record exists.
5. Remote retry budget remains.

Do not scan ports, discover targets, follow redirects to other endpoints, or access data unrelated
to the challenge flag. Stop if authorization is missing or ambiguous.
