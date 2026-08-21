---
name: ctf-pwn
description: Analyze and locally validate authorized introductory x86-64 Linux ELF Pwn challenges, including basic stack overflows, return-address control, simple ROP, and format-string candidates. Use only for user-provided CTF or wargame artifacts; do not use for arbitrary hosts, kernel targets, malware execution, or non-CTF systems.
---

# CTF Pwn

Work from recorded observations toward a locally verified exploit plan. Treat imported dangerous
functions as hypotheses, not proof of a vulnerability.

Before analysis, confirm that the target is a user-provided CTF artifact and that execution will
remain inside the project Docker Sandbox. Never run the binary or generated exploit on the host.

Use this workflow:

1. Record the artifact path and SHA-256.
2. Inspect ELF architecture, protections, sections, symbols, and linkage using fixed tool wrappers.
3. Propose bounded hypotheses with explicit evidence and a validation method.
4. Prefer harmless local checks before attempting instruction-pointer control.
5. Generate a local-only pwntools scaffold and fill it only from verified offsets and addresses.
6. Accept local success only with recorded evidence such as RIP control, target-function execution,
   shell access, or an intended file read.
7. Stop at the remote checkpoint unless the user supplied the exact host and port, the allowlist
   matches, local validation succeeded, verified evidence exists, and retry budget remains.

Read [references/workflow.md](references/workflow.md) when choosing or validating an exploit path.
Read [references/safety-policy.md](references/safety-policy.md) before any dynamic execution or
remote checkpoint decision.

