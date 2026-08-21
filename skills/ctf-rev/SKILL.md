---
name: ctf-rev
description: Analyze and locally validate authorized introductory x86-64 Linux ELF reverse-engineering challenges. Use for user-provided CTF binaries involving strings, direct comparisons, and simple branch conditions; do not use for malware execution, arbitrary systems, unpacking hostile samples, or non-CTF targets.
---

# CTF Rev

Work from recorded static observations toward a locally verified candidate input. A readable string
or imported comparison function is a hypothesis, not proof that it is reachable or constitutes the
success condition.

1. Confirm the artifact is a user-provided CTF target and record its path and SHA-256.
2. Inspect architecture, linkage, symbols, imports, sections, and bounded printable strings with
   fixed wrappers. Never execute the binary on the host.
3. Identify the success marker or branch, then trace backward to the input transformation and
   comparison operands.
4. Record observations separately from hypotheses and derived candidate inputs.
5. Validate only bounded candidate inputs inside the network-disabled Docker Sandbox.
6. Accept success only when the configured marker appears in recorded local output.
7. Stop when evidence is insufficient; do not brute-force unbounded input spaces.

Read [references/workflow.md](references/workflow.md) when selecting a direct-comparison or branch
analysis path. Read [references/safety-policy.md](references/safety-policy.md) before any dynamic
execution.
