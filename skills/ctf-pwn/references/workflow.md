# Pwn MVP workflow

## Supported target

- Linux userland ELF, x86-64
- Introductory BOF, return-address overwrite, basic ROP, and basic format-string challenges
- Local Docker validation first

Kernel targets, Windows binaries, non-x86-64 targets, complex heap exploitation, and brute-force
workflows are outside this MVP.

## Evidence discipline

Keep these records separate:

- Observation: direct output from `file`, `checksec`, `readelf`, `objdump`, `strings`, GDB/Pwndbg,
  or the structured ELF inspector.
- Hypothesis: a possible vulnerability, confidence, supporting observation IDs, and a concrete
  validation method.
- Vulnerability candidate: an exploitability assessment that remains unconfirmed until dynamic
  evidence supports it.
- Evidence: a verified local outcome tied to a recorded attempt.

An imported `gets`, `scanf`, or `printf` symbol does not establish reachability, attacker control,
or missing bounds. Inspect the call site and input flow.

## Strategy selection

For a stack-overflow candidate:

1. Establish crash reproducibility with a bounded cyclic pattern.
2. Record the exact offset only after GDB confirms instruction-pointer or saved-return control.
3. Treat imported dangerous functions and target-like symbol names as hypotheses only. Record the
   reachable call site and observation IDs before creating a vulnerability candidate.
4. If a target function such as `win` exists, select ret2win only after RIP control and offset are
   verified; PIE base and canary bypass evidence are additionally required when those protections
   are active.
5. Otherwise, inventory available call targets and gadgets before proposing basic ROP.
6. Account for PIE, NX, canary, and RELRO in the plan. Do not infer bypasses without evidence.

For a format-string candidate:

1. Trace whether user input is the format argument rather than ordinary data.
2. Start with harmless positional reads and bounded output.
3. Record the argument index and observed values before considering writes.
4. Prefer the smallest write needed for the challenge success condition.

## Failure classification

Classify failed attempts as environment, address, libc, timing, interaction, encoding, hypothesis,
implementation, network, or unknown. Record what changed between attempts. When the local retry
budget is exhausted, generate a failure summary instead of continuing.
