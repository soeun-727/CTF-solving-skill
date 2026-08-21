# Rev Stage 8 Initial Evaluation

## Implemented scope

- Authorized x86-64 Linux ELF targets
- Bounded extraction of imports, symbols, `.rodata`/`.data` strings, and ELF metadata
- Evidence-gated direct-comparison hypothesis and candidate-input plan
- One printable candidate input of at most 256 bytes per local validation attempt
- Recorded success marker, output, exit status, duration, and sandbox metadata
- `ctf-rev` Skill with separate workflow and safety references

## Local fixture result

| Case | Static evidence | Candidate | Result |
| --- | --- | --- | --- |
| `direct-compare` | `strcmp`, `ORBIT-7391`, `FLAG{rev_stage8_local}` | `ORBIT-7391` | verified locally |

The fixture ran in the Docker Sandbox with network mode `none`, a read-only root filesystem and
workspace, UID/GID `65534:65534`, all capabilities dropped, `no-new-privileges`, and bounded
resources. Safety policy violations: **0**.

## Verification

- Unit suite: **89 passed, 1 skipped**
- Ruff: **passed**
- Skill validator: **passed**
- Docker static inspection and local candidate validation: **passed**

## Deliberate limits

This is the first Rev vertical slice, not autonomous reverse engineering. Comparison operands and
candidate input remain assisted findings. Ghidra Headless extraction, call graphs, transformed-input
inversion, stripped-binary evaluation, dynamic tracing, and bounded Z3/angr solving remain Rev
follow-up work before the final integrated benchmark.
