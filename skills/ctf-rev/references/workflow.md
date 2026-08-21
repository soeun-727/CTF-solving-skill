# Introductory Rev workflow

## Supported targets

- Linux userland x86-64 ELF supplied as an authorized CTF artifact
- Plain or stripped binaries with strings, direct comparisons, and simple branch conditions
- Static inspection followed by a bounded local candidate-input check

Packers, self-modifying code, anti-debugging bypasses, malware, kernel targets, and broad brute force
are outside this first Rev increment.

## Evidence discipline

- An imported `strcmp`, `strncmp`, or `memcmp` suggests a comparison but does not prove reachability.
- A printable constant suggests a candidate operand but does not prove that it unlocks success.
- Record the comparison call site, both operands, input source, transformations, and success branch.
- Derive a candidate only when those facts share observation IDs.
- Validate the candidate once locally and store the exact output and exit status.

## Decision paths

For a direct comparison, trace input acquisition to the comparison call and verify which operand is
constant. For a transformed input, describe each observed transformation in order and derive its
inverse only when every operation is known. For a branch check, locate the success marker reference
and follow its controlling branch backward. If multiple paths or unknown transformations remain,
return a hypothesis and request further analysis instead of guessing.
