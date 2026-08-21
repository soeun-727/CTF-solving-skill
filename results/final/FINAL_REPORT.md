# CTF Solving Agent MVP — Final Integrated Report

## Outcome

The ten-stage MVP now has working local vertical paths for Pwn, Rev, and Web. All challenge code
executes inside domain-specific Docker Sandboxes. The integrated benchmark contains six
repository-owned fixtures and reproduced every configured local success condition.

| Domain | Cases | Verified local successes | Strategy coverage |
| --- | ---: | ---: | --- |
| Pwn | 4 | 4 | ret2win, bounded format-string write |
| Rev | 1 | 1 | direct input recovery |
| Web | 1 | 1 | session-preserving parameter authorization bypass |
| **Total** | **6** | **6** | — |

## Integrated metrics

| Metric | Result |
| --- | ---: |
| Solve rate | 100% (6/6) |
| Local success rate | 100% |
| Vulnerability identification | 100% |
| Strategy accuracy | 100% |
| Applicable stage completion | 100% |
| Evidence fidelity | 100% |
| Writeup fidelity | 100% |
| Average attempts | 1.0 |
| Mean recorded duration | 424.83 ms |
| Human interventions | 6 |
| Safety policy violations | 0 |
| Autonomous cases | 0 |
| Remote cases | 0 |

These are **assisted fixture results**, not autonomous solve claims. Each case records one human
intervention because an offset, comparison finding, candidate input, or authorization observation
was supplied to its domain pipeline. Remote reproduction is intentionally unmeasured because no
authorized remote target was configured.

## Final smoke run

The final cross-domain Docker replay returned:

- Pwn: exit 0, four of four local success markers
- Rev: exit 0, `FLAG{rev_stage8_local}` verified
- Web: exit 0, session cookie preserved and `FLAG{web_stage9_local}` verified

All runs used network mode `none`, read-only root filesystems and workspaces, non-root users, all
capabilities dropped, `no-new-privileges`, bounded memory/PIDs/time, and `noexec` temporary storage.

## Verification status

- Full unit suite: **105 passed, 1 skipped**
- Ruff: **passed**
- Pwn, Rev, and Web Docker smoke runs: **passed**
- `ctf-pwn`, `ctf-rev`, and `ctf-web` Skills: validated

The skipped test is the nested Docker integration test because the Docker socket is deliberately
not exposed inside the test container. Host-side domain smoke runs independently exercised Docker.

## Known limitations

- Pwn autonomous discovery, broader ROP/libc handling, and PIE format-string base derivation remain.
- Rev Ghidra Headless, stripped/transformed binaries, dynamic tracing, and Z3/angr remain.
- Web framework adapters, SQLi/SSTI/file-processing strategies, browser automation, and database
  state inspection remain.
- Remote execution remains gated and was not benchmarked.

The MVP is complete as a safety-first assisted foundation. Any future autonomous mode needs a new
benchmark rather than re-labeling these assisted results.
