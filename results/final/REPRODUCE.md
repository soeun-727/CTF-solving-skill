# Reproducing the final benchmark

Run commands from the repository root. Docker Desktop must be available. Challenge containers do
not require Internet access; network access is used only when rebuilding base images or installing
ephemeral test dependencies.

## Build domain images

```powershell
docker build -t ctf-agent-pwn:0.1.0 -f docker/pwn/Dockerfile docker/pwn
docker build -t ctf-agent-rev:0.1.0 -f docker/rev/Dockerfile docker/rev
docker build -t ctf-agent-web:0.1.0 -f docker/web/Dockerfile docker/web
```

## Regenerate the integrated summary

With the project dependencies installed:

```powershell
$env:PYTHONPATH = "src"
python scripts/evaluate_integrated_results.py `
  --manifest results/final/integrated-manifest.json `
  --results results/final/integrated-results.json
```

The output must match `results/final/integrated-summary.json`.

## Run regression checks

```powershell
$env:PYTHONPATH = "src"
python -m pytest -q
python -m ruff check src tests docker scripts
```

## Evidence locations

- Pwn detailed evaluation: `results/pwn/stage7-report.md`
- Rev local evaluation: `results/rev/stage8-report.md`
- Web local evaluation: `results/web/stage9-report.md`
- Integrated manifest/results/summary: `results/final/`

Do not remove `--network none`, read-only mounts, non-root execution, capability dropping, or
`no-new-privileges` from challenge replay commands. Do not expose the Docker socket to a challenge
or nested test container.
