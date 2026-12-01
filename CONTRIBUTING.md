# Contributing

## Branches

Work on a branch (`feature/<short-name>`), open a pull request into `main`,
and wait for CI.

## Before you push

```bash
ruff check . && ruff format --check .
pytest -m "not docker"
pytest -m docker          # if you touched sandbox/, killswitch.py, or sandbox.py
```

If you changed a model: `python scripts/gen_schemas.py`.
If you changed the rubric, the reporter, remediation text, or the dataset:
`python scripts/make_deliverable.py`, then read the diff of the report.

## Ground rules

- Synthetic data only. Follow the privacy rules in `data/CATALOG.md`.
- The reporter stays pure: no file, network, process, or tool access. The
  isolation test will fail if you add any.
- Reports are DRAFT until a person signs off. Do not add a way around that.
- Every rationale item cites the input fields it used.
- Never weaken the sandbox (network, capabilities, mounts) without a review
  from both owners.
