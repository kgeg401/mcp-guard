# skillbench Follow-up Roadmap

`skillbench` is the immediate follow-up project after `mcp-guard`.

## Goal

Evaluate agent skill repositories with deterministic suites and produce signed reports + badges.

## Planned CLI

```bash
skillbench run --skill <repo|path> --suite default
skillbench report --format markdown|json
```

## MVP suites

- file-edit correctness
- command safety
- test-fix loop completion

## Output

- pass rate
- latency
- cost/token estimate
- flaky score
- signed report artifact

## Acceptance criteria

- deterministic scores with same seed/input
- CI integration via GitHub Action
- badge generation from signed report
