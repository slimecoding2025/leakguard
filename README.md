# leakguard

Find leaked API keys, tokens and passwords in your files **and in your git history**, and block them before they are committed. Pure Python, no dependencies.

A key deleted in a later commit is still public. `leakguard history` finds it and tells you which commit added it.

## Install

```bash
pip install git+https://github.com/slimecoding2025/leakguard
```

## Use

```bash
leakguard scan .            # files in a folder
leakguard history .         # every commit on every branch
leakguard staged .          # only what you are about to commit
leakguard install-hook .    # run "staged" before each commit
```

Exit code: `0` clean, `1` findings, `2` error, so it works in CI.

| Option | Meaning |
| --- | --- |
| `--json` | Machine readable report |
| `--fail-on high` | Fail only on `high` and `critical` |
| `--write-baseline b.json` | Accept today's findings |
| `--baseline b.json` | Report only new ones |

## What it detects

Private keys, AWS, GitHub, OpenRouter, OpenAI, Google, Stripe, Slack, Discord and Telegram tokens, passwords inside URLs, and high entropy values assigned to names like `api_key` or `password`.

Secrets are always masked in the output.

## False positives

Add `leakguard:allow` to a line, or list path patterns in `.leakguardignore`.

## Limits

Pattern matching cannot find every secret. If something was exposed, **rotate it**; removing it from the repository is not enough.

## Test

```bash
python -m unittest discover -s tests
```
