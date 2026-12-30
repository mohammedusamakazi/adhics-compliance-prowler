# Walkthrough demo

The narrated walkthrough at https://mohammedusamakazi.github.io/adhics-compliance-prowler/ is built
entirely in GitHub Actions by [`.github/workflows/demo.yml`](../.github/workflows/demo.yml). Nothing in it
is typed by hand: every command, terminal line, finding and number comes from a real run.

| File | What it does |
|---|---|
| `simulate_and_scan.py` | Starts a simulated AWS organisation (moto server mode) with a loose region policy, an unencrypted volume and an unencrypted database. Runs Prowler with this pack three times; between scans it applies the fixes as AWS CLI commands and records each command with its output. |
| `mutelist-demo.yaml` | The example mutelist, plus one simulator gap (moto cannot list database engine versions). |
| `build_demo_data.py` | Turns the scans into `data.json` for the page and checks its totals against the totals Prowler printed. |
| `narration.json` | The script: 27 beats, each with its caption and the actions the page performs. Numbers are placeholders filled from the scans. |
| `speak.py` | Speaks each beat with Kokoro, an open-source voice model, on the runner (no text leaves it). |
| `site/index.html` | The page: dashboard, terminal, editor and report views, captions, transcript and keyboard controls. |

The workflow runs on changes to `demo/` on `main` and deploys the result to GitHub Pages. Differences
from a real account are listed on the page under "How this walkthrough was made".
