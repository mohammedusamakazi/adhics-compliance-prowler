# Tech stack

Every tool here is pinned. Each row says why it was chosen and what was considered instead.

| Layer | Choice | Why | Alternatives considered |
|---|---|---|---|
| Scanner | **Prowler 5.55.0** | Open source (Apache-2.0); 687 AWS checks to map to; a documented universal compliance format; plug-ins through Python entry points; guardrails (`config_requirements`) that can fail a requirement when a scan setting is too loose; CSV and OCSF output | **AWS Config conformance packs**: AWS-only rules evaluated inside each account, charged per evaluation, and they need deploying before anyone can try them. **AWS Security Hub**: built around AWS-defined standards, not one you add yourself such as ADHICS. **A home-grown scanner**: would repeat years of community work on checks |
| Format | **Prowler universal compliance JSON** | One file serves every provider; attributes are declared with types and allowed values, so Prowler rejects a malformed file at load; it is the format Prowler's maintainers ask new frameworks to use | The older per-provider format: maintainers now ask new frameworks to use the universal one |
| Distribution | **Python package with entry points** (`prowler.compliance.universal` for the framework, `prowler.checks.aws` for the pack's region check) | `pip install` and Prowler finds both; no fork, no files copied into Prowler; versioned and pinned like any dependency | Copying the JSON into Prowler's `compliance/` folder (lost on upgrade); an upstream pull request only (depends on maintainer review time) |
| Source of truth | **YAML + JSON Schema** | Reviewers read and comment on YAML in a pull request; the schema catches typos and overclaiming before any Python runs | Editing the JSON by hand: noisy diffs, no comments, easy to break |
| Build | **Python 3 script, PyYAML 6.0.5, jsonschema 4.26.0** | Small, no framework, runs anywhere Prowler runs | A templating tool: more moving parts for no gain |
| Tests | **pytest 9.2.0** | Unit tests for every validation rule, plus tests on the real pack | |
| Cloud simulation | **moto 5.1.11** (the version Prowler pins) | Runs the pack's region check inside real Prowler against a simulated AWS organisation, the same way Prowler tests its own checks; no AWS account or cost | A real AWS organisation in CI: needs credentials, costs money and cannot easily create the broken policies the tests need |
| Packaging | **hatchling 1.33.0, build 1.6.1** | Standard `pyproject.toml` packaging; reproducible wheels | setuptools: more configuration for the same result |
| CI | **GitHub Actions** on `ubuntu-24.04` | Next to the code, free for public repositories | |
| Diagrams | **Mermaid** (checked with Mermaid CLI 11.17.1) and one generated SVG | GitHub renders Mermaid inline, so diagrams are text, reviewed like code; the hero SVG reads its numbers from the generated pack | Drawing tools with binary files: diagrams drift from the code |

## Supported versions

| Component | Supported |
|---|---|
| Python | 3.10 to 3.13 (the same range as Prowler 5.55.0) |
| Prowler | 5.55.0 tested in CI; the package allows `>=5.55.0,<6` |
| Cloud | AWS. Azure and Google Cloud mappings are possible later in the same format |
