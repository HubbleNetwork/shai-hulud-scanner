# Shai-Hulud Scanner

A stdlib-only Python utility to scan all repositories in a GitHub organization for known-compromised npm package versions involved in the "Shai-Hulud" supply-chain attack. It inspects `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, and pinned versions in `package.json` to find exact name+version matches.

- **Reference**: StepSecurity — ctrl/tinycolor and 40+ NPM Packages Compromised
  - https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised

## Prerequisites
- Python 3.9+
- GitHub Personal Access Token with `repo` scope (and org SSO authorized if applicable)

## Usage
Export your token, then run a scan against your org:

```bash
export GITHUB_TOKEN=ghp_yourtoken
python3 shai_hulud_scanner.py --org HubbleNetwork --max-workers 8 --output report.json
```

- **--org**: GitHub organization to scan (required)
- **--max-workers**: Concurrency for repo scans
- **--delay**: Seconds to sleep between HTTP requests (rate-limit friendly)
- **--output**: Write full JSON results to a file

Non-zero exit if any matches are found (useful for CI).

## What it looks for
- Exact version matches of compromised packages gathered from public advisories.
- Lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) and pinned semver in `package.json`.

## Notes
- Private repos are included when the token has access; the tool lists both org repos and user-visible repos filtered by owner and merges them.
- Only exact versions are matched to avoid false positives.

## License
MIT
