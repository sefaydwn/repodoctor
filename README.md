# RepoDoctor

A lightweight, local-first repository hygiene scanner. It checks project essentials, oversized files, and selected high-confidence credential patterns.

## Requirements

- Python 3.10+
- Standard library only

## Usage

```bash
python repodoctor.py .
python repodoctor.py /path/to/project --json
python repodoctor.py . --max-file-mb 10 --exclude fixtures
python -m unittest discover -s tests -v
```

Exit codes: 0 no credential pattern detected; 1 possible credential detected; 2 invalid path/configuration. Warnings may exist with exit code 0.

## Checks

README, LICENSE, .gitignore, GitHub Actions workflow, recognizable tests, oversized files, private key markers, GitHub tokens, AWS access keys, and Slack tokens.

## Privacy and limitations

All scanning is local; no network requests are made. Matched credential values are never printed. Findings are indicators, not proof of validity. The tool does not inspect Git history, binary files, ignored directories, or every possible secret format. If a real secret was committed, revoke/rotate it and clean repository history.

MIT licensed.