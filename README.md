# Snyk Code detection test

Scans a Snyk Customer's own vulnerable code examples with Snyk Code and records, case by case, what the scanner reports.

- `BRIEF.md`: the test plan, the Snyk Customer's snippets, and the predictions
- `results/RESULTS.md`: the evidence table and conclusions
- `results/*.sarif`, `results/*.json`: raw scanner output

## Reproduce

Requires Snyk CLI 1.1307.0 or later, Java 17 with Maven, Node.js, and Python 3.

```bash
export SNYK_TOKEN=<your token>
export SNYK_ORG=<test org id>
(cd java-asis && mvn -q compile) && (cd java-wired && mvn -q compile)
(cd js-asis && npm install) && (cd js-wired && npm install)
scripts/run-scans.sh
python3 scripts/match-findings.py
```

For the Australian instance, also set `SNYK_API=https://api.au.snyk.io`.

Folder layout: each `*-asis` folder holds the snippets with only the scaffolding they need to parse. Each `*-wired` folder adds the one minimal caller the brief describes. Every folder has a `control_*` file with a known vulnerability, which proves the folder was analyzed.
