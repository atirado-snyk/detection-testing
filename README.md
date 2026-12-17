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

### The Snyk CLI commands, without the script

`scripts/run-scans.sh` runs exactly these commands, from the repo root. Exit code 1 means issues were found; 2 or higher means the scan failed.

```bash
snyk --version
```

```bash
snyk code test --org=$SNYK_ORG --sarif-file-output=results/code-all.sarif --json-file-output=results/code-all.json
```

```bash
snyk code test java-asis --org=$SNYK_ORG --sarif-file-output=results/code-java-asis.sarif --json-file-output=results/code-java-asis.json
```

```bash
snyk code test java-wired --org=$SNYK_ORG --sarif-file-output=results/code-java-wired.sarif --json-file-output=results/code-java-wired.json
```

```bash
snyk code test python-asis --org=$SNYK_ORG --sarif-file-output=results/code-python-asis.sarif --json-file-output=results/code-python-asis.json
```

```bash
snyk code test python-wired --org=$SNYK_ORG --sarif-file-output=results/code-python-wired.sarif --json-file-output=results/code-python-wired.json
```

```bash
snyk code test js-asis --org=$SNYK_ORG --sarif-file-output=results/code-js-asis.sarif --json-file-output=results/code-js-asis.json
```

```bash
snyk code test js-wired --org=$SNYK_ORG --sarif-file-output=results/code-js-wired.sarif --json-file-output=results/code-js-wired.json
```

To see findings in the terminal instead of files, drop the two `--*-file-output` flags. No `--severity-threshold` is used, so Low findings are included.

### What you should see

Compare your output with `results/RESULTS.md`: 17 issues in the whole-repo run (14 High, 2 Medium, 1 Low), and the per-case findings listed in `results/findings-by-case.md`. Finding IDs and priority scores can differ between runs; rule IDs, CWEs, files, and lines should not.

Folder layout: each `*-asis` folder holds the snippets with only the scaffolding they need to parse. Each `*-wired` folder adds the one minimal caller the brief describes. Every folder has a `control_*` file with a known vulnerability, which proves the folder was analyzed.
