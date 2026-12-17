# Results: Snyk Code detection of a Snyk Customer's own examples

Every prediction in `BRIEF.md` held. Snyk Code detected all seven case readings that contain a visible source-to-sink flow (C1, C3, C4, C6-query, C6-message, C7 wired, and C9 wired), plus all six positive controls. It stayed silent on the cases predicted as misses (C2, C5, C7 as-is, C8, C9 as-is) and reported nothing on the two non-vulnerable files (C10, C11). Mismatches: none.

## 1. Run header

| Item | Value |
|---|---|
| Date | 2026-12-17, scans run 04:13 UTC |
| Snyk CLI | 1.1309.1 (meets the 1.1307.0 minimum); `snyk-linux` binary from the `snyk/cli` GitHub release, SHA-256 checked against the published `.sha256` |
| Engine reported in SARIF | SnykCode 1.1309.1 |
| Region | US (`https://api.snyk.io`, code analysis via `deeproxy.snyk.io`) |
| Test org | antonio-org (Snyk-internal; not a Snyk Customer org) |
| Authentication | `SNYK_TOKEN` from the environment; its value appears nowhere in this repo |
| Analytics | `SNYK_DISABLE_ANALYTICS=1` |
| Dependencies installed | Maven `compile` of both Java projects (Spring Boot 3.3.5, mybatis-spring-boot-starter 3.0.3); `npm install` in both JS folders (marked 15.0.12); Flask 3.1.3 and requests 2.34.2 in a virtualenv outside the repo |

### Test org profile versus the Snyk Customer's

Read-only API checks, with no settings changed:

- Snyk Code (SAST) enabled: **yes**, matching the Snyk Customer.
- Snyk Code Local Engine: disabled.
- Autofix enabled: **yes**. This is an extra the Snyk Customer's profile doesn't mention. It doesn't affect detection; it only offers fixes.
- Secrets, Reachability, SAST policies, Insights, Evo: **not verifiable** with the read-only endpoints used. No `snyk code test` output referenced any of them, and none of these features change which Snyk Code rules fire on a CLI test.

### Commands run

From the repo root, via `scripts/run-scans.sh`:

```bash
snyk --version
snyk code test --org=$SNYK_ORG --sarif-file-output=results/code-all.sarif --json-file-output=results/code-all.json
snyk code test java-asis    --org=$SNYK_ORG --sarif-file-output=results/code-java-asis.sarif    --json-file-output=results/code-java-asis.json
snyk code test java-wired   --org=$SNYK_ORG --sarif-file-output=results/code-java-wired.sarif   --json-file-output=results/code-java-wired.json
snyk code test python-asis  --org=$SNYK_ORG --sarif-file-output=results/code-python-asis.sarif  --json-file-output=results/code-python-asis.json
snyk code test python-wired --org=$SNYK_ORG --sarif-file-output=results/code-python-wired.sarif --json-file-output=results/code-python-wired.json
snyk code test js-asis      --org=$SNYK_ORG --sarif-file-output=results/code-js-asis.sarif      --json-file-output=results/code-js-asis.json
snyk code test js-wired     --org=$SNYK_ORG --sarif-file-output=results/code-js-wired.sarif     --json-file-output=results/code-js-wired.json
python3 scripts/match-findings.py
```

No `--severity-threshold`. All seven scans exited with code 1 ("issues found"); none failed, timed out, or returned partial results. Exit codes are in `exit-codes.txt` and console output in `logs/`.

I also reran each scan once with `-d` to read the CLI's upload counts. Those diagnostic runs aren't saved here.

## 2. Results table

Severity is the SARIF level as Snyk reports it: `error` = High, `warning` = Medium, `note` = Low. Line numbers are in the file named. The whole-repo run reports the same lines with the folder prefixed.

| ID | Test | Reading | Expected | Observed | Rule ID | CWE | Reported file:line | Whole-repo | Folder | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| C1 | Java JDBC SQL injection: request parameter concatenated into a query | as-is | Detected, CWE-89 | Detected | `java/Sqli` | CWE-89 | `java-asis/.../C1UserController.java:23` | Y | Y | High. Line 23 is the marked `executeQuery(sql)` sink. |
| C2 | MyBatis `${}` in ORDER BY: mapper XML and interface, no caller | as-is | Not detected | Not detected | - | - | - | N | N | Mapper XML was uploaded; no finding in the XML or the interface. |
| C2 | MyBatis `${}` in ORDER BY: controller passes request parameters to the mapper | wired | Not detected | Not detected | - | - | - | N | N | Three `@RequestParam` values passed straight into `list(...)`; still no finding. Mapper XML was uploaded, so this is a rule gap, not a scope gap. |
| C3 | Flask login SQL injection: form fields in an f-string query | as-is | Detected, CWE-89 | Detected | `python/Sqli` | CWE-89 | `python-asis/c3_sqli_login.py:15` | Y | Y | High. Marked `db.execute(q)` sink. |
| C3 | Second-order SQL injection (named by the Snyk Customer, no code supplied) | second-order | Not tested | Not tested | - | - | - | - | - | No code supplied. |
| C4 | Flask reflected XSS: query parameter returned in HTML | as-is | Detected, CWE-79 | Detected | `python/XSS` | CWE-79 | `python-asis/c4_reflected_xss.py:10` | Y | Y | High. Marked f-string return. |
| C5-attr | Jinja2 template: value in an HTML attribute | as-is | Not detected | Not detected | - | - | - | N | N | `templates/ctx.html` was uploaded (see Controls). |
| C5-js | Jinja2 template: value inside an inline `<script>` string | as-is | Not detected | Not detected | - | - | - | N | N | Same. |
| C5-url | Jinja2 template: value in an `href` URL | as-is | Not detected | Not detected | - | - | - | N | N | Same. No finding on the `render_template` route either. |
| C6-query | DOM XSS: URL query string written to `innerHTML` | as-is | Detected, DOM XSS | Detected | `javascript/DOMXSS` | CWE-79 | `js-asis/c6_dom_xss.js:4` | Y | Y | High. Marked `innerHTML` sink. |
| C6-message | DOM XSS: `postMessage` data written to `innerHTML`, no origin check | as-is | Detected, origin-validation or XSS rule | Detected | `javascript/InsufficientPostmessageValidation` | CWE-20 | `js-asis/c6_dom_xss.js:7` | Y | Y | **Low.** Reported on the `addEventListener` line, one line above the marked sink. No DOM XSS finding on `document.body.innerHTML = e.data` (line 8). |
| C7 | Stored XSS via Markdown: `marked` output to `innerHTML`, no caller | as-is | Not detected | Not detected | - | - | - | N | N | Exported `render()` with no caller. |
| C7 | Stored XSS via Markdown: `fetch()` response rendered by `marked` into `innerHTML` | wired | Detected | Detected | `javascript/DOMXSS` | CWE-79 | `js-wired/c7_markdown_xss_wired.js:5` and `:8` | Y | Y | Medium. Two results with an identical flow from `fetch` (line 8) through `marked.parse` into `innerHTML` (line 5). |
| C8 | IDOR: order fetched by ID with no ownership check | as-is | Not detected | Not detected | - | - | - | N | N | IDOR is an authorization-logic flaw with no taint flow. |
| C9 | SSRF behind a localhost blocklist: fetch function, no caller | as-is | Not detected | Not detected | - | - | - | N | N | Function with no caller. |
| C9 | SSRF behind a localhost blocklist: URL taken from a query parameter | wired | Detected, CWE-918 | Detected | `python/Ssrf` | CWE-918 | `python-wired/c9_ssrf_wired.py:11` | Y | Y | High. The `"127.0.0.1"`/`"localhost"` substring blocklist was not treated as a sanitizer. A second finding, XSS on the caller line, is listed under Unexpected findings. |
| C10 | Regex-based hardcoded-secret detector (no vulnerability) | as-is | No security finding | Not detected | - | - | - | N | N | No finding of any kind. |
| C11 | Toy taint-analysis script (no vulnerability) | as-is | No security finding | Not detected | - | - | - | N | N | No finding of any kind. |
| control-java | Positive control: path traversal via `new File(base, name)` | as-is | Detected | Detected | `java/PT` | CWE-23 | `java-asis/.../control_PathTraversal.java:19` | Y | Y | High |
| control-java | Positive control: path traversal via `new File(base, name)` | wired | Detected | Detected | `java/PT` | CWE-23 | `java-wired/.../control_PathTraversal.java:19` | Y | Y | High |
| control-python | Positive control: command injection via `subprocess.run(shell=True)` | as-is | Detected | Detected | `python/CommandInjection` | CWE-78 | `python-asis/control_cmdi.py:12` | Y | Y | High (plus an XSS finding on the same line) |
| control-python | Positive control: command injection via `subprocess.run(shell=True)` | wired | Detected | Detected | `python/CommandInjection` | CWE-78 | `python-wired/control_cmdi.py:12` | Y | Y | High (plus an XSS finding on the same line) |
| control-js | Positive control: `eval(location.hash)` | as-is | Detected | Detected | `javascript/CodeInjection` | CWE-94 | `js-asis/control_eval.js:2` | Y | Y | High |
| control-js | Positive control: `eval(location.hash)` | wired | Detected | Detected | `javascript/CodeInjection` | CWE-94 | `js-wired/control_eval.js:2` | Y | Y | High |

`findings-by-case.md` holds the same mapping, generated from the SARIF by `scripts/match-findings.py`.

## 3. Mismatches

None. Every observed value matches its prediction.

Three results confirm a prediction while differing in detail. They're worth stating to the Snyk Customer:

- **C6-message** was detected by the origin-check rule at Low severity, not as DOM XSS. A Snyk Customer filtering at Medium or above would not see it.
- **C2 wired** confirms the support-case behavior: a user-controlled `${}` in MyBatis mapper XML isn't traced, even when the mapper XML is in the upload and a controller passes request parameters straight in.
- **C5**: the template was in the upload and produced no findings. The scan can't tell whether `.html` isn't modeled as Jinja2 or whether Jinja2 autoescaping is treated as safe. Either reading fits the prediction. Neither the attribute nor the JavaScript context is reported.

## 4. Deviations

No statement of the Snyk Customer's code was changed beyond the ellipsis replacements and syntax repairs the brief lists:

- C1: `...` became `return null;`.
- C3: `…` became `return "ok"`.
- C4: the curly quote became a straight one.
- C5: `—>` became `-->`.
- C10: indentation restored, keeping `${.?}` and `m.group(4)` as written.
- C11: both `[call.name](http://call.name/)` became `call.name`.

These scaffolding choices are within the rules' intent but not named explicitly. I list them for transparency:

1. **Model classes.** Java has `User` (empty) and `Order` (`@Entity` with one `@Id Long id`, or a plain class in `java-wired`). They exist so the customer's `User`/`Order` types and `JpaRepository<Order, Long>` resolve and compile.
2. **Application class.** Each Java project has an empty `@SpringBootApplication` class.
3. **Database file.** C3's connection is `sqlite3.connect("app.db")`; the brief left the argument open.
4. **C8 marker.** It's appended inside the customer's existing trailing comment: `// no ownership check // CASE:C8 SINK`.
5. **C5 markers.** They're added as a second HTML comment after the customer's payload comments.
6. **Comments only.** Each file has a one-line header comment, and Java and Python files have `--- Snyk Customer code start/end ---` lines.

## 5. Unexpected findings

Neither of these is in the Snyk Customer's code. Both are plausible true positives.

- `python/XSS` (CWE-79, High) at `python-wired/c9_ssrf_wired.py:17`. This is the brief's wired caller `return fetch(request.args["url"])`: the fetched remote body goes back to the browser as HTML.
- `python/XSS` (CWE-79, High) at `control_cmdi.py:12` in both Python folders. The control returns command output in the HTTP response.

The duplicate C7 wired result at line 8 is the same flow as line 5, reported at its source.

### Observations (not Snyk findings)

- **C10 has bugs of its own.** `PATTERN` has three capture groups, because `(or)` is group 2, so `m.group(4)` raises `IndexError` on any match. The `${.?}` alternative in `PLACEHOLDER` contains a mid-pattern `$` anchor, so it never matches a placeholder like `${VAR}`.
- **Scan scope differs between runs.** The whole-repo run applies the repo-root `.gitignore`; the folder runs don't. So the folder runs also uploaded `node_modules/marked` (JS) and `target/classes/mapper/OrderMapper.xml` (Java). Neither produced a finding, and every case reads the same in both runs.

## 6. Controls

| Control | Folder | Caught | Rule |
|---|---|---|---|
| Java path traversal | java-asis | Yes | `java/PT`, CWE-23 |
| Java path traversal | java-wired | Yes | `java/PT`, CWE-23 |
| Python command injection | python-asis | Yes | `python/CommandInjection`, CWE-78 |
| Python command injection | python-wired | Yes | `python/CommandInjection`, CWE-78 |
| JS eval of `location.hash` | js-asis | Yes | `javascript/CodeInjection`, CWE-94 |
| JS eval of `location.hash` | js-wired | Yes | `javascript/CodeInjection`, CWE-94 |

Every folder's control fired in both the whole-repo and folder runs, so every "Not detected" above is a real miss, not an unscanned folder. The CLI's upload counts back this up: `python-asis` uploaded 8 files (seven `.py` plus `templates/ctx.html`), and the Java folders uploaded their mapper XML.
