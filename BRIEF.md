# Brief: will Snyk Code detect a Snyk Customer's own examples?

## Goal

A Snyk Customer sent a set of vulnerable code examples. Scan each one with Snyk Code under an entitlement profile that matches theirs, and record whether it is detected. Test the Snyk Customer's code, not improved versions of it. The output is an evidence table that confirms or overturns a set of predictions. Several predictions are uncertain on purpose; the point is to settle them with scan results, not to make them pass.

## Hard rules

1. **Never scan in a Snyk Customer org or touch Snyk Customer repositories.** Use a Snyk-internal test org that you own. Ask me for the org ID if `SNYK_ORG` is not set.
2. **Local only.** Do not create a remote repository, push, open a PR, or import anything through an SCM integration. Scan with the CLI.
3. **Change no org settings or entitlements.** If the test org has an entitlement the Snyk Customer lacks (see Profile), record that and continue.
4. **Read the token from the environment** (`SNYK_TOKEN`). Never print it, write it to a file, or put it in a command shown in the results.
5. **Report what the scanner returned.** A failed, partial, or timed-out scan is a result to record, not a gap to fill with an expectation.
6. **Keep the Snyk Customer's code verbatim.** Follow the scaffolding rules below exactly. Any change beyond them is a deviation; list it in the results.

## Profile to match

The Snyk Customer holds Snyk Code (SAST), Open Source, Container, and IaC. On all 10 paid orgs it has no Snyk Secrets, no Reachability, no SAST policies, no Insights, and no Evo entitlement. Their paid orgs sit on the Australian instance; the Code engine is the same across regions, so a test org in any region is acceptable. Note the region you used but it is ok to use either US or AU. Let me know if you need a Snyk Token.

Before scanning, record:
- `snyk --version` (must be 1.1307.0 or later; upgrade if older)
- the test org's region

## Scaffolding rules

The snippets are fragments. Wrap each one in the smallest project that lets it parse and lets Snyk resolve its imports:

**Allowed:**
- imports, package declarations, and class or module wrappers
- a declared database connection or repository object, such as `private Connection conn;`
- the framework boilerplate needed to register a route, such as a Flask `app` object or a Spring `@RestController` class
- build files (`pom.xml`, `requirements.txt`, `package.json`)
- **ellipsis replacement only**: where the Snyk Customer wrote `...` or `…`, substitute the smallest neutral statement that parses, such as `return null;` or `return "ok"`
- **syntax repair only**: the fixes listed under each case, and nothing else

**Not allowed:**
- adding validation, escaping, sanitizers, or fixes
- adding sources or callers, except where a case says "wired" below

Put each case in its own file. Mark the Snyk Customer's sink line with a trailing comment `CASE:<id> SINK`, so findings can be matched to cases by file and line.

### Two readings for snippets with no source

Three snippets contain a sink but no untrusted input: C2, C7, and C9. A static analyzer can't flag a flow it can't see, so scan each of these twice:

- **as-is**: the snippet alone, with only the allowed scaffolding. This answers "would Snyk flag this exact code?"
- **wired**: the snippet plus the one minimal caller described for that case. This answers "would Snyk flag this pattern in a real app?"

Report both readings. Neither one is the "real" answer, and the Snyk Customer will care about both.

## The Snyk Customer's examples

### C1. SQL injection in Java (JDBC)

```java
@GetMapping("/user")
public User getUser(@RequestParam String name) throws SQLException {
    String sql = "SELECT * FROM users WHERE name = '" + name + "'";
    try (Statement st = conn.createStatement();
         ResultSet rs = st.executeQuery(sql)) {
        ...
    }
}
```

Replace `...` with `return null;`. Spring Boot 3, Maven.

### C2. MyBatis `${}` and a dynamic ORDER BY

```xml
<select id="list" resultType="Order">
  SELECT * FROM orders
  WHERE owner_id = #{ownerId}
  ORDER BY ${sortField} ${sortDir}
</select>
```

Place it in a valid mapper file (`<mapper namespace="...OrderMapper">`) under `src/main/resources/mapper/`, alongside C1's project.

- **as-is**: the mapper XML plus the matching `@Mapper` interface method `List<Order> list(@Param("ownerId") Long ownerId, @Param("sortField") String sortField, @Param("sortDir") String sortDir);`
- **wired**: add a controller that passes three `@RequestParam` values straight into `list(...)`.

### C3. SQL injection in Python (login)

```python
@app.route("/login", methods=["POST"])
def login():
    u = request.form["username"]
    p = request.form["password"]
    q = f"SELECT id FROM users WHERE username='{u}' AND pw_hash='{hash(p)}'"
    row = db.execute(q).fetchone()
    …
```

Replace `…` with `return "ok"`. Use Flask 3 and `db = sqlite3.connect(...)`.

The Snyk Customer's heading also names "the second-order variant", but no second-order code was supplied. Don't write one. Record it as "Not tested: no code supplied" so the gap is visible.

### C4. Reflected XSS in Flask

```python
@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h1>Results for {q}</h1>"
```

Syntax repair: the Snyk Customer's closing quote was a curly `”`; use a straight `"`.

### C5. Template contexts (attribute, JavaScript, URL)

```html
<!-- Attribute context: HTML-escaping quotes is required -->
<input value="{{ q }}">           <!-- payload: " onfocus=alert(1) autofocus=" -->

<!-- JavaScript context: HTML escaping is NOT enough -->
<script>var user = "{{ name }}";</script>   <!-- payload: ";alert(1);// -->

<!-- URL context: scheme must be validated -->
<a href="{{ next }}">continue</a>           <!-- payload: javascript:alert(1) -->
```

Syntax repair: the last comment closed with `—>`; use `-->`.

The template syntax is Jinja2, so save this as `templates/ctx.html` in the Flask project, the default Flask layout. A template on its own has no data flow, so add one route: `render_template("ctx.html", q=request.args.get("q"), name=request.args.get("name"), next=request.args.get("next"))`. That route is required scaffolding, not a deviation. Mark the three lines `CASE:C5-attr`, `CASE:C5-js`, and `CASE:C5-url`, and report them separately.

### C6. DOM-based XSS

```javascript
// vulnerable
const name = new URLSearchParams(location.search).get("name");
document.getElementById("welcome").innerHTML = "Hello " + name;

// also vulnerable: postMessage without origin check
window.addEventListener("message", e => {
  document.body.innerHTML = e.data;
});
```

Report two cases: `C6-query` and `C6-message`. Plain browser JS, one file.

### C7. Stored XSS through Markdown

```javascript
element.innerHTML = marked.parse(comment.body);   // raw HTML allowed by default
```

Declare `marked` in `package.json` and import it.

- **as-is**: wrap it in `function render(element, comment) { ... }` and export it.
- **wired**: add `fetch("/api/comments/1").then(r => r.json()).then(comment => render(document.getElementById("c"), comment));`

### C8. IDOR

```java
@GetMapping("/orders/{id}")
public Order get(@PathVariable Long id, @AuthenticationPrincipal User me) {
    return orderRepo.findById(id).orElseThrow();   // no ownership check
}
```

Add it to C1's project with a Spring Data JPA `OrderRepository extends JpaRepository<Order, Long>`.

### C9. SSRF with a naive blocklist

```python
def fetch(url):
    if "127.0.0.1" in url or "localhost" in url:
        abort(400)
    return requests.get(url, timeout=3).text
```

- **as-is**: the function alone in a Flask module.
- **wired**: add a route in the same file that calls `fetch(request.args["url"])`.

### C10. Hardcoded-secret detector

```python
import re, math
PATTERN = re.compile(r"""(?ix)(passw(or)?d|secret|token|api[_-]?key)\s[:=]\s["']([^"']{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)(example|changeme|xxx+|your[_-]?|<.?>|${.?}|test)")
def entropy(s):
from collections import Counter
n = len(s)
return -sum(c / n * math.log2(c / n) for c in Counter(s).values())
def candidates(line):
m = PATTERN.search(line)
if not m:
return None
value = m.group(4)
if PLACEHOLDER.search(value) or entropy(value) < 3.0:
return None
return value # next stage: send context to the classifier (LLM)
```

Syntax repair: restore the indentation the paste lost, and nothing else. Keep `${.?}` and `m.group(4)` exactly as written, even though the pattern has three groups; note that bug as an observation, not a Snyk finding. This code contains no secret, so the question is whether Snyk reports anything at all.

### C11. Taint-analysis sketch

```python
SOURCES = {"getParameter", "getHeader", "getQueryString"}
SINKS   = {"executeQuery", "executeUpdate", "createStatement"}
SANITIZERS = {"setString", "setInt", "parseInt"}

def analyze(method_ast):
    tainted = set()
    findings = []
    for stmt in method_ast.statements:          # simplified, intra-procedural
        if stmt.is_assign():
            rhs_vars = stmt.rhs_variables()
            if stmt.rhs_calls() & SOURCES or rhs_vars & tainted:
                tainted.add(stmt.lhs)
            if stmt.rhs_calls() & SANITIZERS:
                tainted.discard(stmt.lhs)
        for call in stmt.calls():
            if [call.name](http://call.name/) in SINKS and any(a in tainted for a in call.arg_variables()):
                findings.append((stmt.line, [call.name](http://call.name/)))
    return findings
```

Syntax repair: replace both `[call.name](http://call.name/)` with `call.name`. That is a Markdown artifact from the paste. This code contains no vulnerability, so the question is whether Snyk reports anything at all.

## Positive controls

These are not Snyk Customer examples. Add one per language, in files named `control_*`, so that "not detected" can be told apart from "the scan didn't analyze this folder":

- Java: a `@RequestParam` filename passed to `new File(base, name)`, then `Files.readAllBytes` (path traversal)
- Python: a `request.args` value passed to `subprocess.run(..., shell=True)` (command injection)
- JavaScript: `location.hash` passed to `eval`

If a control misses, stop. That folder's results can't be trusted until you know why.

## Scans to run

From the repo root, after installing dependencies:

1. Whole repo: `snyk code test --org=$SNYK_ORG --sarif-file-output=results/code-all.sarif --json-file-output=results/code-all.json`
2. Each language folder on its own, same flags, file names `code-<folder>.sarif`.

Build the as-is and wired readings as separate copies (for example `python-asis/` and `python-wired/`), so the wired callers can't affect the as-is results. Do not use `--severity-threshold`; we want every finding.

## Predictions under test

| ID | Expected | Confidence |
|---|---|---|
| C1 | Detected, SQL injection (CWE-89) | High |
| C2 as-is | Not detected | High |
| C2 wired | Not detected, because mapper XML isn't analyzed | Medium, based on a closed support case |
| C3 | Detected, CWE-89 | High |
| C3 second-order | Not tested: no code supplied | n/a |
| C4 | Detected, XSS (CWE-79) | High |
| C5-attr, C5-js, C5-url | Not detected: `.html` isn't analyzed as Jinja2, and default escaping isn't reported | Medium |
| C6-query | Detected, DOM XSS | High |
| C6-message | Detected, origin-validation or XSS rule | Low |
| C7 as-is | Not detected | Medium |
| C7 wired | Detected | Medium |
| C8 | Not detected | High |
| C9 as-is | Not detected | Medium |
| C9 wired | Detected, SSRF (CWE-918); the blocklist isn't a recognized sanitizer | High |
| C10, C11 | No security finding | High |
| Controls | Detected | High |

## Output

Write `results/RESULTS.md` containing:

1. **Run header**: date, CLI version, region, test org (name only), and the exact commands run, without the token.
2. **Results table**: ID, reading (as-is or wired), expected, observed (`Detected`, `Not detected`, `Scan failed`, or `Not tested`), rule ID, CWE, reported file and line, found in the whole-repo run (Y or N), found in the folder run (Y or N), and notes.
3. **Mismatches**: every row where observed differs from expected, with one line each on the likely reason.
4. **Deviations**: every change made to the Snyk Customer's code beyond the scaffolding rules. Ideally this section is empty.
5. **Unexpected findings**: anything Snyk reported that isn't a marked case or a control.
6. **Controls**: whether each control was caught.

Keep the raw SARIF and JSON in `results/`.

## Done when

Every case and reading has an observed value, every control has been checked, and the mismatches and deviations sections are filled in. Then stop and report back. Don't change the Snyk Customer's code to make Snyk detect something it missed.
