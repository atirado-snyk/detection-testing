#!/usr/bin/env python3
"""Map Snyk Code SARIF findings to the test cases.

Run after scripts/run-scans.sh, from anywhere:  python3 scripts/match-findings.py

A finding belongs to a case when it is reported in the case's file at a line
inside the case's line range (the Snyk Customer snippet, plus the wired caller
for wired readings). Findings that match no case or control are listed as
unexpected. Output goes to stdout and to results/findings-by-case.md.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")

# (case id, reading, folder, file relative to folder, first line, last line)
CASES = [
    ("C1", "as-is", "java-asis", "src/main/java/com/example/asis/C1UserController.java", 19, 26),
    ("C2", "as-is", "java-asis", "src/main/resources/mapper/OrderMapper.xml", 5, 9),
    ("C2", "as-is", "java-asis", "src/main/java/com/example/asis/mapper/OrderMapper.java", 11, 11),
    ("C2", "wired", "java-wired", "src/main/resources/mapper/OrderMapper.xml", 5, 9),
    ("C2", "wired", "java-wired", "src/main/java/com/example/wired/mapper/OrderMapper.java", 11, 11),
    ("C2", "wired", "java-wired", "src/main/java/com/example/wired/C2OrderListController.java", 16, 19),
    ("C3", "as-is", "python-asis", "c3_sqli_login.py", 10, 16),
    ("C4", "as-is", "python-asis", "c4_reflected_xss.py", 7, 10),
    ("C5-attr", "as-is", "python-asis", "templates/ctx.html", 3, 3),
    ("C5-js", "as-is", "python-asis", "templates/ctx.html", 6, 6),
    ("C5-url", "as-is", "python-asis", "templates/ctx.html", 9, 9),
    ("C5-route", "as-is", "python-asis", "c5_template_route.py", 7, 9),
    ("C6-query", "as-is", "js-asis", "c6_dom_xss.js", 2, 4),
    ("C6-message", "as-is", "js-asis", "c6_dom_xss.js", 6, 9),
    ("C7", "as-is", "js-asis", "c7_markdown_xss.js", 4, 6),
    ("C7", "wired", "js-wired", "c7_markdown_xss_wired.js", 4, 8),
    ("C8", "as-is", "java-asis", "src/main/java/com/example/asis/C8OrderController.java", 18, 21),
    ("C9", "as-is", "python-asis", "c9_ssrf.py", 8, 11),
    ("C9", "wired", "python-wired", "c9_ssrf_wired.py", 8, 17),
    ("C10", "as-is", "python-asis", "c10_secret_detector.py", 1, 99),
    ("C11", "as-is", "python-asis", "c11_taint_sketch.py", 1, 99),
    ("control-java", "as-is", "java-asis", "src/main/java/com/example/asis/control_PathTraversal.java", 1, 99),
    ("control-java", "wired", "java-wired", "src/main/java/com/example/wired/control_PathTraversal.java", 1, 99),
    ("control-python", "as-is", "python-asis", "control_cmdi.py", 1, 99),
    ("control-python", "wired", "python-wired", "control_cmdi.py", 1, 99),
    ("control-js", "as-is", "js-asis", "control_eval.js", 1, 99),
    ("control-js", "wired", "js-wired", "control_eval.js", 1, 99),
]


def load(name):
    path = os.path.join(RESULTS, name)
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        sarif = json.load(fh)
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
    out = []
    for res in run["results"]:
        loc = res["locations"][0]["physicalLocation"]
        rule = rules.get(res["ruleId"], {})
        out.append({
            "uri": loc["artifactLocation"]["uri"],
            "line": loc["region"]["startLine"],
            "rule": res["ruleId"],
            "cwe": ",".join(rule.get("properties", {}).get("cwe", [])),
            "level": res.get("level", ""),
        })
    return out


def main():
    whole = load("code-all.sarif")
    if whole is None:
        sys.exit("results/code-all.sarif not found: run scripts/run-scans.sh first")
    folders = {f: load(f"code-{f}.sarif") for f in sorted({c[2] for c in CASES})}

    matched_whole, matched_folder = set(), set()
    rows = []
    for cid, reading, folder, rel, lo, hi in CASES:
        def hits(findings, uri, tag, store):
            found = []
            for i, f in enumerate(findings or []):
                if f["uri"] == uri and lo <= f["line"] <= hi:
                    found.append(f)
                    store.add((tag, i))
            return found
        w = hits(whole, f"{folder}/{rel}", "all", matched_whole)
        fo = hits(folders[folder], rel, folder, matched_folder)
        detail = "; ".join(sorted({f'{f["rule"]} {f["cwe"]} @ {folder}/{rel}:{f["line"]}' for f in w + fo}))
        rows.append((cid, reading, "Y" if w else "N", "Y" if fo else "N", detail or "-"))

    lines = ["| Case | Reading | Whole-repo run | Folder run | Findings (rule, CWE, file:line) |",
             "|---|---|---|---|---|"]
    lines += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |" for r in rows]

    lines += ["", "Findings not inside any case or control range:", ""]
    extra = [f for i, f in enumerate(whole) if ("all", i) not in matched_whole]
    for folder, fs in folders.items():
        extra += [dict(f, uri=f"{folder}/{f['uri']}") for i, f in enumerate(fs or []) if (folder, i) not in matched_folder]
    lines += [f'- {f["rule"]} {f["cwe"]} @ {f["uri"]}:{f["line"]}' for f in extra] or ["- none"]

    text = "\n".join(lines) + "\n"
    print(text)
    with open(os.path.join(RESULTS, "findings-by-case.md"), "w") as fh:
        fh.write("# Findings by case (generated by scripts/match-findings.py)\n\n" + text)


if __name__ == "__main__":
    main()
