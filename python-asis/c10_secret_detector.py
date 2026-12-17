# CASE:C10 Hardcoded-secret detector (no sink). Snyk Customer code verbatim except restored indentation.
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
