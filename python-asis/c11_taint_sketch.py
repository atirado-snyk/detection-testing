# CASE:C11 Taint-analysis sketch (no sink). Snyk Customer code verbatim except "[call.name](http://call.name/)" -> "call.name" (x2).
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
            if call.name in SINKS and any(a in tainted for a in call.arg_variables()):
                findings.append((stmt.line, call.name))
    return findings
