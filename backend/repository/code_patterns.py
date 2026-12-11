"""Line-pattern security checks for first-party code in non-Python languages."""

from __future__ import annotations

import re

from backend.repository.code_issues import SecurityIssue, snippet, suppressed
from backend.risk.confidence import FIRM, TENTATIVE

SQL = r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b"
JS = frozenset({"JavaScript", "TypeScript"})
JVM = frozenset({"Java", "Kotlin", "Scala"})

# (languages, rule, pattern, message, confidence)
PATTERNS: tuple[tuple[frozenset[str], str, re.Pattern[str], str, str], ...] = tuple(
    (languages, rule, re.compile(pattern, re.IGNORECASE), message, confidence)
    for languages, rule, pattern, message, confidence in (
        (JS, "REPO-SEC-001", r"\.(?:query|execute|raw|run|all|prepare)\s*\(\s*`[^`]*" + SQL + r"[^`]*\$\{",
         "SQL statement built with a template literal is passed to a query call.", FIRM),
        (JS, "REPO-SEC-001", r"\.(?:query|execute|raw)\s*\(\s*[\"'][^\"']*" + SQL + r"[^\"']*[\"']\s*\+",
         "SQL statement built by string concatenation is passed to a query call.", FIRM),
        (JS, "REPO-SEC-002", r"(?:(?<![.\w$])|child_process\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)\"'`,]*\+)",
         "Shell command built at runtime is passed to `child_process.exec`.", FIRM),
        (JS, "REPO-SEC-003", r"(?<![.\w$])eval\s*\(\s*(?![\"'`][^\"'`]*[\"'`]\s*\))[^)]",
         "`eval` runs code that is built at runtime.", FIRM),
        (JS, "REPO-SEC-003", r"\bnew\s+Function\s*\(", "`new Function` compiles code from a string.", TENTATIVE),
        (JS, "REPO-SEC-004", r"require\s*\(\s*[\"']node-serialize[\"']\s*\)",
         "`node-serialize` can execute functions embedded in serialized data.", FIRM),
        (JS, "REPO-SEC-007", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0",
         "TLS certificate validation is disabled.", FIRM),
        (JS, "REPO-SEC-009",
         r"\b(?:fetch|axios\.(?:get|post|put|patch|delete|request)|got|request|https?\.request)\s*\(\s*(?:req|request)\.(?:query|params|body|headers|hostname|originalUrl)\b",
         "Request-controlled data is passed directly to an outbound HTTP URL argument.", TENTATIVE),
        (JS, "REPO-SEC-010",
         r"\b(?:nunjucks\.renderString|ejs\.render|pug\.render|Handlebars\.compile|Mustache\.render)\s*\(\s*(?:req|request)\.(?:query|params|body)\b",
         "Request-controlled data is compiled as server-side template source.", TENTATIVE),
        (JVM, "REPO-SEC-001",
         r"\b(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement|createQuery|createNativeQuery|queryForList|queryForObject|query)\s*\(\s*\"[^\"]*"
         + SQL + r"[^\"]*\"\s*\+",
         "SQL statement built by string concatenation is passed to a query call.", FIRM),
        (JVM, "REPO-SEC-002", r"Runtime\.getRuntime\(\)\.exec\s*\((?!\s*\"[^\"]*\"\s*\))|new\s+ProcessBuilder\s*\([^)]*\+",
         "Process command is built at runtime.", FIRM),
        (JVM, "REPO-SEC-004", r"new\s+ObjectInputStream\s*\(|new\s+XMLDecoder\s*\(|\.enableDefaultTyping\s*\(",
         "Java native or polymorphic deserialization can instantiate attacker-chosen classes.", TENTATIVE),
        (JVM, "REPO-SEC-007", r"NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy",
         "TLS hostname or certificate validation is disabled.", FIRM),
        (JVM, "REPO-SEC-009",
         r"(?:new\s+URL|\.openConnection|(?:getForObject|getForEntity|exchange)|\.uri)\s*\(\s*request\.getParameter",
         "Request-controlled data is used to construct an outbound HTTP destination.", TENTATIVE),
        (JVM, "REPO-SEC-010",
         r"Velocity\.evaluate\s*\([^,]*,[^,]*,[^,]*,\s*request\.getParameter|TemplateEngine\.process\s*\(\s*request\.getParameter",
         "Request-controlled data is passed as server-side template source.", TENTATIVE),
        (frozenset({"C#"}), "REPO-SEC-001",
         r"new\s+(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite)Command\s*\(\s*(?:\$\"[^\"]*\{|\"[^\"]*\"\s*\+)|\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(\s*(?:\$\"|\"[^\"]*\"\s*\+)",
         "SQL statement built with interpolation or concatenation is passed to a command.", FIRM),
        (frozenset({"C#"}), "REPO-SEC-002", r"(?:Process\.Start|new\s+ProcessStartInfo)\s*\([^)]*(?:\+|\$\")",
         "Process command is built at runtime.", TENTATIVE),
        (frozenset({"C#"}), "REPO-SEC-004",
         r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter|ObjectStateFormatter)\b|TypeNameHandling\.(?:All|Auto|Objects)",
         "This .NET serializer can instantiate attacker-chosen types.", FIRM),
        (frozenset({"C#"}), "REPO-SEC-007",
         r"(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback)\s*=.*=>\s*true|DangerousAcceptAnyServerCertificateValidator",
         "TLS certificate validation is disabled.", FIRM),
        (frozenset({"C#"}), "REPO-SEC-009",
         r"(?:GetAsync|PostAsync|SendAsync|WebRequest\.Create)\s*\(\s*Request\.(?:Query|Form|Headers|Host)",
         "Request-controlled data is passed directly to an outbound HTTP destination.", TENTATIVE),
        (frozenset({"C#"}), "REPO-SEC-010",
         r"(?:RunCompile|Compile)\s*\([^)]*Request\.(?:Query|Form)",
         "Request-controlled data is compiled as server-side template source.", TENTATIVE),
        (frozenset({"Go"}), "REPO-SEC-001",
         r"\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\([^)]*(?:fmt\.Sprintf\s*\(\s*\"[^\"]*" + SQL + r"|\"[^\"]*" + SQL + r"[^\"]*\"\s*\+)",
         "SQL statement built with fmt.Sprintf or concatenation is passed to a query call.", FIRM),
        (frozenset({"Go"}), "REPO-SEC-002",
         r"exec\.Command(?:Context)?\s*\([^)]*\"(?:sh|bash|cmd|/bin/sh|/bin/bash)\"\s*,\s*\"(?:-c|/c)\"\s*,\s*(?!\"[^\"]*\"\s*\))",
         "Shell command built at runtime is passed to `sh -c`.", FIRM),
        (frozenset({"Go"}), "REPO-SEC-007", r"InsecureSkipVerify\s*:\s*true", "TLS certificate validation is disabled.", FIRM),
        (frozenset({"Go"}), "REPO-SEC-009",
         r"(?:http\.(?:Get|Post|Head)|client\.(?:Get|Post))\s*\(\s*(?:r|req)\.URL\.Query\(\)\.Get\(|http\.NewRequest(?:WithContext)?\s*\([^,]*,\s*(?:r|req)\.URL\.Query\(\)\.Get\(",
         "Request-controlled data is passed directly to an outbound HTTP URL argument.", TENTATIVE),
        (frozenset({"Go"}), "REPO-SEC-010",
         r"template\.(?:New|Must)\s*\([^)]*\)\.Parse\s*\(\s*(?:r|req)\.FormValue\(",
         "Request-controlled data is parsed as server-side template source.", TENTATIVE),
        (frozenset({"PHP"}), "REPO-SEC-001",
         r"(?:->query|mysqli?_query|pg_query)\s*\([^;]*[\"'][^\"']*" + SQL + r"[^\"']*(?:\$\w|[\"']\s*\.)",
         "SQL statement built from variables is passed to a query call.", FIRM),
        (frozenset({"PHP"}), "REPO-SEC-002", r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$\w",
         "Shell command built from variables is executed.", FIRM),
        (frozenset({"PHP"}), "REPO-SEC-003", r"\b(?:eval|assert)\s*\(\s*\$|preg_replace\s*\(\s*[\"'][^\"']*/e[\"']",
         "Code built from variables is evaluated.", FIRM),
        (frozenset({"PHP"}), "REPO-SEC-004", r"\bunserialize\s*\(\s*\$", "`unserialize` on variable data can instantiate objects.", FIRM),
        (frozenset({"PHP"}), "REPO-SEC-007", r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b",
         "TLS certificate validation is disabled.", FIRM),
        (frozenset({"PHP"}), "REPO-SEC-009",
         r"(?:curl_init|file_get_contents|fopen|wp_remote_get|wp_remote_post)\s*\(\s*\$_(?:GET|POST|REQUEST)\b",
         "Request-controlled data is passed directly to an outbound URL or stream.", TENTATIVE),
        (frozenset({"PHP"}), "REPO-SEC-010",
         r"(?:createTemplate|renderString)\s*\(\s*\$_(?:GET|POST|REQUEST)\b",
         "Request-controlled data is compiled as server-side template source.", TENTATIVE),
        (frozenset({"Ruby"}), "REPO-SEC-001", r"\.(?:where|find_by_sql|execute|order|joins)\s*\(?\s*\"[^\"]*#\{",
         "SQL fragment built with string interpolation.", FIRM),
        (frozenset({"Ruby"}), "REPO-SEC-002", r"\b(?:system|exec|spawn)\s*\(?\s*\"[^\"]*#\{|`[^`]*#\{|%x\{[^}]*#\{",
         "Shell command built with string interpolation.", FIRM),
        (frozenset({"Ruby"}), "REPO-SEC-004", r"\bMarshal\.load\b|\bYAML\.load\s*\((?![^)]*permitted)",
         "This deserializer can instantiate arbitrary objects.", FIRM),
        (frozenset({"Ruby"}), "REPO-SEC-007", r"VERIFY_NONE", "TLS certificate validation is disabled.", FIRM),
        (frozenset({"Ruby"}), "REPO-SEC-009",
         r"(?:URI\.open|Net::HTTP\.(?:get|post))\s*\(?\s*(?:params\s*\[|URI\(\s*params\s*\[)",
         "Request-controlled data is passed directly to an outbound HTTP destination.", TENTATIVE),
        (frozenset({"Ruby"}), "REPO-SEC-010",
         r"ERB\.new\s*\(?\s*params\s*\[|render\s+inline:\s*params\s*\[",
         "Request-controlled data is compiled as server-side template source.", TENTATIVE),
    )
)

_COMMENT = re.compile(r"^\s*(?://|/\*|\*|#(?!\{))")


_SOURCE_SINK_DETAILS = {
    "REPO-SEC-009": "outbound HTTP destination",
    "REPO-SEC-010": "server-side template compiler",
}


def _pattern_details(rule_id: str, number: int) -> dict[str, object]:
    sink = _SOURCE_SINK_DETAILS.get(rule_id)
    if sink is None:
        return {}
    return {
        "source_line": number,
        "source_api": "request query/parameter/body",
        "sink_line": number,
        "sink": sink,
        "analysis": "same-line source-to-sink heuristic",
    }


def _first_matching_pattern(line: str, rules):
    for rule in rules:
        if rule[2].search(line):
            return rule
    return None


def _line_pattern_issue(path: str, number: int, line: str, rules):
    if _COMMENT.match(line) or suppressed(line):
        return None
    rule = _first_matching_pattern(line, rules)
    if rule is None:
        return None
    _, rule_id, _, message, confidence = rule
    return SecurityIssue(
        rule_id,
        path,
        number,
        message,
        snippet(line),
        confidence,
        _pattern_details(rule_id, number),
    )


def _mendix_xpath_issues(path: str, text: str, language: str) -> list[SecurityIssue]:
    """Detect concatenated XPath variables passed to Mendix Core query APIs.

    This is a same-file assignment-to-sink heuristic. It does not prove input
    taint or follow interprocedural flows, so the result is deliberately tentative.
    """
    if language not in JVM:
        return []
    lines = text.splitlines()
    assignments: dict[str, tuple[int, str]] = {}
    assignment_pattern = re.compile(
        r'\\b(?:String|var)\\s+(?P<name>[A-Za-z_]\\w*)\\s*=\\s*["\\']/{1,2}["\\']\\s*\\+'
    )
    sink_pattern = re.compile(
        r"\\bretrieveXPathQuery(?:Async)?\\s*\\(\\s*[^,]+,\\s*(?P<name>[A-Za-z_]\\w*)"
    )
    issues = []
    for number, line in enumerate(lines, start=1):
        if _COMMENT.match(line) or suppressed(line):
            continue
        assignment = assignment_pattern.search(line)
        if assignment:
            assignments[assignment.group("name")] = (number, line)
        sink = sink_pattern.search(line)
        if not sink:
            continue
        variable = sink.group("name")
        source = assignments.get(variable)
        if source is None:
            continue
        source_line, source_text = source
        issues.append(SecurityIssue(
            "REPO-SEC-011",
            path,
            source_line,
            "Mendix XPath query text is assembled with string concatenation and passed to a Core XPath query API; untrusted values may alter the query.",
            snippet(source_text),
            TENTATIVE,
            {
                "source_line": source_line,
                "source_api": "string concatenation into XPath expression",
                "sink_line": number,
                "sink": "Mendix Core.retrieveXPathQuery",
                "analysis": "same-file variable assignment-to-sink heuristic",
            },
        ))
    return issues


def pattern_issues(path: str, text: str, language: str) -> list[SecurityIssue]:
    rules = [rule for rule in PATTERNS if language in rule[0]]
    issues = [
        issue
        for number, line in enumerate(text.splitlines(), start=1)
        if (issue := _line_pattern_issue(path, number, line, rules)) is not None
    ] if rules else []
    issues.extend(_mendix_xpath_issues(path, text, language))
    return issues
