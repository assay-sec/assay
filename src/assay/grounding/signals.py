"""Assay's own lexical signal table (grounding S2, criterion 18): per language and per label, one
pattern that says "a line near the finding looks like this". The result is a label and a line
number, never the line itself. Python, JavaScript/TypeScript, Java and Go only.

The table is written for Assay from the plan's closed label list; it is deliberately small and
weak. A hint is a pointer for a reader, never a verdict."""

from __future__ import annotations

import re

WINDOW = 40  # lines on each side of the finding's line
PER_CLASS = 5
MAX_LINE = 4000  # characters; a longer line (minified or hostile) carries no hint (review P1)

CLASSES: dict[str, tuple[str, ...]] = {
    "entry_point": ("http_route", "cli_arg", "env_read"),
    "source": ("request_param", "file_read", "user_input"),
    "sink": (
        "sql_exec",
        "shell_exec",
        "file_write",
        "deserialize",
        "template_render",
        "outbound_request",
        "dynamic_eval",
    ),
    "mitigation": ("parameterized_query", "escape_call", "path_normalize", "allowlist_check"),
}

LANGUAGES = {
    ".py": "python",
    ".js": "js",
    ".jsx": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".java": "java",
    ".go": "go",
}

COMMENT_STARTS = {
    "python": ("#",),
    "js": ("//", "/*", "*"),
    "java": ("//", "/*", "*"),
    "go": ("//", "/*", "*"),
}

_ALLOW = r"allow_?list|white_?list|\ballowed_\w+|\bALLOWED_\w+"

_RAW: dict[str, dict[str, str]] = {
    "python": {
        "http_route": r"@\w+(?:\.\w+)*\.(?:route|get|post|put|delete|patch)\(|\b(?:re_)?path\(\s*r?[\"']",
        "cli_arg": r"\bargparse\.|\bsys\.argv\b|@click\.(?:command|group|option|argument)|\btyper\.",
        "env_read": r"\bos\.environ\b|\bos\.getenv\(|\bgetenv\(",
        "request_param": r"\brequest\.(?:args|form|values|json|GET|POST|data|files|cookies|headers|query_params|get_json)\b",
        "file_read": r"\bopen\(|\.read_text\(|\.read_bytes\(",
        "user_input": r"\binput\(|\bsys\.stdin\b",
        "sql_exec": r"\.execute(?:many|script)?\(|\.raw\(|\bRawSQL\(",
        "shell_exec": r"\bos\.(?:system|popen)\(|\bsubprocess\.\w+\(|shell\s*=\s*True",
        "file_write": r"\.write(?:_text|_bytes)?\(|\bopen\([^)]*,\s*[\"'][wax]",
        "deserialize": r"\bpickle\.loads?\(|\byaml\.load\(|\bmarshal\.loads?\(|\bjsonpickle\.decode\(|\bshelve\.open\(",
        "template_render": r"\brender_template_string\(|\bTemplate\(|\.render\(|\bMarkup\(|\bmark_safe\(",
        "outbound_request": r"\brequests\.(?:get|post|put|delete|head|patch|request)\(|\burlopen\(|\bhttpx\.|\burllib\.request\b|\baiohttp\.",
        "dynamic_eval": r"\beval\(|\bexec\(|\bcompile\(|\b__import__\(",
        "parameterized_query": r"\.execute\(\s*[\"'][^\"']*(?:%s|\?|:\w+)[^\"']*[\"']\s*,|\bbindparam\(|\bparams\s*=",
        "escape_call": r"\bescape\(|\bhtml\.escape\(|\bshlex\.quote\(|\bbleach\.clean\(|\bquote\(|\bsanitize",
        "path_normalize": r"\bos\.path\.(?:abspath|realpath|normpath)\(|\.resolve\(|\bsecure_filename\(",
        "allowlist_check": _ALLOW,
    },
    "js": {
        "http_route": r"\b(?:app|router|server|fastify)\.(?:get|post|put|delete|patch|all|use)\(|@(?:Get|Post|Put|Delete|Patch|Controller)\(|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b",
        "cli_arg": r"\bprocess\.argv\b|\bcommander\b|\byargs\b|\bminimist\b",
        "env_read": r"\bprocess\.env\b",
        "request_param": r"\breq\.(?:query|params|body|headers|cookies)\b|\brequest\.(?:query|params|body|headers)\b|\bsearchParams\.get\(|@(?:Query|Param|Body)\(",
        "file_read": r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream)\(",
        "user_input": r"\breadline\b|\bprompt\(|\bprocess\.stdin\b|\bdocument\.(?:location|cookie|URL)\b|\blocation\.(?:search|hash)\b",
        "sql_exec": r"\.(?:query|execute|raw|queryRaw|queryRawUnsafe|executeRawUnsafe)\(",
        "shell_exec": r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync|execFile)\(",
        "file_write": r"\bfs(?:\.promises)?\.(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\(",
        "deserialize": r"\bunserialize\(|\bnode-serialize\b|\byaml\.load\(|\bdeserialize\(",
        "template_render": r"\.render\(|\binnerHTML\b|\bouterHTML\b|\bdangerouslySetInnerHTML\b|\binsertAdjacentHTML\(|\bdocument\.write\(|\bHandlebars\.compile\(",
        "outbound_request": r"\bfetch\(|\baxios[.(]|\bhttps?\.(?:get|request)\(|\bgot\(|\bXMLHttpRequest\b|\bsuperagent\b",
        "dynamic_eval": r"\beval\(|\bnew\s+Function\(|\bvm\.run\w*\(|\bsetTimeout\(\s*[\"'`]",
        "parameterized_query": r"\.query\([^)]*,\s*\[|\.prepare\(|\bbindings\b|\$1\b",
        "escape_call": r"\bescape\(|\bescapeHtml\(|\bencodeURIComponent\(|\bDOMPurify\b|\bsanitize|\bvalidator\.escape\(",
        "path_normalize": r"\bpath\.(?:resolve|normalize|basename)\(|\brealpath(?:Sync)?\(",
        "allowlist_check": _ALLOW,
    },
    "java": {
        "http_route": r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@(?:Path|GET|POST|PUT|DELETE)\b|@WebServlet\b|\bdo(?:Get|Post)\(",
        "cli_arg": r"\bpublic\s+static\s+void\s+main\(|\bargs\[",
        "env_read": r"\bSystem\.(?:getenv|getProperty)\(",
        "request_param": r"\.(?:getParameter|getHeader|getQueryString|getCookies)\(|@(?:RequestParam|PathVariable|RequestBody)\b",
        "file_read": r"\bnew\s+(?:File|FileInputStream|FileReader)\(|\bFiles\.(?:read\w*|newBufferedReader)\(",
        "user_input": r"\bSystem\.in\b|\.readLine\(\)",
        "sql_exec": r"\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\(|\bcreateStatement\(",
        "shell_exec": r"\bRuntime\.getRuntime\(\)\.exec\(|\bnew\s+ProcessBuilder\(",
        "file_write": r"\bnew\s+(?:FileOutputStream|FileWriter)\(|\bFiles\.write\w*\(",
        "deserialize": r"\bObjectInputStream\b|\.readObject\(|\bXMLDecoder\b|\bXStream\b",
        "template_render": r"\bVelocity\.evaluate\(|\bTemplate\.process\(|\btemplateEngine\.process\(",
        "outbound_request": r"\bnew\s+URL\(|\bHttpClient\b|\.openConnection\(|\bRestTemplate\b|\bHttpRequest\.newBuilder\(|\bWebClient\b",
        "dynamic_eval": r"\bScriptEngine\b|\.eval\(|\bClass\.forName\(|\bGroovyShell\b|\bSpelExpressionParser\b",
        "parameterized_query": r"\.prepareStatement\(|\.setString\(|\.setInt\(|\.setParameter\(|@Param\b",
        "escape_call": r"\bescapeHtml\w*\(|\bHtmlUtils\.htmlEscape\(|\bESAPI\b|\bStringEscapeUtils\b|\bEncode\.for\w+\(|\bsanitize",
        "path_normalize": r"\.normalize\(\)|\.getCanonicalPath\(\)|\.toRealPath\(|\bFilenameUtils\.getName\(|\.toAbsolutePath\(\)",
        "allowlist_check": _ALLOW,
    },
    "go": {
        "http_route": r"\b(?:http|mux|router|r|e|g|app)\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\(",
        "cli_arg": r"\bos\.Args\b|\bflag\.(?:String|Int|Bool|Parse)\b|\bcobra\.",
        "env_read": r"\bos\.(?:Getenv|LookupEnv)\(",
        "request_param": r"\.(?:FormValue|PostFormValue|PathValue)\(|\.URL\.Query\(\)|\.Header\.Get\(|\.(?:Param|QueryParam|PostForm|DefaultQuery|Query)\(|\bmux\.Vars\(",
        "file_read": r"\bos\.(?:ReadFile|Open)\(|\bioutil\.ReadFile\(",
        "user_input": r"\bos\.Stdin\b|\bfmt\.Scan\w*\(",
        "sql_exec": r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext|Raw)\(",
        "shell_exec": r"\bexec\.Command(?:Context)?\(|\bsyscall\.Exec\(",
        "file_write": r"\bos\.(?:WriteFile|Create|OpenFile)\(|\bioutil\.WriteFile\(",
        "deserialize": r"\bgob\.NewDecoder\(|\byaml\.Unmarshal\(",
        "template_render": r"\btemplate\.(?:HTML|JS)\(|\.Execute\(|\.ExecuteTemplate\(|\btemplate\.New\(",
        "outbound_request": r"\bhttp\.(?:Get|Post|PostForm|NewRequest|NewRequestWithContext|Head)\(|\.Do\(",
        "dynamic_eval": r"\bplugin\.Open\(|\bgoja\.|\botto\.|\byaegi\b",
        "parameterized_query": r"\$\d\b|\bsql\.Named\(|\.Prepare(?:Context)?\(",
        "escape_call": r"\bhtml\.EscapeString\(|\btemplate\.HTMLEscape\w*\(|\burl\.(?:QueryEscape|PathEscape)\(|\bbluemonday\b",
        "path_normalize": r"\bfilepath\.(?:Clean|Abs|EvalSymlinks|Base)\(|\bpath\.Clean\(",
        "allowlist_check": _ALLOW,
    },
}

CLASS_OF = {label: cls for cls, labels in CLASSES.items() for label in labels}
TABLE: dict[str, list[tuple[str, str, re.Pattern[str]]]] = {
    lang: [(CLASS_OF[label], label, re.compile(rx)) for label, rx in labels.items()]
    for lang, labels in _RAW.items()
}


def language_of(path: str) -> str | None:
    dot = path.rfind(".")
    return LANGUAGES.get(path[dot:].lower()) if dot != -1 else None


def hints_in(lines: list[str], line: int, language: str) -> dict[str, list[dict[str, int | str]]]:
    """Up to 5 hints per class from the lines `line` +- 40 (1-based). Whole-line comments are
    skipped, and so is a line over `MAX_LINE` characters: several patterns are quadratic on a
    line made of one opener repeated, and a minified or hostile line is no useful hint anyway.
    Nearest to the finding's line first, then output in line order. A hint is
    `{"label", "line"}`; a line can carry several labels."""
    found: dict[str, list[tuple[int, int, str]]] = {cls: [] for cls in CLASSES}
    starts = COMMENT_STARTS[language]
    first, last = max(1, line - WINDOW), min(len(lines), line + WINDOW)
    for number in range(first, last + 1):
        text = lines[number - 1]
        if len(text) > MAX_LINE or text.lstrip().startswith(starts):
            continue
        for cls, label, pattern in TABLE[language]:
            if pattern.search(text):
                found[cls].append((abs(number - line), number, label))
    out: dict[str, list[dict[str, int | str]]] = {}
    for cls, items in found.items():
        chosen = sorted(items)[:PER_CLASS]
        out[cls] = [
            {"label": label, "line": number}
            for _, number, label in sorted(chosen, key=lambda t: (t[1], t[2]))
        ]
    return out
