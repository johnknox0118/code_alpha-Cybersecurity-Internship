#!/usr/bin/env python3
"""
=============================================================
  CodeAlpha Cyber Security Internship — Task 3
  Secure Coding Review Tool
  Author : Kalle Johnknox  |  ID: CA/DF1/173669
=============================================================
  Description:
    A static analysis tool that scans Python source files for
    common security vulnerabilities and insecure coding patterns.
    Generates a detailed report with severity ratings and
    remediation recommendations.

  Usage:
    python3 task3_secure_code_review.py <file_or_directory> [OPTIONS]

  Options:
    --lang    Language to audit: python/js (default: python)
    --report  Save HTML/text report  (default: text)
    --fix     Show suggested fix snippets

  Vulnerability Categories Checked:
    • Injection (SQL, OS command, LDAP)
    • Hardcoded secrets & credentials
    • Insecure deserialization
    • Weak cryptography
    • Path traversal
    • Insecure random number generation
    • Dangerous eval / exec usage
    • Debug/logging information leakage
    • Insecure HTTP usage
    • XML External Entity (XXE)
=============================================================
"""

import re
import os
import sys
import argparse
import datetime
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict

# ─────────────────────────────────────────────
#  Colours
# ─────────────────────────────────────────────
RED    = "\033[91m"
ORANGE = "\033[33m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

SEV_COLOUR = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": ORANGE, "LOW": CYAN, "INFO": DIM}

# ─────────────────────────────────────────────
#  Vulnerability rule definitions
# ─────────────────────────────────────────────
@dataclass
class Rule:
    id: str
    name: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW / INFO
    pattern: str           # regex
    description: str
    cwe: str
    recommendation: str
    fix_example: str = ""

PYTHON_RULES: List[Rule] = [
    Rule(
        id="PY001", name="SQL Injection Risk",
        severity="CRITICAL",
        pattern=r'execute\s*\(\s*[f"\'].*%.*["\']|execute\s*\(\s*f".*\{',
        description="String-formatted SQL query detected. Attacker-controlled input may alter query logic.",
        cwe="CWE-89",
        recommendation="Use parameterised queries: cursor.execute('SELECT * FROM t WHERE id=?', (user_id,))",
        fix_example="# INSECURE:\ncursor.execute(f\"SELECT * FROM users WHERE id={user_id}\")\n# SECURE:\ncursor.execute(\"SELECT * FROM users WHERE id=%s\", (user_id,))"
    ),
    Rule(
        id="PY002", name="OS Command Injection",
        severity="CRITICAL",
        pattern=r'os\.system\s*\(|subprocess\.(call|run|Popen)\s*\(.*shell\s*=\s*True',
        description="Shell command execution with shell=True or os.system(). User input may inject arbitrary commands.",
        cwe="CWE-78",
        recommendation="Avoid shell=True. Pass command as a list: subprocess.run(['ls', '-la'])",
        fix_example="# INSECURE:\nos.system('ls ' + user_input)\n# SECURE:\nsubprocess.run(['ls', user_input], shell=False)"
    ),
    Rule(
        id="PY003", name="Hardcoded Password / Secret",
        severity="HIGH",
        pattern=r'(password|passwd|secret|api_key|apikey|token|private_key)\s*=\s*["\'][^"\']{4,}["\']',
        description="Hardcoded credential found. Secrets committed to source control are trivially leaked.",
        cwe="CWE-798",
        recommendation="Store secrets in environment variables or a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault).",
        fix_example="# INSECURE:\npassword = \"S3cr3tP@ss\"\n# SECURE:\nimport os\npassword = os.environ['DB_PASSWORD']"
    ),
    Rule(
        id="PY004", name="Use of eval()",
        severity="HIGH",
        pattern=r'\beval\s*\(',
        description="eval() executes arbitrary Python code. If user-controlled input reaches eval(), full code execution is possible.",
        cwe="CWE-95",
        recommendation="Never pass untrusted data to eval(). Use ast.literal_eval() for safe literal parsing.",
        fix_example="# INSECURE:\nresult = eval(user_input)\n# SECURE:\nimport ast\nresult = ast.literal_eval(user_input)"
    ),
    Rule(
        id="PY005", name="Insecure Deserialization (pickle)",
        severity="CRITICAL",
        pattern=r'\bpickle\.loads?\s*\(',
        description="pickle.load/loads on untrusted data can execute arbitrary code during deserialization.",
        cwe="CWE-502",
        recommendation="Use JSON or msgpack for untrusted data. If pickle is required, sign and verify the payload first.",
        fix_example="# INSECURE:\nobj = pickle.loads(user_data)\n# SECURE:\nimport json\nobj = json.loads(user_data)"
    ),
    Rule(
        id="PY006", name="Weak Hashing Algorithm (MD5/SHA1)",
        severity="MEDIUM",
        pattern=r'hashlib\.(md5|sha1)\s*\(',
        description="MD5 and SHA-1 are cryptographically broken and must not be used for passwords or integrity checks.",
        cwe="CWE-327",
        recommendation="Use hashlib.sha256() or bcrypt/argon2 for password hashing.",
        fix_example="# INSECURE:\nhash = hashlib.md5(password.encode()).hexdigest()\n# SECURE:\nhash = hashlib.sha256(password.encode()).hexdigest()"
    ),
    Rule(
        id="PY007", name="Insecure Random (random module)",
        severity="MEDIUM",
        pattern=r'\brandom\.(random|randint|choice|randrange)\s*\(',
        description="The random module is not cryptographically secure. Don't use it for tokens, passwords, or session IDs.",
        cwe="CWE-338",
        recommendation="Use secrets module: secrets.token_hex(32) or secrets.choice(alphabet)",
        fix_example="# INSECURE:\ntoken = str(random.randint(100000, 999999))\n# SECURE:\nimport secrets\ntoken = secrets.token_hex(16)"
    ),
    Rule(
        id="PY008", name="Path Traversal Risk",
        severity="HIGH",
        pattern=r'open\s*\(\s*[^)]*\+[^)]*\)|open\s*\(\s*f["\']',
        description="File path constructed with user input may allow directory traversal (../../../etc/passwd).",
        cwe="CWE-22",
        recommendation="Validate and sanitise file paths. Use pathlib and resolve() then check against a safe base directory.",
        fix_example="# INSECURE:\nopen(base_dir + user_filename)\n# SECURE:\nfrom pathlib import Path\np = (Path(base_dir) / user_filename).resolve()\nif not str(p).startswith(str(Path(base_dir).resolve())):\n    raise ValueError('Path traversal detected')"
    ),
    Rule(
        id="PY009", name="Debug Mode Enabled",
        severity="MEDIUM",
        pattern=r'(app\.run|DEBUG)\s*=?\s*True|debug\s*=\s*True',
        description="Debug mode exposes stack traces and interactive debugger to users in production.",
        cwe="CWE-215",
        recommendation="Set DEBUG=False in production. Use environment variable: DEBUG = os.getenv('DEBUG', 'False') == 'True'",
        fix_example="# INSECURE:\napp.run(debug=True)\n# SECURE:\napp.run(debug=os.getenv('FLASK_DEBUG', '0') == '1')"
    ),
    Rule(
        id="PY010", name="Insecure HTTP (no TLS)",
        severity="LOW",
        pattern=r'http://(?!localhost|127\.0\.0\.1)',
        description="Plain HTTP connection transmits data unencrypted. Susceptible to MITM attacks.",
        cwe="CWE-319",
        recommendation="Use HTTPS (https://) for all external connections.",
        fix_example="# INSECURE:\nrequests.get('http://api.example.com/data')\n# SECURE:\nrequests.get('https://api.example.com/data')"
    ),
    Rule(
        id="PY011", name="SSL Verification Disabled",
        severity="HIGH",
        pattern=r'verify\s*=\s*False',
        description="Disabling SSL certificate verification exposes connections to MITM attacks.",
        cwe="CWE-295",
        recommendation="Never set verify=False in production. If using a custom CA, pass verify='/path/to/ca-bundle.crt'",
        fix_example="# INSECURE:\nrequests.get(url, verify=False)\n# SECURE:\nrequests.get(url, verify=True)"
    ),
    Rule(
        id="PY012", name="XML External Entity (XXE)",
        severity="HIGH",
        pattern=r'etree\.parse|minidom\.parse|lxml\.etree',
        description="XML parsers may be vulnerable to XXE if external entities are not disabled.",
        cwe="CWE-611",
        recommendation="Use defusedxml library: import defusedxml.ElementTree as ET",
        fix_example="# INSECURE:\nimport xml.etree.ElementTree as ET\n# SECURE:\nimport defusedxml.ElementTree as ET"
    ),
    Rule(
        id="PY013", name="exec() Usage",
        severity="HIGH",
        pattern=r'\bexec\s*\(',
        description="exec() runs arbitrary Python code. User-controlled input must never reach exec().",
        cwe="CWE-95",
        recommendation="Refactor code to avoid dynamic execution entirely.",
        fix_example="# INSECURE:\nexec(user_code)\n# SECURE: redesign to avoid dynamic code execution"
    ),
    Rule(
        id="PY014", name="Sensitive Data in Logs",
        severity="MEDIUM",
        pattern=r'(logging|print)\s*\(.*?(password|passwd|token|secret|key)',
        description="Sensitive data such as passwords or tokens being logged to stdout or log files.",
        cwe="CWE-532",
        recommendation="Never log sensitive fields. Mask or omit them from all logging calls.",
        fix_example="# INSECURE:\nlogging.info(f'User {user} logged in with password {pwd}')\n# SECURE:\nlogging.info(f'User {user} logged in successfully')"
    ),
]

# ─────────────────────────────────────────────
#  Finding data structure
# ─────────────────────────────────────────────
@dataclass
class Finding:
    rule: Rule
    filename: str
    line_no: int
    line_text: str

# ─────────────────────────────────────────────
#  Scanner
# ─────────────────────────────────────────────

def scan_file(filepath: Path, rules: List[Rule]) -> List[Finding]:
    findings = []
    try:
        lines = filepath.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception as e:
        print(f"  [!] Could not read {filepath}: {e}")
        return findings

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):          # skip comments
            continue
        for rule in rules:
            if re.search(rule.pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    rule=rule,
                    filename=str(filepath),
                    line_no=lineno,
                    line_text=stripped[:120]
                ))
    return findings


def scan_target(target: str, lang: str) -> List[Finding]:
    path = Path(target)
    ext_map = {"python": [".py"], "js": [".js", ".ts"]}
    exts = ext_map.get(lang, [".py"])
    rules = PYTHON_RULES   # extend here for JS rules

    all_findings: List[Finding] = []
    if path.is_file():
        all_findings = scan_file(path, rules)
    elif path.is_dir():
        for ext in exts:
            for f in path.rglob(f"*{ext}"):
                all_findings.extend(scan_file(f, rules))
    else:
        print(f"{RED}[!] Target not found: {target}{RESET}")
    return all_findings

# ─────────────────────────────────────────────
#  Reporting
# ─────────────────────────────────────────────

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

def severity_score(findings: List[Finding]) -> int:
    weights = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1, "INFO": 0}
    return sum(weights.get(f.rule.severity, 0) for f in findings)


def print_text_report(findings: List[Finding], target: str, show_fix: bool):
    sev_counts: Dict[str, int] = {s: 0 for s in SEV_ORDER}
    for f in findings:
        sev_counts[f.rule.severity] = sev_counts.get(f.rule.severity, 0) + 1

    print(colour("\n╔═════════════════════════════════════════════════════╗", BOLD))
    print(colour("║    CodeAlpha Secure Code Review Report              ║", BOLD))
    print(colour("║    Kalle Johnknox  |  CA/DF1/173669                 ║", BOLD))
    print(colour("╚═════════════════════════════════════════════════════╝", BOLD))
    print(f"\n  Target  : {target}")
    print(f"  Date    : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"  Total   : {len(findings)} finding(s)")
    for sev in SEV_ORDER:
        col = SEV_COLOUR.get(sev, RESET)
        print(f"  {colour(sev, col):<25} {sev_counts[sev]}")
    print(colour("─" * 55, BOLD))

    if not findings:
        print(colour("\n  ✅  No vulnerabilities found!", GREEN))
        return

    # Group by severity
    for sev in SEV_ORDER:
        grp = [f for f in findings if f.rule.severity == sev]
        if not grp:
            continue
        col = SEV_COLOUR.get(sev, RESET)
        print(colour(f"\n  ── {sev} ──────────────────────────────────────────", col))
        for idx, f in enumerate(grp, 1):
            print(f"\n  [{colour(f.rule.id, BOLD)}] {f.rule.name}")
            print(f"  File     : {f.filename}:{f.line_no}")
            print(f"  Code     : {colour(f.line_text, DIM)}")
            print(f"  {colour('CWE', BOLD)}      : {f.rule.cwe}")
            print(f"  {colour('Description', BOLD)}: {f.rule.description}")
            print(f"  {colour('Fix', BOLD)}        : {f.rule.recommendation}")
            if show_fix and f.rule.fix_example:
                print(colour("\n  Example fix:", CYAN))
                for line in f.rule.fix_example.splitlines():
                    print(colour(f"    {line}", DIM))

    score = severity_score(findings)
    risk = "CRITICAL" if score >= 20 else "HIGH" if score >= 10 else "MEDIUM" if score >= 5 else "LOW"
    print(colour(f"\n  ══ Overall Risk Score: {score}  ({risk}) ══", SEV_COLOUR.get(risk, RESET)))


def save_html_report(findings: List[Finding], target: str, out_path: str):
    """Generate a self-contained HTML report."""
    rows = ""
    for f in findings:
        col = {"CRITICAL":"#ff4c4c","HIGH":"#ff8c00","MEDIUM":"#ffd700","LOW":"#4caf50","INFO":"#aaa"}.get(f.rule.severity,"#ccc")
        rows += f"""
        <tr>
          <td><b>{f.rule.id}</b></td>
          <td style="color:{col};font-weight:bold">{f.rule.severity}</td>
          <td>{f.rule.name}</td>
          <td>{f.filename}:{f.line_no}</td>
          <td><code>{f.line_text[:80]}</code></td>
          <td>{f.rule.cwe}</td>
          <td>{f.rule.recommendation}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8">
<title>Secure Code Review — CodeAlpha</title>
<style>
  body{{font-family:Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:30px}}
  h1{{color:#58a6ff}} h2{{color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:6px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#161b22;color:#58a6ff;padding:8px;text-align:left}}
  td{{padding:8px;border-bottom:1px solid #21262d}}
  tr:hover td{{background:#161b22}}
  code{{background:#161b22;padding:2px 6px;border-radius:4px;font-size:12px}}
  .meta{{color:#8b949e;font-size:13px}}
</style></head><body>
<h1>🔐 Secure Code Review Report</h1>
<p class="meta"><b>Author:</b> Kalle Johnknox &nbsp;|&nbsp; <b>ID:</b> CA/DF1/173669 &nbsp;|&nbsp;
<b>Organisation:</b> CodeAlpha &nbsp;|&nbsp; <b>Date:</b> {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
<p class="meta"><b>Target:</b> {target} &nbsp;|&nbsp; <b>Total Findings:</b> {len(findings)}</p>
<h2>Findings</h2>
<table>
<thead><tr><th>ID</th><th>Severity</th><th>Vulnerability</th><th>Location</th><th>Code</th><th>CWE</th><th>Recommendation</th></tr></thead>
<tbody>{rows if rows else '<tr><td colspan="7" style="color:#3fb950">✅ No vulnerabilities found</td></tr>'}</tbody>
</table>
</body></html>"""
    Path(out_path).write_text(html, encoding="utf-8")
    print(colour(f"\n[+] HTML report saved → {out_path}", GREEN))

# ─────────────────────────────────────────────
#  Demo: built-in vulnerable test snippet
# ─────────────────────────────────────────────

DEMO_CODE = '''#!/usr/bin/env python3
# ⚠️  INTENTIONALLY VULNERABLE — for demonstration only
import os, pickle, random, hashlib, sqlite3, requests, logging

password = "admin123"           # hardcoded secret
api_key  = "sk-ABCDEF123456"   # hardcoded API key

def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id={user_id}")   # SQL injection
    return cursor.fetchone()

def run_cmd(cmd):
    os.system("ls " + cmd)                                       # command injection

def eval_expr(expr):
    return eval(expr)                                            # code execution

def load_data(blob):
    return pickle.loads(blob)                                    # insecure deserialization

def gen_token():
    return str(random.randint(100000, 999999))                   # weak random

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()                  # weak hash

def fetch_data():
    r = requests.get("http://api.example.com/data", verify=False)  # no TLS, no verify
    return r.json()

def login(user, pwd):
    logging.info(f"Login attempt: user={user} password={pwd}")   # password in logs

app_debug = True                                                  # debug mode on
'''

def create_demo_file():
    p = Path("/tmp/vulnerable_demo.py")
    p.write_text(DEMO_CODE, encoding="utf-8")
    return str(p)

# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────

def colour(text, col):
    return f"{col}{text}{RESET}"

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 3 — Secure Coding Review (Kalle Johnknox)"
    )
    parser.add_argument("target", nargs="?", help="File or directory to scan (omit for built-in demo)")
    parser.add_argument("--lang",   default="python", choices=["python","js"])
    parser.add_argument("--report", default="text",   choices=["text","html"])
    parser.add_argument("--fix",    action="store_true", help="Show example fix snippets")
    args = parser.parse_args()

    demo_mode = False
    if not args.target:
        print(colour("[*] No target specified — running built-in demo scan...", CYAN))
        args.target = create_demo_file()
        demo_mode = True

    findings = scan_target(args.target, args.lang)

    if args.report == "html":
        out = f"secure_review_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        save_html_report(findings, args.target, out)
        print_text_report(findings, args.target, args.fix)
    else:
        print_text_report(findings, args.target, args.fix)

    if demo_mode:
        print(colour("\n[*] To scan your own code: python3 task3_secure_code_review.py <your_file.py>", CYAN))

if __name__ == "__main__":
    main()
