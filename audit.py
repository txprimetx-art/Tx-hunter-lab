#!/usr/bin/env python3
"""Small, dependency-free static security checker for local source trees.

Findings are heuristic candidates, not proof of an exploitable vulnerability.
The tool never sends network requests or executes scanned code.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    "node_modules", "dist", "build", ".tox", ".mypy_cache",
}
SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java",
    ".php", ".rb", ".sh", ".yaml", ".yml", ".toml",
}

RULES = [
    ("SQL001", "HIGH", "SQL query may be built by string concatenation",
     re.compile(r"""(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b.{0,240}(?:['"]\s*\+\s*\w+|\+\s*\w+\s*\+|\{\w+\})""")),
    ("CMD001", "HIGH", "Shell command execution with shell=True",
     re.compile(r"""(?i)\b(?:subprocess\.(?:run|Popen|call|check_output))\s*\(.*\bshell\s*=\s*True""")),
    ("CODE001", "HIGH", "Dynamic eval/exec can execute untrusted input",
     re.compile(r"""\b(?:eval|exec)\s*\(""")),
    ("DESER001", "HIGH", "Python pickle deserialization can execute code",
     re.compile(r"""\bpickle\.(?:loads|load)\s*\(""")),
    ("YAML001", "MEDIUM", "yaml.load without an evident safe loader",
     re.compile(r"""\byaml\.load\s*\(""")),
    ("TLS001", "MEDIUM", "TLS certificate verification appears disabled",
     re.compile(r"""\bverify\s*=\s*False\b""")),
]

def iter_sources(root: Path):
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name == Path(__file__).name:
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            yield path
        except OSError:
            continue

def scan(root: Path):
    findings = []
    for path in iter_sources(root):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            for rule_id, severity, title, pattern in RULES:
                if pattern.search(line):
                    findings.append({
                        "rule": rule_id,
                        "severity": severity,
                        "file": str(path.relative_to(root)),
                        "line": number,
                        "title": title,
                        "evidence": line.strip()[:300],
                        "status": "candidate - manual verification required",
                    })
    return findings

def main():
    parser = argparse.ArgumentParser(description="Heuristic static security checks (no code execution, no network).")
    parser.add_argument("path", nargs="?", default=".", help="directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args()
    root = Path(args.path).resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")
    findings = scan(root)
    if args.json:
        print(json.dumps({"root": str(root), "finding_count": len(findings), "findings": findings}, indent=2))
        return
    print(f"TX HUNTER LAB | scanned: {root}")
    print(f"Candidate findings: {len(findings)}")
    for item in findings:
        print(f"\n[{item['severity']}] {item['rule']} {item['file']}:{item['line']}")
        print(f"  {item['title']}")
        print(f"  Evidence: {item['evidence']}")
        print(f"  Status: {item['status']}")
    if not findings:
        print("No patterns matched. This does not prove the code is secure.")
    print("\nReminder: validate data flow, reachability, and impact before reporting.")

if __name__ == "__main__":
    main()
