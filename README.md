# TX Hunter Lab

A small, dependency-free security research lab for **local, authorized code review**.

## Quick start

Requires Python 3.9 or newer. No third-party packages are needed.

```bash
python3 audit.py .
```

Machine-readable output:

```bash
python3 audit.py . --json
```

Scan another local checkout:

```bash
python3 audit.py /path/to/repository
```

## What it checks

The first version looks for heuristic patterns involving:
- SQL query construction that may include concatenated input
- subprocess calls using `shell=True`
- dynamic `eval` / `exec`
- Python pickle deserialization
- YAML loading without an evident safe loader
- disabled TLS certificate verification

## Important limitations

- Results are **candidates**, not confirmed vulnerabilities.
- A matching line alone does not establish attacker control, reachability, exploitability, or impact.
- No scanned code is executed and no network requests are made.
- The scanner is intentionally small; it does not replace manual review, tests, or language-specific security tooling.
- Review each finding in context and verify only in systems you own or are explicitly authorized to test.

## Current training example

`app.py` contains a deliberately unsafe SQL query construction example. It only builds and prints a query; it does not connect to or execute a database query. Treat it as a code-pattern demonstration, not a proven exploitable SQL injection.

## Research workflow

1. Run the local scanner.
2. Inspect each candidate in its surrounding code.
3. Trace untrusted input to the sensitive operation.
4. Verify safely in a local test environment.
5. Record file, line, exact evidence, prerequisites, and demonstrated impact.
6. Report only what the evidence proves.
