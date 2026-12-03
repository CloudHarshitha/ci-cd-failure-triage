"""Classify CI/CD failure logs into a small set of known error types."""

import json
import re
from pathlib import Path


SAMPLE_LOGS_DIR = Path(__file__).resolve().parent / "sample_logs"


def read_log(path):
    """Return the log text. Missing or unreadable files become an empty string."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _exit_code(text):
    match = re.search(r"exit code (\d+)", text, flags=re.IGNORECASE)
    if match:
        return int(match.group(1))
    return None


def _classify_dependency(text):
    if not re.search(
        r"ERESOLVE|unable to resolve dependency tree|Could not resolve dependency",
        text,
        flags=re.IGNORECASE,
    ):
        return None

    found = re.search(r"Found:\s*(.+)", text)
    peer = re.search(r"peer\s+(\S+)", text)
    code = re.search(r"npm ERR! code (\S+)", text)

    found_pkg = found.group(1).strip() if found else None
    required = peer.group(1).strip() if peer else None

    if found_pkg and required:
        root_error = f"peer {required} does not match installed {found_pkg}"
    elif required:
        root_error = f"could not resolve dependency {required}"
    else:
        root_error = "unable to resolve dependency tree"

    return {
        "category": "dependency_mismatch",
        "root_error": root_error,
        "details": {
            "code": code.group(1) if code else None,
            "found": found_pkg,
            "required": required,
        },
    }


def _classify_test(text):
    expected = re.search(r"Expected:\s*(.+)", text)
    received = re.search(r"Received:\s*(.+)", text)
    failed_file = re.search(r"^FAIL\s+(\S+)", text, flags=re.MULTILINE)
    suite_line = re.search(r"^Test Suites:.*$", text, flags=re.MULTILINE)
    tests_line = re.search(r"^Tests:.*$", text, flags=re.MULTILINE)

    looks_like_test = (expected and received) or (
        failed_file and (suite_line or tests_line)
    )
    if not looks_like_test:
        return None

    expected_value = expected.group(1).strip() if expected else None
    received_value = received.group(1).strip() if received else None
    file_name = failed_file.group(1) if failed_file else None

    if file_name and expected_value and received_value:
        root_error = (
            f"{file_name} expected {expected_value} and received {received_value}"
        )
    elif expected_value and received_value:
        root_error = f"expected {expected_value} and received {received_value}"
    else:
        root_error = f"test failed in {file_name}" if file_name else "test assertion failed"

    return {
        "category": "test_assertion",
        "root_error": root_error,
        "details": {
            "file": file_name,
            "expected": expected_value,
            "received": received_value,
            "summary": tests_line.group(0).strip() if tests_line else None,
        },
    }


def _classify_lint(text):
    rule_lines = re.findall(
        r"^(\d+:\d+)\s+error\s+(.+?)\s+([A-Za-z0-9_/-]+)\s*$",
        text,
        flags=re.MULTILINE,
    )
    problems = re.search(
        r"(\d+)\s+problems?\s+\((\d+)\s+errors?,\s*(\d+)\s+warnings?\)",
        text,
        flags=re.IGNORECASE,
    )
    source_file = None
    for line in text.splitlines():
        stripped = line.strip()
        # ESLint prints the source path on its own line, before the findings.
        if re.fullmatch(r"[\w./\\-]+\.[A-Za-z0-9]+", stripped):
            source_file = stripped
            break

    if not rule_lines and not problems:
        return None

    rules = [rule for _, _, rule in rule_lines]
    messages = [
        {"location": location, "message": message.strip(), "rule": rule}
        for location, message, rule in rule_lines
    ]

    if source_file and rules:
        root_error = f"{source_file}: {', '.join(rules)} ({len(rules)} errors)"
    elif rules:
        root_error = f"lint rules failed: {', '.join(rules)}"
    else:
        root_error = problems.group(0)

    return {
        "category": "lint_config",
        "root_error": root_error,
        "details": {
            "file": source_file,
            "rules": rules,
            "findings": messages,
            "problems": int(problems.group(1)) if problems else len(rules),
            "errors": int(problems.group(2)) if problems else len(rules),
            "warnings": int(problems.group(3)) if problems else 0,
        },
    }


def classify_log(path):
    """Classify one log file and return a structured summary."""
    log_path = Path(path)
    text = read_log(log_path)

    if not text.strip():
        return {
            "file": str(log_path),
            "category": "unknown",
            "root_error": "log file is empty or could not be read",
            "details": {},
            "exit_code": None,
        }

    for classifier in (_classify_dependency, _classify_test, _classify_lint):
        result = classifier(text)
        if result is not None:
            return {
                "file": str(log_path),
                "category": result["category"],
                "root_error": result["root_error"],
                "details": result["details"],
                "exit_code": _exit_code(text),
            }

    last_line = ""
    for line in reversed(text.splitlines()):
        if line.strip():
            last_line = line.strip()
            break

    return {
        "file": str(log_path),
        "category": "unknown",
        "root_error": last_line or "unrecognized log format",
        "details": {},
        "exit_code": _exit_code(text),
    }


def classify_directory(directory=SAMPLE_LOGS_DIR):
    """Classify every .log file in a directory, sorted by file name."""
    folder = Path(directory)
    if not folder.is_dir():
        return []
    return [classify_log(path) for path in sorted(folder.glob("*.log"))]


def main():
    summaries = classify_directory()
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
