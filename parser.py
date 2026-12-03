"""Classify CI/CD failure logs into known error types."""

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


def _last_nonempty_line(text):
    for line in reversed(text.splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _classify_dependency(text):
    """npm peer conflicts, missing Python modules, and package install failures."""
    found = re.search(r"Found:\s*(.+)", text)
    peer = re.search(r"peer\s+(\S+)", text)
    code = re.search(r"npm ERR! code (\S+)", text)
    conflict = re.search(
        r"ERESOLVE|unable to resolve dependency tree|Could not resolve dependency",
        text,
        flags=re.IGNORECASE,
    )
    if conflict:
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
            "confidence": "high",
            "details": {
                "kind": "peer_conflict",
                "code": code.group(1) if code else None,
                "found": found_pkg,
                "required": required,
            },
        }

    missing_module = re.search(
        r"ModuleNotFoundError: No module named ['\"]([^'\"]+)['\"]",
        text,
    )
    if missing_module:
        module_name = missing_module.group(1)
        return {
            "category": "dependency_mismatch",
            "root_error": f"missing Python module {module_name}",
            "confidence": "high",
            "details": {"kind": "missing_module", "module": module_name},
        }

    version = re.search(
        r"Could not find a version that satisfies the requirement (\S+)",
        text,
        flags=re.IGNORECASE,
    )
    distribution = re.search(
        r"No matching distribution found for (\S+)",
        text,
        flags=re.IGNORECASE,
    )
    if version or distribution:
        package = (version or distribution).group(1).strip().rstrip(":")
        return {
            "category": "dependency_mismatch",
            "root_error": f"could not install package {package}",
            "confidence": "high",
            "details": {"kind": "install_failure", "package": package},
        }

    if re.search(r"failed to install", text, flags=re.IGNORECASE) and re.search(
        r"\b(pip|npm|yarn)\b", text, flags=re.IGNORECASE
    ):
        return {
            "category": "dependency_mismatch",
            "root_error": "package installation failed",
            "confidence": "medium",
            "details": {"kind": "install_failure"},
        }

    return None


def _classify_test(text):
    expected = re.search(r"Expected:\s*(.+)", text)
    received = re.search(r"Received:\s*(.+)", text)
    failed_file = re.search(r"^FAIL\s+(\S+)", text, flags=re.MULTILINE)
    suite_line = re.search(r"^Test Suites:.*$", text, flags=re.MULTILINE)
    tests_line = re.search(r"^Tests:.*$", text, flags=re.MULTILINE)

    looks_like_test = (expected and received) or (
        failed_file and (suite_line or tests_line)
    )
    if looks_like_test:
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
            root_error = (
                f"test failed in {file_name}" if file_name else "test assertion failed"
            )
        return {
            "category": "test_assertion",
            "root_error": root_error,
            "confidence": "high",
            "details": {
                "file": file_name,
                "expected": expected_value,
                "received": received_value,
                "summary": tests_line.group(0).strip() if tests_line else None,
            },
        }

    if re.search(r"\bAssertionError\b", text):
        return {
            "category": "test_assertion",
            "root_error": "test assertion failed",
            "confidence": "medium",
            "details": {},
        }

    return None


def _classify_lint(text):
    """ESLint findings and CI workflow file errors share the lint_config category."""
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
    if rule_lines or problems:
        source_file = None
        for line in text.splitlines():
            stripped = line.strip()
            if re.fullmatch(r"[\w./\\-]+\.[A-Za-z0-9]+", stripped):
                source_file = stripped
                break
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
            "confidence": "high",
            "details": {
                "kind": "lint",
                "file": source_file,
                "rules": rules,
                "findings": messages,
                "problems": int(problems.group(1)) if problems else len(rules),
                "errors": int(problems.group(2)) if problems else len(rules),
                "warnings": int(problems.group(3)) if problems else 0,
            },
        }

    workflow_path = re.search(r"(\.github/workflows/[A-Za-z0-9_./-]+)", text)
    invalid_workflow = re.search(
        r"Invalid workflow file[:\s]*(.*)", text, flags=re.IGNORECASE
    )
    workflow_not_valid = re.search(
        r"The workflow is not valid\.?\s*(.*)", text, flags=re.IGNORECASE
    )
    yaml_error = re.search(r"(ScannerError:.*|Unexpected value .+)", text)
    path = workflow_path.group(1).rstrip(":,") if workflow_path else None
    if invalid_workflow or workflow_not_valid or (path and yaml_error):
        message = ""
        if yaml_error:
            message = yaml_error.group(1).strip()
        elif workflow_not_valid and workflow_not_valid.group(1).strip():
            message = workflow_not_valid.group(1).strip()
        elif invalid_workflow and invalid_workflow.group(1).strip():
            captured = invalid_workflow.group(1).strip()
            if not path or path not in captured:
                message = captured
        if path and message and path not in message:
            root_error = f"invalid workflow file {path}: {message}"
        elif path and message:
            root_error = f"invalid workflow file {message}"
        elif path:
            root_error = f"invalid workflow file {path}"
        elif message:
            root_error = f"invalid workflow file: {message}"
        else:
            root_error = "invalid workflow file"
        return {
            "category": "lint_config",
            "root_error": root_error,
            "confidence": "high",
            "details": {"kind": "workflow", "file": path, "message": message or None},
        }

    return None


def _classify_build(text):
    typescript = re.search(r"error TS(\d+):\s*(.+)", text)
    if typescript:
        return {
            "category": "build_error",
            "root_error": f"TS{typescript.group(1)}: {typescript.group(2).strip()}",
            "confidence": "high",
            "details": {
                "kind": "compiler",
                "code": f"TS{typescript.group(1)}",
                "message": typescript.group(2).strip(),
            },
        }

    rust = re.search(r"error\[(E\d+)\]:\s*(.+)", text)
    if rust:
        return {
            "category": "build_error",
            "root_error": f"{rust.group(1)}: {rust.group(2).strip()}",
            "confidence": "high",
            "details": {
                "kind": "compiler",
                "code": rust.group(1),
                "message": rust.group(2).strip(),
            },
        }

    compiler_line = re.search(
        r"^(.+?):(\d+):(\d+):\s+error:\s*(.+)$",
        text,
        flags=re.MULTILINE,
    )
    if compiler_line:
        source_file = compiler_line.group(1).strip()
        message = compiler_line.group(4).strip()
        return {
            "category": "build_error",
            "root_error": f"{source_file}: {message}",
            "confidence": "high",
            "details": {
                "kind": "compiler",
                "file": source_file,
                "line": int(compiler_line.group(2)),
                "column": int(compiler_line.group(3)),
                "message": message,
            },
        }

    syntax_error = re.search(
        r"^\s*SyntaxError:\s*(.+)$",
        text,
        flags=re.MULTILINE,
    )
    if syntax_error:
        message = syntax_error.group(1).strip()
        source_file = None
        line_number = None

        # Python can include the source location directly in the SyntaxError text.
        inline_location = re.match(
            r"^(.*?)\s+\((.+),\s*line\s+(\d+)\)$",
            message,
        )
        if inline_location:
            message = inline_location.group(1).strip()
            source_file = inline_location.group(2).strip()
            line_number = int(inline_location.group(3))
        else:
            # Otherwise, use the last traceback File frame before SyntaxError.
            preceding_frames = list(
                re.finditer(
                    r'^\s*File "([^"]+)", line (\d+)',
                    text[:syntax_error.start()],
                    flags=re.MULTILINE,
                )
            )
            if preceding_frames:
                last_frame = preceding_frames[-1]
                source_file = last_frame.group(1).strip()
                line_number = int(last_frame.group(2))

        if source_file and line_number is not None:
            root_error = f"{source_file}:{line_number}: {message}"
        else:
            root_error = f"SyntaxError: {message}"

        return {
            "category": "build_error",
            "root_error": root_error,
            "confidence": "high",
            "details": {
                "kind": "syntax",
                "file": source_file,
                "line": line_number,
                "message": message,
            },
        }

    if re.search(r"Compilation failed|Build FAILED", text):
        return {
            "category": "build_error",
            "root_error": "compilation failed",
            "confidence": "medium",
            "details": {"kind": "compiler"},
        }

    if re.search(r"\bcompile error\b", text, flags=re.IGNORECASE):
        return {
            "category": "build_error",
            "root_error": "compile error",
            "confidence": "medium",
            "details": {"kind": "compiler"},
        }

    return None

def _classify_environment(text):
    variable = re.search(
        r"Environment variable ['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]? is not set",
        text,
        flags=re.IGNORECASE,
    )
    if not variable:
        variable = re.search(
            r"\b([A-Z][A-Z0-9_]{2,})\b is not (?:set|defined)",
            text,
        )
    if variable:
        name = variable.group(1)
        return {
            "category": "environment_config",
            "root_error": f"environment variable {name} is not set",
            "confidence": "high",
            "details": {"kind": "environment", "name": name},
        }

    command = re.search(r"([A-Za-z0-9_./+-]+):\s+command not found", text)
    if command:
        command_name = command.group(1)
        return {
            "category": "environment_config",
            "root_error": f"command not found: {command_name}",
            "confidence": "high",
            "details": {"kind": "environment", "command": command_name},
        }

    if re.search(r"config file not found", text, flags=re.IGNORECASE):
        return {
            "category": "environment_config",
            "root_error": "config file not found",
            "confidence": "medium",
            "details": {"kind": "environment"},
        }

    return None


def _classify_permission(text):
    match = re.search(
        r"Permission denied|EACCES|EPERM|Access is denied",
        text,
        flags=re.IGNORECASE,
    )
    if not match:
        return None

    # Prefer the path reported directly by the permission exception.
    path_patterns = (
        r"Permission denied:\s*['\"]([^'\"]+)['\"]",
        r"\bopen\s*\(\s*['\"]([^'\"]+)['\"]",
        r"open\s+['\"]([^'\"]+)['\"]",
        r"([^\s'\"]+):\s*Permission denied",
    )

    path = None
    for pattern in path_patterns:
        path_match = re.search(pattern, text, flags=re.IGNORECASE)
        if path_match:
            path = path_match.group(1).strip()
            break

    if path:
        root_error = f"permission denied: {path}"
    else:
        root_error = "permission denied"

    return {
        "category": "permission_error",
        "root_error": root_error,
        "confidence": "high",
        "details": {"kind": "permission", "path": path},
    }

def _classify_network(text):
    code = re.search(
        r"\b(ETIMEDOUT|ECONNRESET|ECONNREFUSED|ENOTFOUND)\b",
        text,
    )
    host = re.search(r"Could not resolve host[:\s]+(\S+)", text, flags=re.IGNORECASE)
    timed_out = re.search(
        r"Connection timed out|Read timed out|npm ERR! network",
        text,
        flags=re.IGNORECASE,
    )
    if code or host or timed_out:
        if code and host:
            root_error = f"network error {code.group(1)} for host {host.group(1)}"
        elif code:
            root_error = f"network error {code.group(1)}"
        elif host:
            root_error = f"could not resolve host {host.group(1)}"
        else:
            root_error = timed_out.group(0).strip()
        return {
            "category": "network_timeout",
            "root_error": root_error,
            "confidence": "high",
            "details": {
                "kind": "network",
                "code": code.group(1) if code else None,
                "host": host.group(1) if host else None,
            },
        }

    if re.search(r"operation timed out|request timeout", text, flags=re.IGNORECASE):
        return {
            "category": "network_timeout",
            "root_error": "request timed out",
            "confidence": "medium",
            "details": {"kind": "network"},
        }

    return None


def _summary(log_path, category, root_error, details, exit_code, confidence):
    return {
        "file": str(log_path),
        "category": category,
        "root_error": root_error,
        "details": details,
        "exit_code": exit_code,
        "confidence": confidence,
    }


def classify_log(path):
    """Classify one log file and return a structured summary.

    One matching category is returned with that match's confidence.
    Two or more matches, or no specific signature, become unknown.
    """
    log_path = Path(path)
    text = read_log(log_path)
    exit_code = _exit_code(text)

    if not text.strip():
        return _summary(
            log_path,
            "unknown",
            "log file is empty or could not be read",
            {},
            None,
            "low",
        )

    classifiers = (
        _classify_dependency,
        _classify_test,
        _classify_lint,
        _classify_build,
        _classify_environment,
        _classify_permission,
        _classify_network,
    )
    matches = []
    for classifier in classifiers:
        result = classifier(text)
        if result is not None:
            matches.append(result)

    if len(matches) == 1:
        result = matches[0]
        return _summary(
            log_path,
            result["category"],
            result["root_error"],
            result["details"],
            exit_code,
            result["confidence"],
        )

    if len(matches) > 1:
        return _summary(
            log_path,
            "unknown",
            "the log matches more than one failure type",
            {
                "candidates": [
                    {
                        "category": match["category"],
                        "root_error": match["root_error"],
                        "confidence": match["confidence"],
                    }
                    for match in matches
                ]
            },
            exit_code,
            "low",
        )

    last_line = _last_nonempty_line(text)
    return _summary(
        log_path,
        "unknown",
        last_line or "unrecognized log format",
        {},
        exit_code,
        "low",
    )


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
