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


def _suggestion_for(category, details, confidence):
    """Return a low-risk suggested fix and next check for a classified log.

    Medium-confidence matches receive cautious verification steps. Unknown or
    ambiguous logs never receive a guessed category-specific fix.
    """
    details = details or {}

    if category == "unknown":
        candidates = details.get("candidates", [])
        if candidates:
            candidate_names = ", ".join(
                candidate.get("category", "unknown") for candidate in candidates
            )
            return {
                "suggested_fix": (
                    "No fix suggested: the log matches multiple failure categories "
                    f"({candidate_names}). Do not change code based on a guess."
                ),
                "next_check": (
                    "Inspect the log lines immediately before the first failure, "
                    "identify which pipeline step failed first, and rerun that step "
                    "with its full output."
                ),
            }
        return {
            "suggested_fix": (
                "No fix suggested: the log does not contain a recognized root-cause "
                "signature. Do not guess or make changes yet."
            ),
            "next_check": (
                "Collect the complete log for the failed CI step and inspect the "
                "first specific error above the final failure/exit message."
            ),
        }

    # A medium-confidence category is only a lead. Verify its underlying evidence
    # before changing dependencies, source code, configuration, or permissions.
    if confidence == "medium":
        cautious_checks = {
            "dependency_mismatch": (
                "Verify the first package-manager error, package name, requested version, "
                "and runtime version before changing the dependency manifest or lockfile."
            ),
            "test_assertion": (
                "Rerun the specific failing test and inspect its assertion and test input; "
                "confirm whether the implementation or the expected value is incorrect."
            ),
            "lint_config": (
                "Run the configured linter or workflow validator and capture the exact "
                "file, line, and rule before editing configuration."
            ),
            "build_error": (
                "Find the first compiler diagnostic (file, line, and message) preceding "
                "the generic build-failed summary before changing source code."
            ),
            "environment_config": (
                "Check the job's working directory and configuration-loading step to "
                "identify which file or setting is actually missing."
            ),
            "permission_error": (
                "Identify the CI runner user and the exact file operation that was denied "
                "before changing access permissions."
            ),
            "network_timeout": (
                "Check the runner's DNS, network route, proxy, and package-registry "
                "availability before retrying the failed request."
            ),
        }
        return {
            "suggested_fix": (
                "Treat this as a preliminary diagnosis; verify the underlying error "
                "before making a change."
            ),
            "next_check": cautious_checks.get(
                category,
                "Inspect the first specific error in the full log before making changes.",
            ),
        }

    if category == "dependency_mismatch":
        kind = details.get("kind")
        if kind == "peer_conflict":
            return {
                "suggested_fix": (
                    "Use mutually compatible package versions; do not force-install "
                    "or change versions until the peer requirement is checked."
                ),
                "next_check": (
                    "Compare the installed and required versions in the package-manager "
                    "output with package.json and the lockfile."
                ),
            }
        if kind == "missing_module":
            module = details.get("module")
            return {
                "suggested_fix": (
                    f"Ensure the required module ({module}) is declared in the project's "
                    "dependency file and installed in the CI environment."
                ),
                "next_check": (
                    "Check the dependency manifest and CI install step; verify the "
                    "module name and that installation runs in the active environment."
                ),
            }
        if kind == "install_failure":
            package = details.get("package")
            package_text = f" for {package}" if package else ""
            return {
                "suggested_fix": (
                    "Verify the package name and a version compatible with the project's "
                    "runtime before changing the pinned dependency."
                ),
                "next_check": (
                    f"Check the package registry and runtime compatibility{package_text}; "
                    "review the first package-manager error for the exact reason."
                ),
            }
        return {
            "suggested_fix": "Check dependency versions and the committed lockfile for compatibility.",
            "next_check": "Review the first package-manager conflict and confirm the project's runtime and package-manager versions.",
        }

    if category == "test_assertion":
        test_file = details.get("file")
        location = f" in {test_file}" if test_file else ""
        return {
            "suggested_fix": (
                "Compare the actual result with the intended behavior; correct the "
                "implementation or test expectation only after confirming which is wrong."
            ),
            "next_check": (
                f"Rerun the failing test{location}, inspect its input and assertion, "
                "and trace how the actual value is produced."
            ),
        }

    if category == "lint_config":
        if details.get("kind") == "workflow":
            file_name = details.get("file")
            location = f" ({file_name})" if file_name else ""
            return {
                "suggested_fix": "Correct the reported workflow YAML key or structure without changing unrelated workflow steps.",
                "next_check": f"Validate the workflow YAML and review the reported invalid field{location} before pushing another commit.",
            }
        file_name = details.get("file")
        rules = details.get("rules", [])
        target = file_name or "the reported source file"
        rule_text = ", ".join(rules) if rules else "the reported lint rule"
        return {
            "suggested_fix": f"Fix only the reported {rule_text} finding(s) in {target}; avoid unrelated formatting or code changes.",
            "next_check": "Rerun the same linter on the affected file and confirm that the reported errors are cleared.",
        }

    if category == "build_error":
        if details.get("kind") == "syntax":
            file_name = details.get("file")
            line = details.get("line")
            location = f" at {file_name}:{line}" if file_name and line else (f" in {file_name}" if file_name else "")
            return {
                "suggested_fix": f"Inspect the Python syntax around the reported location{location} and correct the specific parse error.",
                "next_check": "Run a Python syntax/compile check on the affected file, then rerun the same CI build step.",
            }
        file_name = details.get("file")
        line = details.get("line")
        location = f" at {file_name}:{line}" if file_name and line else (f" in {file_name}" if file_name else "")
        return {
            "suggested_fix": f"Address the specific compiler diagnostic{location}; avoid changing unrelated source files.",
            "next_check": "Review the first compiler error and its surrounding source lines, make the smallest correction, and rerun the build.",
        }

    if category == "environment_config":
        if details.get("name"):
            name = details["name"]
            return {
                "suggested_fix": f"Configure the required {name} variable in the CI environment or approved secret store; do not print its value in logs.",
                "next_check": f"Verify that {name} is defined for the correct CI job/environment and is available to the process that needs it.",
            }
        if details.get("command"):
            command = details["command"]
            return {
                "suggested_fix": f"Make sure the required command ({command}) is installed in the CI runner and available on PATH.",
                "next_check": f"Check the runner image, tool-install step, and PATH for {command} before the build command runs.",
            }
        return {
            "suggested_fix": "Verify the required configuration file is present or generated before the application starts.",
            "next_check": "Check the CI working directory, file path, and configuration-generation step.",
        }

    if category == "permission_error":
        path = details.get("path")
        target = f" {path}" if path else " the affected resource"
        return {
            "suggested_fix": f"Grant only the minimum read/write permission required by the CI runner for{target}; do not use broad permissions such as chmod 777.",
            "next_check": "Identify the runner user and the denied operation, then inspect the resource's owner and current permissions.",
        }

    if category == "network_timeout":
        host = details.get("host")
        target = f" for {host}" if host else " to the affected service or registry"
        return {
            "suggested_fix": "Restore the required network access or correct the DNS/proxy/registry configuration; use only a bounded retry after connectivity is verified.",
            "next_check": f"Check DNS resolution, runner connectivity, proxy/firewall settings, and registry availability{target}.",
        }

    return {
        "suggested_fix": "No category-specific fix is available; verify the failure evidence before changing the project.",
        "next_check": "Inspect the complete failed-step log and identify the first specific error.",
    }

def _summary(log_path, category, root_error, details, exit_code, confidence):
    summary = {
        "file": str(log_path),
        "category": category,
        "root_error": root_error,
        "details": details,
        "exit_code": exit_code,
        "confidence": confidence,
    }
    summary.update(_suggestion_for(category, details, confidence))
    return summary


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
