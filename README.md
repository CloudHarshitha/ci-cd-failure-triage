# CI/CD Failure Triage

## Project Overview

CI/CD pipelines generate log files when software builds and tests run. Finding the actual error in long logs can take time.

This project uses Python to analyse saved CI/CD log files, identify known failure patterns, and provide useful troubleshooting suggestions.

## Features

- Reads saved CI/CD log files.
- Detects predefined error patterns using regular expressions.
- Identifies seven failure categories.
- Provides root error details and confidence levels.
- Generates suggested fixes and next checks.
- Handles ambiguous cases by returning `unknown` instead of making an unsupported guess.
- Generates structured JSON output.

## Supported Failure Categories

1. Dependency mismatch
2. Environment configuration
3. Lint configuration
4. Network timeout
5. Permission error
6. Build error
7. Test assertion

## Project Structure

```text
ci-cd-failure-triage/
├── parser.py
├── sample_logs/
│   ├── ambiguous_failure.log
│   ├── dependency_mismatch.log
│   ├── environment_config.log
│   ├── lint_config.log
│   ├── network_timeout.log
│   ├── permission_traceback.log
│   ├── syntax_error.log
│   └── test_assertion.log
├── .gitignore
└── README.md
```

## Requirements

- Python 3 installed.
- Check `parser.py` for any third-party packages that need installation. If it uses only Python standard libraries, no additional packages are required.

## How to Run

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Open the project directory

```bash
cd ci-cd-failure-triage
```

### 3. Check Python installation

```bash
python --version
```

### 4. Run the parser

```bash
python parser.py
```

## Sample Testing Results

The current test run processed eight sample log files:

- Seven cases returned high confidence.
- One ambiguous case returned low confidence.
- The ambiguous case was classified as `unknown` because it contained multiple failure types.

## Current Limitations

- Detection depends on predefined error patterns.
- Testing is currently limited to eight sample log files.
- The program does not automatically modify source code.

## Future Improvements

- Add more error patterns.
- Test with larger and more diverse log datasets.
- Improve unknown and conflicting error handling.
- Introduce automated regression testing.
