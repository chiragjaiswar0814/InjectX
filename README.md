# InjectX

InjectX is a lightweight CLI pentesting utility that automates injection of common SQL Injection (SQLi) and Cross-Site Scripting (XSS) payloads into a target URL parameter (for example: `http://target.tld/page?query=test`).

It is designed as a learning/portfolio project for demonstrating:
- Basic parameter fuzzing (payload injection)
- Response-based vulnerability detection
- Clean CLI output for reporting

## What is InjectX?

InjectX performs automated parameter fuzzing against a single, testable query parameter in a URL.

At a high level it:
- Loads a curated list of SQLi and XSS payloads from `payloads.json`
- Replaces a target parameter value with each payload
- Sends HTTP GET requests to the target
- Applies simple detection logic:
  - **XSS**: marks as vulnerable when the **exact injected payload** is reflected in the response body
  - **SQLi**: marks as vulnerable when common **database error strings** appear in the response body

This approach is intentionally lightweight and response-based (no headless browser, no crawling, no advanced context-aware analysis).

## Legal Disclaimer

This tool is provided for **educational and authorized security testing only**.

You are solely responsible for ensuring you have **explicit permission** to test any target you scan. Unauthorized scanning or exploitation attempts against systems you do not own or have permission to test may be illegal and unethical.

By using InjectX, you agree to use it responsibly and in compliance with all applicable laws and policies.

## Usage

### 1) Install dependencies

Create/activate a virtual environment (recommended), then install requirements:

```bash
pip install -r requirements.txt
```

### 2) Start the local dummy vulnerable app

InjectX ships with a deliberately vulnerable local server for safe testing.

Start it in one terminal:

```bash
python dummy_vulnerable_app.py
```

It will listen on:

- `http://localhost:8081`

Example test URL:

- `http://localhost:8081/?query=test`

### 3) Run InjectX against the dummy app

In another terminal:

```bash
python injectx.py --url "http://localhost:8081/?query=test"
```

Optional flags:

- `--payloads /path/to/payloads.json`
- `--timeout 10`

### Expected Output

InjectX prints a `rich` table including:
- The payload tested
- The vulnerability category (XSS / SQLI)
- The result (Vulnerable / Not Vulnerable)

## Project Structure

- `injectx.py` - Main CLI scanner
- `payloads.json` - SQLi + XSS payload lists
- `dummy_vulnerable_app.py` - Local intentionally vulnerable HTTP server
- `requirements.txt` - Python dependencies

## Notes

- The included `dummy_vulnerable_app.py` reflects the `query` parameter directly into HTML to simulate **reflected XSS**.
- It also returns a fake database error when the `query` value includes a single quote (`'`) to simulate **SQLi error-based detection**.
