import argparse
import json
import os
import sys
from typing import Dict, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests
from rich.console import Console
from rich.table import Table


SQLI_ERROR_MARKERS = [
    "sql syntax",
    "mysql_fetch",
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "odbc sql",
    "sqlite error",
    "pg_query",
]


def load_payloads(payloads_path: str) -> Dict[str, List[str]]:
    with open(payloads_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict) or "sqli" not in data or "xss" not in data:
        raise ValueError("payloads.json must contain top-level keys: 'sqli' and 'xss'")

    if not isinstance(data["sqli"], list) or not isinstance(data["xss"], list):
        raise ValueError("payloads.json keys 'sqli' and 'xss' must be arrays")

    return {"sqli": [str(x) for x in data["sqli"]], "xss": [str(x) for x in data["xss"]]}


def ensure_testable_url(url: str) -> Tuple[str, str]:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("--url must be an absolute URL (e.g., http://localhost:8081/?query=test)")

    query_pairs = list(parse_qsl(parsed.query, keep_blank_values=True))
    if not query_pairs:
        raise ValueError("--url must include at least one query parameter (e.g., ?query=test)")

    first_key, _ = query_pairs[0]
    return first_key, url


def build_url_with_param_value(url: str, param_name: str, new_value: str) -> str:
    parsed = urlparse(url)
    pairs = list(parse_qsl(parsed.query, keep_blank_values=True))

    updated = []
    replaced_any = False
    for k, v in pairs:
        if k == param_name and not replaced_any:
            updated.append((k, new_value))
            replaced_any = True
        else:
            updated.append((k, v))

    if not replaced_any:
        updated.append((param_name, new_value))

    new_query = urlencode(updated, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def detect_xss(response_text: str, payload: str) -> bool:
    return payload in response_text


def detect_sqli(response_text: str) -> bool:
    lower = response_text.lower()
    return any(marker in lower for marker in SQLI_ERROR_MARKERS)


def run_scan(url: str, payloads: Dict[str, List[str]], timeout: int = 10) -> List[Tuple[str, str, str]]:
    param_name, base_url = ensure_testable_url(url)

    results: List[Tuple[str, str, str]] = []

    session = requests.Session()
    session.headers.update({"User-Agent": "InjectX/1.0"})

    def test_payload(vuln_type: str, payload: str) -> None:
        test_url = build_url_with_param_value(base_url, param_name, payload)
        try:
            resp = session.get(test_url, timeout=timeout)
            text = resp.text
        except requests.RequestException as e:
            results.append((payload, vuln_type.upper(), f"Request error: {e.__class__.__name__}"))
            return

        if vuln_type == "xss":
            vulnerable = detect_xss(text, payload)
        else:
            vulnerable = detect_sqli(text)

        results.append((payload, vuln_type.upper(), "Vulnerable" if vulnerable else "Not Vulnerable"))

    for p in payloads.get("xss", []):
        test_payload("xss", p)

    for p in payloads.get("sqli", []):
        test_payload("sqli", p)

    return results


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="InjectX",
        description="InjectX - lightweight parameter injection tester for basic XSS/SQLi reflection/error checks.",
    )
    parser.add_argument(
        "--url",
        required=True,
        help="Target URL including at least one query parameter (e.g., http://localhost:8081/?query=test)",
    )
    parser.add_argument(
        "--payloads",
        default=os.path.join(os.path.dirname(__file__), "payloads.json"),
        help="Path to payloads.json (default: ./payloads.json)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP request timeout in seconds (default: 10)",
    )

    args = parser.parse_args()

    try:
        payloads = load_payloads(args.payloads)
        results = run_scan(args.url, payloads, timeout=args.timeout)
    except Exception as e:
        Console(stderr=True).print(f"[red]Error:[/red] {e}")
        return 2

    table = Table(title="InjectX Scan Results")
    table.add_column("Payload", overflow="fold")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Result", no_wrap=True)

    for payload, vuln_type, result in results:
        style = "green" if result == "Vulnerable" else "yellow" if result == "Not Vulnerable" else "red"
        table.add_row(payload, vuln_type, f"[{style}]{result}[/{style}]")

    Console().print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
