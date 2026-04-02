import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class VulnerableHandler(BaseHTTPRequestHandler):
    server_version = "DummyVulnerableApp/1.0"

    def _send_html(self, status_code: int, body: str) -> None:
        encoded = body.encode("utf-8", errors="replace")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        query_value = params.get("query", [""])[0]

        sql_error_banner = ""
        if "'" in query_value:
            sql_error_banner = (
                "<div style='padding:10px; margin:10px 0; border:1px solid #b00020; "
                "background:#ffe6ea; color:#5a000f; font-family:Arial;'>"
                "<strong>SQL Syntax Error:</strong> You have an error in your SQL syntax; "
                "check the manual that corresponds to your MySQL server version for the right syntax "
                "to use near \"'\" at line 1"
                "</div>"
            )

        body = f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <title>Dummy Vulnerable App</title>
</head>
<body>
  <h1>Dummy Vulnerable App</h1>
  <p>Try: <code>http://localhost:8081/?query=test</code></p>
  {sql_error_banner}

  <h2>Search</h2>
  <p>You searched for:</p>
  <div style='padding:10px; border:1px dashed #999;'>
    {query_value}
  </div>

  <hr />
  <p><small>Note: This app is intentionally vulnerable (reflected XSS + simulated SQL error) for local testing only.</small></p>
</body>
</html>"""

        self._send_html(200, body)

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    server = HTTPServer(("127.0.0.1", 8081), VulnerableHandler)
    try:
        print("[+] Dummy vulnerable app listening on http://localhost:8081")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("\n[-] Server stopped")


if __name__ == "__main__":
    main()
