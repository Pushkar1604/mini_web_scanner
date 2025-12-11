Mini Web Vulnerability Scanner
-----------------------------
Safe, passive checks: security headers + simple reflected-XSS form test.

Install & Run:
  python3 -m venv venv
  source venv/bin/activate
  pip install -r requirements.txt
  python mini_scanner.py https://yourdomain.com

Important:
  - Only scan domains you own or have permission to test.
  - This is educational and not an enterprise scanner.
