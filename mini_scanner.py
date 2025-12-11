#!/usr/bin/env python3
"""
Mini Web Vulnerability Scanner (safe & passive)
 - Fetches the starting URL, extracts internal links up to a depth, and checks each page:
   * Missing security headers
   * Simple reflected XSS by submitting small payloads to forms
Usage:
  python mini_scanner.py https://example.com --depth 1 --max-pages 30
Ethics:
  Only scan domains you own or have permission to test. This tool is intentionally non-destructive.
"""
import argparse
import requests
from bs4 import BeautifulSoup
import urllib.parse
import tldextract
import time
import collections

SECURITY_HEADERS = [
    "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options",
    "Referrer-Policy", "Strict-Transport-Security", "Permissions-Policy"
]
XSS_PAYLOAD = "<sCrIpT>alert(1)</sCrIpT>"

def is_internal(link, base_netloc):
    if not link:
        return False
    parsed = urllib.parse.urlparse(link)
    if not parsed.netloc:
        return True
    return tldextract.extract(parsed.netloc).registered_domain == base_netloc

def normalize(url):
    return urllib.parse.urldefrag(url)[0]

def crawl(start_url, depth=1, max_pages=50, delay=0.25):
    parsed = urllib.parse.urlparse(start_url)
    base_netloc = tldextract.extract(parsed.netloc).registered_domain
    q = collections.deque([(start_url,0)])
    seen = set([normalize(start_url)])
    pages = []
    while q and len(pages) < max_pages:
        url, d = q.popleft()
        pages.append(url)
        if d >= depth: continue
        try:
            r = requests.get(url, timeout=10)
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = urllib.parse.urljoin(url, a['href'])
                href = normalize(href)
                if href not in seen and is_internal(href, base_netloc):
                    seen.add(href)
                    q.append((href, d+1))
        except Exception:
            continue
        time.sleep(delay)
    return pages

def check_headers(url):
    try:
        r = requests.get(url, timeout=10)
    except Exception as e:
        return None, str(e)
    missing = [h for h in SECURITY_HEADERS if h not in r.headers]
    return r, missing

def find_forms(soup):
    return soup.find_all("form")

def test_forms_for_reflection(url):
    issues = []
    try:
        r = requests.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
    except Exception:
        return issues
    forms = find_forms(soup)
    for form in forms:
        action = form.get("action") or url
        method = (form.get("method") or "get").lower()
        inputs = form.find_all(["input","textarea","select"])
        data = {}
        for inp in inputs:
            name = inp.get("name")
            if not name: continue
            data[name] = XSS_PAYLOAD
        target = urllib.parse.urljoin(url, action)
        try:
            if method == "get":
                res = requests.get(target, params=data, timeout=10)
            else:
                res = requests.post(target, data=data, timeout=10)
            if XSS_PAYLOAD.lower() in res.text.lower():
                issues.append({"form_target": target, "method": method})
        except Exception:
            continue
    return issues

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--max-pages", type=int, default=30)
    args = parser.parse_args()

    pages = crawl(args.url, depth=args.depth, max_pages=args.max_pages)
    print(f"Crawled {len(pages)} pages\n")

    report = []
    for p in pages:
        r, missing_or_err = check_headers(p)
        if r is None:
            report.append({"url": p, "error": missing_or_err})
            continue
        hdr_miss = missing_or_err
        xss = test_forms_for_reflection(p)
        report.append({"url": p, "status_code": r.status_code, "missing_headers": hdr_miss, "xss_forms": xss})

    # Print summary
    for item in report:
        print("-"*60)
        print("URL:", item["url"])
        if item.get("error"):
            print("  Request error:", item["error"])
            continue
        print("  Status:", item.get("status_code"))
        if item["missing_headers"]:
            print("  Missing headers:", ", ".join(item["missing_headers"]))
        else:
            print("  Security headers: OK")
        if item["xss_forms"]:
            print("  Potential reflected XSS forms found:")
            for f in item["xss_forms"]:
                print("    -", f)
    print("-"*60)

if __name__ == "__main__":
    main()
