#!/usr/bin/env python3
"""
Simple Vulnerability Scanner - For Research & Learning Only
Legal Use: Own systems, authorized targets, local labs only
Author: Research Project
"""

import requests
import sys
import argparse
from urllib.parse import urljoin, urlparse
import re
import time

# Color codes for terminal output
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

def banner():
    print(f"""
{Colors.CYAN}{Colors.BOLD}
╔═══════════════════════════════════════════╗
║       Simple Vulnerability Scanner       ║
║   For Research & Educational Use Only    ║
║   Only test systems you OWN/AUTHORIZED   ║
╚═══════════════════════════════════════════╝
{Colors.RESET}""")

# ─────────────────────────────────────────
# 1. HEADER SECURITY CHECK
# ─────────────────────────────────────────
def check_security_headers(url, session):
    print(f"\n{Colors.BLUE}[*] Checking Security Headers...{Colors.RESET}")
    results = []

    important_headers = {
        "X-Frame-Options": "Clickjacking protection",
        "X-Content-Type-Options": "MIME sniffing protection",
        "Strict-Transport-Security": "HTTPS enforcement (HSTS)",
        "Content-Security-Policy": "XSS / injection protection",
        "X-XSS-Protection": "Browser XSS filter",
        "Referrer-Policy": "Referrer info control",
        "Permissions-Policy": "Feature access control",
    }

    try:
        response = session.get(url, timeout=10, verify=False)
        headers = response.headers

        for header, description in important_headers.items():
            if header.lower() in [h.lower() for h in headers]:
                print(f"  {Colors.GREEN}[✓] {header}{Colors.RESET} - Present")
                results.append({"header": header, "status": "present"})
            else:
                print(f"  {Colors.RED}[✗] {header}{Colors.RESET} - MISSING ({description})")
                results.append({"header": header, "status": "missing", "description": description})

    except Exception as e:
        print(f"  {Colors.RED}[!] Error: {e}{Colors.RESET}")

    return results

# ─────────────────────────────────────────
# 2. XSS CHECK (Reflected)
# ─────────────────────────────────────────
def check_xss(url, session):
    print(f"\n{Colors.BLUE}[*] Checking for Reflected XSS...{Colors.RESET}")
    results = []

    # Basic XSS payloads for detection
    payloads = [
        "<script>alert('XSS')</script>",
        '"><script>alert(1)</script>',
        "';alert('XSS')//",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
    ]

    parsed = urlparse(url)
    
    # Test with common parameter names
    test_params = ["q", "search", "id", "name", "input", "query", "s", "keyword"]

    for param in test_params:
        for payload in payloads[:2]:  # Test first 2 payloads only
            test_url = f"{url}?{param}={requests.utils.quote(payload)}"
            try:
                response = session.get(test_url, timeout=10, verify=False)
                if payload in response.text:
                    print(f"  {Colors.RED}[!] POSSIBLE XSS in param '{param}'{Colors.RESET}")
                    print(f"      URL: {test_url}")
                    results.append({
                        "type": "XSS",
                        "param": param,
                        "payload": payload,
                        "url": test_url
                    })
                    break
            except Exception:
                pass

    if not results:
        print(f"  {Colors.GREEN}[✓] No obvious XSS found in common parameters{Colors.RESET}")

    return results

# ─────────────────────────────────────────
# 3. SQL INJECTION CHECK
# ─────────────────────────────────────────
def check_sqli(url, session):
    print(f"\n{Colors.BLUE}[*] Checking for SQL Injection...{Colors.RESET}")
    results = []

    # Basic SQLi detection payloads
    payloads = ["'", '"', "' OR '1'='1", "1; DROP TABLE users--", "' OR 1=1--"]

    # Common SQL error signatures
    sql_errors = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark",
        "quoted string not properly terminated",
        "sql syntax",
        "mysql_fetch",
        "ora-01756",
        "microsoft ole db provider for sql server",
    ]

    test_params = ["id", "user", "name", "search", "item", "page"]

    for param in test_params:
        for payload in payloads[:3]:
            test_url = f"{url}?{param}={requests.utils.quote(payload)}"
            try:
                response = session.get(test_url, timeout=10, verify=False)
                response_lower = response.text.lower()

                for error in sql_errors:
                    if error in response_lower:
                        print(f"  {Colors.RED}[!] POSSIBLE SQLi in param '{param}'{Colors.RESET}")
                        print(f"      Error signature: {error}")
                        print(f"      URL: {test_url}")
                        results.append({
                            "type": "SQLi",
                            "param": param,
                            "payload": payload,
                            "error": error
                        })
                        break
            except Exception:
                pass
            time.sleep(0.2)  # Be gentle

    if not results:
        print(f"  {Colors.GREEN}[✓] No obvious SQL errors detected{Colors.RESET}")

    return results

# ─────────────────────────────────────────
# 4. DIRECTORY ENUMERATION
# ─────────────────────────────────────────
def check_directories(url, session):
    print(f"\n{Colors.BLUE}[*] Checking Common Sensitive Directories...{Colors.RESET}")
    results = []

    common_paths = [
        "/admin", "/login", "/dashboard", "/wp-admin",
        "/phpmyadmin", "/config", "/.env", "/backup",
        "/api", "/api/v1", "/robots.txt", "/sitemap.xml",
        "/.git", "/admin/login", "/administrator",
        "/wp-login.php", "/xmlrpc.php", "/server-status",
    ]

    for path in common_paths:
        full_url = urljoin(url, path)
        try:
            response = session.get(full_url, timeout=8, verify=False, allow_redirects=False)
            status = response.status_code

            if status == 200:
                print(f"  {Colors.RED}[!] FOUND (200): {full_url}{Colors.RESET}")
                results.append({"path": full_url, "status": 200})
            elif status == 403:
                print(f"  {Colors.YELLOW}[~] EXISTS but Forbidden (403): {full_url}{Colors.RESET}")
                results.append({"path": full_url, "status": 403})
            elif status == 301 or status == 302:
                print(f"  {Colors.CYAN}[→] Redirect ({status}): {full_url}{Colors.RESET}")
            # 404 = skip (not found)

        except Exception:
            pass
        time.sleep(0.1)

    return results

# ─────────────────────────────────────────
# 5. SSL/TLS CHECK
# ─────────────────────────────────────────
def check_ssl(url, session):
    print(f"\n{Colors.BLUE}[*] Checking SSL/TLS...{Colors.RESET}")
    results = []

    parsed = urlparse(url)

    if parsed.scheme == "https":
        print(f"  {Colors.GREEN}[✓] HTTPS is enabled{Colors.RESET}")
        results.append({"ssl": "enabled"})

        # Check if HTTP redirects to HTTPS
        http_url = url.replace("https://", "http://")
        try:
            r = session.get(http_url, timeout=8, verify=False, allow_redirects=True)
            if "https" in r.url:
                print(f"  {Colors.GREEN}[✓] HTTP properly redirects to HTTPS{Colors.RESET}")
            else:
                print(f"  {Colors.YELLOW}[!] HTTP does NOT redirect to HTTPS{Colors.RESET}")
                results.append({"issue": "No HTTP to HTTPS redirect"})
        except Exception:
            pass
    else:
        print(f"  {Colors.RED}[✗] Site is using HTTP (Not Secure!){Colors.RESET}")
        results.append({"ssl": "disabled", "issue": "No HTTPS"})

    return results

# ─────────────────────────────────────────
# 6. IDOR CHECK (Basic)
# ─────────────────────────────────────────
def check_idor_hints(url, session):
    print(f"\n{Colors.BLUE}[*] Checking for IDOR-prone Parameters...{Colors.RESET}")
    results = []

    idor_params = ["id", "user_id", "account_id", "file_id", "order_id",
                   "invoice_id", "doc_id", "record_id", "uid", "pid"]

    parsed_url = url.split("?")
    base = parsed_url[0]

    for param in idor_params:
        # Test with ID 1 and 2
        url_1 = f"{base}?{param}=1"
        url_2 = f"{base}?{param}=2"

        try:
            r1 = session.get(url_1, timeout=8, verify=False)
            r2 = session.get(url_2, timeout=8, verify=False)

            # If both return 200 and different content = possible IDOR
            if r1.status_code == 200 and r2.status_code == 200:
                if len(r1.text) != len(r2.text):
                    print(f"  {Colors.YELLOW}[~] Possible IDOR param: '{param}' (different responses){Colors.RESET}")
                    results.append({"param": param, "possible_idor": True})
        except Exception:
            pass
        time.sleep(0.1)

    if not results:
        print(f"  {Colors.GREEN}[✓] No obvious IDOR parameters found{Colors.RESET}")

    return results

# ─────────────────────────────────────────
# MAIN SCAN FUNCTION
# ─────────────────────────────────────────
def run_scan(target_url, checks):
    banner()

    # Fix URL format
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    print(f"{Colors.BOLD}Target: {Colors.CYAN}{target_url}{Colors.RESET}")
    print(f"{Colors.BOLD}Time  : {Colors.CYAN}{time.strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print("─" * 50)

    # Suppress SSL warnings
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Research Scanner / Educational)"
    })

    all_results = {}

    # Run selected checks
    if "headers" in checks:
        all_results["security_headers"] = check_security_headers(target_url, session)

    if "xss" in checks:
        all_results["xss"] = check_xss(target_url, session)

    if "sqli" in checks:
        all_results["sqli"] = check_sqli(target_url, session)

    if "dirs" in checks:
        all_results["directories"] = check_directories(target_url, session)

    if "ssl" in checks:
        all_results["ssl"] = check_ssl(target_url, session)

    if "idor" in checks:
        all_results["idor"] = check_idor_hints(target_url, session)

    # ─── SUMMARY ───
    print(f"\n{Colors.BOLD}{'─'*50}")
    print(f"  SCAN COMPLETE - SUMMARY")
    print(f"{'─'*50}{Colors.RESET}")

    total_issues = 0
    for check_name, result_list in all_results.items():
        issues = [r for r in result_list if r.get("status") != "present" and
                  ("issue" in r or "type" in r or r.get("status") == 200 or
                   r.get("possible_idor") or r.get("ssl") == "disabled")]
        if issues:
            print(f"  {Colors.RED}[!] {check_name.upper()}: {len(issues)} issue(s) found{Colors.RESET}")
            total_issues += len(issues)
        else:
            print(f"  {Colors.GREEN}[✓] {check_name.upper()}: OK{Colors.RESET}")

    print(f"\n  Total Issues Found: {Colors.RED if total_issues > 0 else Colors.GREEN}{total_issues}{Colors.RESET}")
    print(f"{'─'*50}\n")

    return all_results


# ─────────────────────────────────────────
# CLI ENTRY POINT
# ─────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Simple Vulnerability Scanner - Educational Use Only"
    )
    parser.add_argument("url", help="Target URL (e.g. https://example.com)")
    parser.add_argument(
        "--checks",
        nargs="+",
        default=["headers", "ssl", "dirs", "xss", "sqli", "idor"],
        choices=["headers", "ssl", "dirs", "xss", "sqli", "idor"],
        help="Which checks to run (default: all)"
    )

    args = parser.parse_args()

    print(f"""
{Colors.YELLOW}⚠️  LEGAL DISCLAIMER ⚠️
Only use on systems you OWN or have WRITTEN PERMISSION to test.
Unauthorized scanning is ILLEGAL.{Colors.RESET}
    """)

    run_scan(args.url, args.checks)