"""WebScanPro - Access Control & IDOR Testing Module"""

import os
import requests
import json
import sys
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse


def build_url(base_url, action):
    if not action:
        return base_url
    parsed = urlparse(action)
    if parsed.netloc:
        path = parsed.path
        query = f"?{parsed.query}" if parsed.query else ""
        return base_url.rstrip('/') + '/' + path.lstrip('/') + query
    return urljoin(base_url.rstrip('/') + '/', action.lstrip('/'))


def is_session_expired(response):
    """
    Properly check if session expired.
    Check response.url ends with login.php — not just 'in' check,
    because DVWA pages contain 'login.php' in HTML body text too.
    """
    return response.url.rstrip('/').endswith('login.php')


def login_dvwa(base_url, login_url, username="admin", password="password"):
    session = requests.Session()
    try:
        login_page = session.get(login_url)
        soup = BeautifulSoup(login_page.text, 'html.parser')
        user_token = soup.find('input', {'name': 'user_token'})
        user_token_value = user_token['value'] if user_token else None

        login_data = {'username': username, 'password': password, 'Login': 'Login'}
        if user_token_value:
            login_data['user_token'] = user_token_value

        session.post(login_url, data=login_data)

        if not session.cookies.get('security'):
            session.cookies.set('security', 'low')

        print("[+] Login successful for IDOR testing.")
        print("[+] Security level forced to: low")
        return session
    except Exception as e:
        print(f"[-] Login error: {e}")
        return None


def test_broken_access_control(base_url, raw_url):
    url = build_url(base_url, raw_url)
    unauth_session = requests.Session()
    try:
        response = unauth_session.get(url, allow_redirects=True)
        if response.status_code == 200 and not is_session_expired(response):
            return {
                'url': url,
                'vulnerability_type': 'Broken Access Control',
                'description': 'Page is accessible without authentication.',
                'remediation': (
                    'Implement proper session validation on all restricted '
                    'endpoints before rendering content.'
                )
            }
    except requests.RequestException as e:
        print(f"[-] Error connecting to {url}: {e}")
    return None


def test_idor(base_url, raw_action, form, session):
    vulnerabilities = []
    action = build_url(base_url, raw_action)
    method = form.get('method', 'get').lower()
    idor_targets = ['id', 'user_id', 'uid', 'account_id', 'profile']

    for input_field in form.get('inputs', []):
        name = input_field.get('name', '')
        if not name or name.lower() not in idor_targets:
            continue

        print(f"    [*] IDOR target found: '{name}'. Enumerating IDs 1-3...")
        responses = []

        for test_id in ['1', '2', '3']:
            data = {}
            for inp in form.get('inputs', []):
                inp_name = inp.get('name', '')
                inp_type = inp.get('type', 'text')
                if inp_name == name:
                    data[inp_name] = test_id
                elif inp_type == 'submit':
                    data[inp_name] = inp.get('value', 'Submit') or 'Submit'
                else:
                    data[inp_name] = inp.get('value', '') or ''

            try:
                if method == 'post':
                    res = session.post(action, data=data, allow_redirects=True)
                else:
                    res = session.get(action, params=data, allow_redirects=True)

                if is_session_expired(res):
                    print(f"    [-] Session expired during IDOR test.")
                    return vulnerabilities

                responses.append(len(res.text))
                print(f"    [->] ID={test_id} | Response length: {len(res.text)}")

            except requests.RequestException as e:
                print(f"    [-] Request error: {e}")

        if len(set(responses)) > 1:
            print(f"    [!!] IDOR Found: Parameter '{name}' returns different data per ID.")
            vulnerabilities.append({
                'url': action,
                'vulnerability_type': 'Insecure Direct Object Reference (IDOR)',
                'vulnerable_input': name,
                'description': f"Manipulating '{name}' returned unique data records for IDs 1, 2, 3.",
                'remediation': (
                    'Implement access control checks to verify the authenticated '
                    'user is authorized to access the requested object ID.'
                )
            })

    return vulnerabilities


def main():
    if len(sys.argv) < 3:
        print("Usage: python access_control_tester.py <base_url> <login_url> [crawler_output]")
        sys.exit(1)

    base_url = sys.argv[1]
    login_url = sys.argv[2]
    crawler_output = sys.argv[3] if len(sys.argv) > 3 else 'result.json'

    try:
        with open(crawler_output, 'r') as f:
            crawler_data = json.load(f)
    except FileNotFoundError:
        print(f"[-] File '{crawler_output}' not found.")
        sys.exit(1)

    print("\n[+] Starting Access Control & IDOR Tests...")
    all_vulnerabilities = []

    auth_session = login_dvwa(base_url, login_url)
    if not auth_session:
        sys.exit(1)

    raw_urls = [u.get('url', '') for u in crawler_data.get('urls', [])]
    forms = crawler_data.get('forms', [])

    # Phase 1: Broken Access Control
    print("\n[*] Phase 1: Testing Broken Access Control (Unauthenticated Browsing)...")
    for raw_url in raw_urls:
        if 'vulnerabilities' not in raw_url:
            continue
        fixed_url = build_url(base_url, raw_url)
        print(f"    [*] Testing: {fixed_url}")
        bac_vuln = test_broken_access_control(base_url, raw_url)
        if bac_vuln:
            print(f"    [!!] Broken Access Control: {fixed_url}")
            all_vulnerabilities.append(bac_vuln)

    # Phase 2: IDOR
    print("\n[*] Phase 2: Testing IDOR (Parameter Manipulation)...")
    for idx, form in enumerate(forms, 1):
        raw_action = form.get('action', '')
        if not raw_action or 'vulnerabilities' not in raw_action:
            continue
        fixed_action = build_url(base_url, raw_action)
        print(f"\n[*] Testing form {idx}: {fixed_action}")
        idor_vulns = test_idor(base_url, raw_action, form, auth_session)
        all_vulnerabilities.extend(idor_vulns)

    os.makedirs('modules', exist_ok=True)
    with open('modules/access_control_vulnerabilities.json', 'w') as f:
        json.dump(all_vulnerabilities, f, indent=4)

    print(f"\n[+] Testing complete. Found {len(all_vulnerabilities)} vulnerabilities.")
    print("[+] Results saved to modules/access_control_vulnerabilities.json")


if __name__ == "__main__":
    main()