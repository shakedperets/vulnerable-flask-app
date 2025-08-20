#!/usr/bin/env python3
"""
Test script to verify all vulnerabilities in the Flask application
This script can be used to validate that the vulnerabilities exist and work as expected
"""

import requests
import json
import base64
import pickle
import sys
from urllib.parse import quote

# Configuration
BASE_URL = "http://localhost:5000"
session = requests.Session()

def test_sql_injection():
    """Test SQL Injection vulnerability"""
    print("Testing SQL Injection...")
    
    # Try to bypass login with SQL injection
    data = {
        'username': "admin' OR '1'='1' --",
        'password': 'anything'
    }
    
    response = session.post(f"{BASE_URL}/login", data=data)
    
    if "dashboard" in response.text or response.status_code == 302:
        print("✓ SQL Injection: VULNERABLE")
        return True
    else:
        print("✗ SQL Injection: Not detected")
        return False

def test_xss():
    """Test Cross-Site Scripting vulnerability"""
    print("Testing XSS...")
    
    payload = "<script>alert('XSS')</script>"
    response = session.get(f"{BASE_URL}/reflect?name={quote(payload)}")
    
    if payload in response.text:
        print("✓ XSS: VULNERABLE")
        return True
    else:
        print("✗ XSS: Not detected")
        return False

def test_command_injection():
    """Test Command Injection vulnerability"""
    print("Testing Command Injection...")
    
    payload = "ls; id"
    response = session.get(f"{BASE_URL}/execute?cmd={quote(payload)}")
    
    if "uid=" in response.text or "gid=" in response.text:
        print("✓ Command Injection: VULNERABLE")
        return True
    else:
        print("✗ Command Injection: Not detected")
        return False

def test_ssrf():
    """Test Server-Side Request Forgery"""
    print("Testing SSRF...")
    
    # Try to access local metadata service
    payload = "http://169.254.169.254/latest/meta-data/"
    response = session.get(f"{BASE_URL}/fetch_url?url={quote(payload)}")
    
    if response.status_code == 200 and "meta-data" not in response.text:
        print("✓ SSRF: VULNERABLE (attempted to fetch internal URL)")
        return True
    else:
        print("✗ SSRF: Request blocked or failed")
        return False

def test_path_traversal():
    """Test Path Traversal vulnerability"""
    print("Testing Path Traversal...")
    
    payload = "../../../etc/passwd"
    response = session.get(f"{BASE_URL}/download?file={quote(payload)}")
    
    if "root:" in response.text or response.status_code == 200:
        print("✓ Path Traversal: VULNERABLE")
        return True
    else:
        print("✗ Path Traversal: Not detected")
        return False

def test_template_injection():
    """Test Server-Side Template Injection"""
    print("Testing Template Injection...")
    
    payload = "{{7*7}}"
    response = session.get(f"{BASE_URL}/template?template={quote(payload)}")
    
    if "49" in response.text:
        print("✓ Template Injection: VULNERABLE")
        return True
    else:
        print("✗ Template Injection: Not detected")
        return False

def test_insecure_deserialization():
    """Test Insecure Deserialization"""
    print("Testing Insecure Deserialization...")
    
    # Create a safe test object
    test_obj = {'test': 'data', 'number': 42}
    serialized = base64.b64encode(pickle.dumps(test_obj)).decode()
    
    response = session.get(f"{BASE_URL}/deserialize?data={serialized}")
    
    if "test" in response.text and "42" in response.text:
        print("✓ Insecure Deserialization: VULNERABLE")
        return True
    else:
        print("✗ Insecure Deserialization: Not detected")
        return False

def test_weak_crypto():
    """Test Weak Cryptographic Implementation"""
    print("Testing Weak Cryptography...")
    
    response = session.get(f"{BASE_URL}/encrypt?data=test")
    
    if "DES" in response.text and "Encrypted" in response.text:
        print("✓ Weak Cryptography: VULNERABLE (DES encryption detected)")
        return True
    else:
        print("✗ Weak Cryptography: Not detected")
        return False

def test_idor():
    """Test Insecure Direct Object Reference"""
    print("Testing IDOR...")
    
    # Try to access different user profiles
    response = session.get(f"{BASE_URL}/user/1")
    
    if "User Profile" in response.text:
        print("✓ IDOR: VULNERABLE")
        return True
    else:
        print("✗ IDOR: Not detected")
        return False

def test_xxe():
    """Test XML External Entity vulnerability"""
    print("Testing XXE...")
    
    xxe_payload = """<?xml version="1.0"?>
    <!DOCTYPE root [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <root>&xxe;</root>"""
    
    response = session.get(f"{BASE_URL}/parse_xml?xml={quote(xxe_payload)}")
    
    if response.status_code == 200:
        print("✓ XXE: VULNERABLE (XML parsed without errors)")
        return True
    else:
        print("✗ XXE: Not detected")
        return False

def test_false_positives():
    """Test that safe implementations are not flagged"""
    print("Testing False Positive Cases...")
    
    safe_endpoints = [
        "/safe_sql?username=test",
        "/safe_command?action=status", 
        "/safe_template?name=test",
        "/safe_crypto?data=test",
        "/safe_hash?password=test"
    ]
    
    safe_count = 0
    for endpoint in safe_endpoints:
        response = session.get(f"{BASE_URL}{endpoint}")
        if response.status_code == 200:
            safe_count += 1
    
    print(f"✓ Safe implementations working: {safe_count}/{len(safe_endpoints)}")
    return safe_count == len(safe_endpoints)

def main():
    """Run all vulnerability tests"""
    print("=" * 60)
    print("VULNERABLE FLASK APPLICATION - VULNERABILITY VERIFICATION")
    print("=" * 60)
    print()
    
    # Check if application is running
    try:
        response = requests.get(BASE_URL, timeout=5)
        print(f"✓ Application is running at {BASE_URL}")
    except requests.ConnectionError:
        print(f"✗ Cannot connect to {BASE_URL}")
        print("Make sure the Flask application is running:")
        print("  python app.py")
        sys.exit(1)
    
    print()
    
    # First login to establish session
    login_data = {'username': 'admin', 'password': 'admin123'}
    login_response = session.post(f"{BASE_URL}/login", data=login_data)
    
    if login_response.status_code == 302 or "dashboard" in login_response.text:
        print("✓ Successfully logged in with default credentials")
    else:
        print("✗ Could not login with default credentials")
    
    print()
    
    # Run all tests
    tests = [
        test_sql_injection,
        test_xss,
        test_command_injection,
        test_ssrf,
        test_path_traversal,
        test_template_injection,
        test_insecure_deserialization,
        test_weak_crypto,
        test_idor,
        test_xxe,
        test_false_positives
    ]
    
    results = []
    for test in tests:
        try:
            result = test()
            results.append(result)
        except Exception as e:
            print(f"✗ Test failed with error: {e}")
            results.append(False)
        print()
    
    # Summary
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    successful = sum(results)
    total = len(results)
    
    print(f"Vulnerabilities detected: {successful}/{total}")
    
    if successful >= total * 0.8:  # 80% threshold
        print("✓ Most vulnerabilities are working correctly")
        print("The application is ready for SAST testing")
    else:
        print("✗ Some vulnerabilities may not be working correctly")
        print("Check the application setup and dependencies")
    
    print()
    print("This application contains intentional vulnerabilities for testing.")
    print("Use it to validate your SAST tool's detection capabilities.")

if __name__ == "__main__":
    main()
