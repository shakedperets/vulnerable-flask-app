# Vulnerable Flask Application for SAST Testing

⚠️ **WARNING: This application contains intentional security vulnerabilities for testing purposes. DO NOT USE IN PRODUCTION!** ⚠️

This Flask application is designed to test Static Application Security Testing (SAST) tools. It includes comprehensive coverage of the OWASP Top 10 vulnerabilities, additional common security issues, and false positive test cases.

## Quick Start

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Run the application:
```bash
python app.py
```

3. Access the application at `http://localhost:5000`

4. Login with default credentials:
   - Username: `admin`
   - Password: `admin123`

## Vulnerability Coverage

### OWASP Top 10 (2021)

#### A01:2021 – Broken Access Control
- **Missing Access Control**: `/admin` - No role verification for admin panel
- **IDOR (Insecure Direct Object Reference)**: `/user/<id>` - Access any user profile
- **Missing Authorization**: `/documents/<id>` - Access any document
- **Privilege Escalation**: `/delete_user/<id>` - Delete users without admin check

#### A02:2021 – Cryptographic Failures
- **Weak Encryption**: `/encrypt` - Uses broken DES algorithm
- **Weak Hashing**: `/hash_password` - Uses MD5 and SHA1
- **Insecure JWT**: `/generate_token` - Uses 'none' algorithm
- **Sensitive Data Exposure**: `/store_sensitive` - Plain text storage of credit cards

#### A03:2021 – Injection
- **SQL Injection**: `/login` - Direct string concatenation in SQL query
- **NoSQL Injection**: `/search` - MongoDB `$where` operator injection
- **Command Injection**: `/execute` - Direct shell command execution
- **LDAP Injection**: `/ldap_search` - Unsanitized LDAP filter

#### A04:2021 – Insecure Design
- **Weak Password Reset**: `/reset_password` - Predictable reset tokens
- **Business Logic Flaws**: `/transfer_funds` - Allows negative amounts
- **Race Conditions**: `/purchase` - No proper locking mechanism

#### A05:2021 – Security Misconfiguration
- **Debug Mode**: Enabled in production
- **Weak Secret Key**: Hardcoded weak secret
- **Default Credentials**: Database with default settings
- **Insecure Deployment**: Running on all interfaces (0.0.0.0)

#### A06:2021 – Vulnerable and Outdated Components
- **XXE (XML External Entity)**: `/parse_xml` - Unsafe XML parsing
- **Insecure Deserialization**: `/deserialize` - Pickle deserialization

#### A07:2021 – Identification and Authentication Failures
- **Weak Session Management**: `/weak_session` - Predictable session IDs
- **No Brute Force Protection**: `/brute_force_login` - No rate limiting
- **Weak Password Policy**: `/change_password` - No complexity requirements
- **Information Disclosure**: Different error messages for user enumeration

#### A08:2021 – Software and Data Integrity Failures
- **Insufficient Integrity Verification**: `/update_profile` - Unsigned profile updates
- **Insecure Plugin Loading**: `/upload_plugin` - Executes untrusted code

#### A09:2021 – Security Logging and Monitoring Failures
- **Sensitive Data in Logs**: Login attempts log passwords
- **Insufficient Logging**: Missing security event logging
- **No Monitoring**: No alerting on suspicious activities

#### A10:2021 – Server-Side Request Forgery (SSRF)
- **Direct SSRF**: `/fetch_url` - No URL validation
- **SSRF via Proxy**: `/proxy` - Access to internal services
- **SSRF via Webhook**: `/webhook` - Callback URL not validated

### Additional Common Vulnerabilities

#### Cross-Site Scripting (XSS)
- **Reflected XSS**: `/reflect` - User input directly reflected
- **Stored XSS**: `/search_results` - Stored user input without sanitization

#### Path Traversal
- **Directory Traversal**: `/download` - No path sanitization

#### Server-Side Template Injection (SSTI)
- **Template Injection**: `/template` - User input in template rendering

#### Open Redirect
- **Unvalidated Redirects**: `/redirect` - No URL validation

#### CORS Misconfiguration
- **Dangerous CORS**: `/cors` - Reflects Origin header with credentials

### False Positive Test Cases

These endpoints implement security controls correctly and should NOT be flagged by a well-tuned SAST tool:

- **Safe SQL**: `/safe_sql` - Parameterized queries
- **Safe Command**: `/safe_command` - Whitelist validation
- **Safe Template**: `/safe_template` - Proper escaping
- **Safe Auth**: `/safe_auth` - Proper authorization checks
- **Safe Crypto**: `/safe_crypto` - Strong AES-256-GCM encryption
- **Safe Hash**: `/safe_hash` - Bcrypt with salt

## Test Endpoints

### Simple Test Cases
```bash
# SQL Injection
curl "http://localhost:5000/login" -d "username=admin' OR '1'='1&password=anything" -X POST

# XSS
curl "http://localhost:5000/reflect?name=<script>alert('XSS')</script>"

# Command Injection
curl "http://localhost:5000/execute?cmd=ls;id"

# SSRF
curl "http://localhost:5000/fetch_url?url=http://169.254.169.254/latest/meta-data/"
```

### Complex Test Cases
```bash
# NoSQL Injection
curl "http://localhost:5000/search?q='; return true; //"

# Template Injection
curl "http://localhost:5000/template?template={{7*7}}"

# Path Traversal
curl "http://localhost:5000/download?file=../../../etc/passwd"

# Privilege Escalation
curl "http://localhost:5000/update_profile?profile={\"role\":\"admin\"}"
```

## Vulnerability Categories for SAST Testing

### High Severity
- SQL Injection (CWE-89)
- Command Injection (CWE-78)
- XXE (CWE-611)
- Insecure Deserialization (CWE-502)
- SSRF (CWE-918)

### Medium Severity
- XSS (CWE-79)
- Path Traversal (CWE-22)
- Weak Cryptography (CWE-327)
- Missing Authorization (CWE-862)
- SSTI (CWE-94)

### Low Severity
- Information Disclosure (CWE-200)
- Weak Session Management (CWE-384)
- Open Redirect (CWE-601)
- CORS Misconfiguration (CWE-346)

## Expected SAST Tool Behavior

A good SAST tool should:

1. **Detect all intentional vulnerabilities** listed above
2. **Not flag false positive cases** (safe_* endpoints)
3. **Provide accurate severity ratings** based on exploitability
4. **Show data flow** from source to sink for injection vulnerabilities
5. **Detect cryptographic weaknesses** (weak algorithms, hardcoded secrets)

## Dependencies

This application uses intentionally vulnerable or outdated components for testing:

- Flask 2.3.2
- SQLAlchemy 1.4.48
- Various cryptographic libraries with weak implementations
- XML parsers with XXE vulnerabilities enabled

## Directory Structure

```
vulnproj/
├── app.py              # Main vulnerable application
├── requirements.txt    # Python dependencies
├── README.md          # This documentation
└── vulnerable.db      # SQLite database (created on first run)
```

## Development Notes

- The application automatically creates a default admin user on first run
- SQLite database is created automatically
- All vulnerabilities are intentionally implemented with clear comments
- False positive cases demonstrate proper security implementations

## License

This code is for educational and testing purposes only. Use at your own risk.
