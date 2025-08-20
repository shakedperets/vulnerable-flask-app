#!/usr/bin/env python3
"""
Vulnerable Flask Application for SAST Testing
This application contains intentional security vulnerabilities for testing purposes.
DO NOT USE IN PRODUCTION!
"""

import os
import sqlite3
import subprocess
import hashlib
import base64
import pickle
import jwt
import requests
import xml.etree.ElementTree as ET
from xml.sax import make_parser
from xml.sax.handler import ContentHandler
import ldap3
import pymongo
import redis
from datetime import datetime, timedelta
import logging
from functools import wraps

from flask import Flask, request, render_template_string, jsonify, session, redirect, url_for, make_response, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from Crypto.Cipher import DES, AES
from Crypto.Random import get_random_bytes
import bcrypt

app = Flask(__name__)

# A05:2021 – Security Misconfiguration - Debug mode enabled in production
app.config['DEBUG'] = True

# A02:2021 – Cryptographic Failures - Weak secret key
app.config['SECRET_KEY'] = 'weak_secret_key_123'

# A05:2021 – Security Misconfiguration - Database with default credentials
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vulnerable.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(50), default='user')
    api_key = db.Column(db.String(100))

class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'))

class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    amount = db.Column(db.Float)
    card_number = db.Column(db.String(20))

# Setup logging - A09:2021 – Security Logging and Monitoring Failures
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@app.before_first_request
def create_tables():
    db.create_all()
    # Create default admin user with weak password
    if not User.query.filter_by(username='admin').first():
        # A02:2021 – Cryptographic Failures - Password stored in plain text
        admin = User(username='admin', password='admin123', email='admin@example.com', role='admin')
        db.session.add(admin)
        db.session.commit()

# ==================== A03:2021 – Injection Vulnerabilities ====================

@app.route('/login', methods=['GET', 'POST'])
def login():
    """A03:2021 - SQL Injection vulnerability in login"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # SQL Injection vulnerability - user input directly concatenated
        query = f"SELECT * FROM user WHERE username = '{username}' AND password = '{password}'"
        
        # A09:2021 – Security Logging and Monitoring Failures - Sensitive data in logs
        logger.info(f"Login attempt for user: {username} with password: {password}")
        
        conn = sqlite3.connect('vulnerable.db')
        cursor = conn.cursor()
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        if user:
            session['user_id'] = user[0]
            session['username'] = user[1]
            session['role'] = user[4]
            return redirect(url_for('dashboard'))
        else:
            return "Login failed"
    
    return '''
    <form method="post">
        Username: <input type="text" name="username"><br>
        Password: <input type="password" name="password"><br>
        <input type="submit" value="Login">
    </form>
    '''

@app.route('/search')
def search():
    """A03:2021 - NoSQL Injection vulnerability"""
    query = request.args.get('q', '')
    
    # NoSQL Injection vulnerability
    client = pymongo.MongoClient('mongodb://localhost:27017/')
    db_mongo = client['vulnerable_db']
    collection = db_mongo['users']
    
    # Dangerous - allows injection of MongoDB operators
    result = collection.find({"$where": f"this.username.includes('{query}')"})
    
    return jsonify([doc for doc in result])

@app.route('/execute')
def execute_command():
    """A03:2021 - Command Injection vulnerability"""
    cmd = request.args.get('cmd', 'ls')
    
    # Command Injection vulnerability - user input directly passed to shell
    try:
        result = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT)
        return f"<pre>{result.decode()}</pre>"
    except subprocess.CalledProcessError as e:
        return f"Error: {e.output.decode()}"

@app.route('/ldap_search')
def ldap_search():
    """A03:2021 - LDAP Injection vulnerability"""
    username = request.args.get('username', '')
    
    # LDAP Injection vulnerability
    server = ldap3.Server('ldap://localhost:389')
    conn = ldap3.Connection(server, auto_bind=True)
    
    # Dangerous - user input directly interpolated into LDAP filter
    search_filter = f"(uid={username})"
    conn.search('dc=example,dc=com', search_filter)
    
    return jsonify([str(entry) for entry in conn.entries])

# ==================== A01:2021 – Broken Access Control ====================

@app.route('/admin')
def admin_panel():
    """A01:2021 - Missing access control checks"""
    # No proper authorization check - any logged in user can access admin panel
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Should check if user has admin role, but doesn't
    users = User.query.all()
    return f"<h1>Admin Panel</h1><p>Users: {[u.username for u in users]}</p>"

@app.route('/user/<int:user_id>')
def user_profile(user_id):
    """A01:2021 - Insecure Direct Object Reference (IDOR)"""
    # No access control - any user can view any other user's profile
    user = User.query.get(user_id)
    if user:
        return f"<h1>User Profile</h1><p>Username: {user.username}</p><p>Email: {user.email}</p>"
    return "User not found"

@app.route('/documents/<int:doc_id>')
def view_document(doc_id):
    """A01:2021 - Missing access control on document access"""
    # No check if user owns the document
    document = Document.query.get(doc_id)
    if document:
        return f"<h1>Document: {document.filename}</h1><p>{document.content}</p>"
    return "Document not found"

@app.route('/delete_user/<int:user_id>')
def delete_user(user_id):
    """A01:2021 - Missing authorization for sensitive operations"""
    # No admin check for user deletion
    user = User.query.get(user_id)
    if user:
        db.session.delete(user)
        db.session.commit()
        return f"User {user.username} deleted"
    return "User not found"

# ==================== A02:2021 – Cryptographic Failures ====================

@app.route('/encrypt')
def encrypt_data():
    """A02:2021 - Use of weak encryption algorithms"""
    data = request.args.get('data', 'secret')
    
    # Weak encryption - DES is considered broken
    key = b'weakkey1'  # 8 bytes for DES
    cipher = DES.new(key, DES.MODE_ECB)
    
    # Pad data to 8 bytes
    padded_data = data.ljust(8)[:8].encode()
    encrypted = cipher.encrypt(padded_data)
    
    return f"Encrypted (DES): {base64.b64encode(encrypted).decode()}"

@app.route('/hash_password')
def hash_password():
    """A02:2021 - Weak password hashing"""
    password = request.args.get('password', 'secret')
    
    # Weak hashing - MD5 is cryptographically broken
    weak_hash = hashlib.md5(password.encode()).hexdigest()
    
    # Also using SHA1 which is also weak
    sha1_hash = hashlib.sha1(password.encode()).hexdigest()
    
    return f"MD5: {weak_hash}<br>SHA1: {sha1_hash}"

@app.route('/generate_token')
def generate_token():
    """A02:2021 - Weak JWT implementation"""
    username = request.args.get('username', 'guest')
    
    # Weak JWT - using 'none' algorithm
    payload = {
        'username': username,
        'exp': datetime.utcnow() + timedelta(hours=24)
    }
    
    # Dangerous - 'none' algorithm allows tampering
    token = jwt.encode(payload, '', algorithm='none')
    
    return f"Token: {token}"

@app.route('/store_sensitive')
def store_sensitive():
    """A02:2021 - Sensitive data exposure"""
    credit_card = request.args.get('cc', '4111111111111111')
    ssn = request.args.get('ssn', '123-45-6789')
    
    # Storing sensitive data in plain text
    payment = Payment(user_id=1, amount=100.0, card_number=credit_card)
    db.session.add(payment)
    db.session.commit()
    
    # Also exposing in response
    return f"Stored credit card: {credit_card}, SSN: {ssn}"

# ==================== A04:2021 – Insecure Design ====================

@app.route('/reset_password')
def reset_password():
    """A04:2021 - Insecure password reset design"""
    username = request.args.get('username', '')
    
    if username:
        user = User.query.filter_by(username=username).first()
        if user:
            # Insecure - predictable reset token
            reset_token = hashlib.md5(f"{username}reset".encode()).hexdigest()
            
            # Insecure - reset link contains sensitive info
            reset_link = f"/do_reset?token={reset_token}&user={username}"
            
            return f"Password reset link: <a href='{reset_link}'>Reset Password</a>"
    
    return "User not found"

@app.route('/transfer_funds')
def transfer_funds():
    """A04:2021 - Insufficient business logic validation"""
    from_account = request.args.get('from', '')
    to_account = request.args.get('to', '')
    amount = float(request.args.get('amount', 0))
    
    # Business logic flaw - no validation of negative amounts
    # Allows transferring negative money (receiving money instead)
    if amount != 0:
        return f"Transferred ${amount} from {from_account} to {to_account}"
    
    return "Invalid transfer"

@app.route('/purchase')
def purchase():
    """A04:2021 - Race condition vulnerability"""
    item_id = request.args.get('item_id', '')
    quantity = int(request.args.get('quantity', 1))
    
    # Race condition - no proper locking mechanism
    # Multiple requests could deplete inventory incorrectly
    current_stock = 10  # Simulated stock
    
    if quantity <= current_stock:
        new_stock = current_stock - quantity
        # Vulnerability: gap between check and update
        return f"Purchase successful. Remaining stock: {new_stock}"
    
    return "Insufficient stock"

# ==================== A06:2021 – Vulnerable and Outdated Components ====================

@app.route('/parse_xml')
def parse_xml():
    """A06:2021 - XML External Entity (XXE) vulnerability"""
    xml_data = request.args.get('xml', '<root>test</root>')
    
    # XXE vulnerability - XML parser allows external entities
    try:
        # Dangerous - allows XXE attacks
        root = ET.fromstring(xml_data)
        return f"Parsed XML: {ET.tostring(root).decode()}"
    except ET.ParseError as e:
        return f"XML Parse Error: {str(e)}"

@app.route('/deserialize')
def deserialize_data():
    """A06:2021 - Insecure deserialization"""
    data = request.args.get('data', '')
    
    if data:
        try:
            # Dangerous - pickle.loads can execute arbitrary code
            decoded_data = base64.b64decode(data)
            obj = pickle.loads(decoded_data)
            return f"Deserialized: {obj}"
        except Exception as e:
            return f"Deserialization error: {str(e)}"
    
    return "No data provided"

# ==================== A07:2021 – Identification and Authentication Failures ====================

@app.route('/weak_session')
def weak_session():
    """A07:2021 - Weak session management"""
    username = request.args.get('username', 'guest')
    
    # Weak session - predictable session ID
    session_id = hashlib.md5(f"{username}{datetime.now().hour}".encode()).hexdigest()
    
    response = make_response(f"Session created for {username}")
    # Insecure cookie settings
    response.set_cookie('session_id', session_id, httponly=False, secure=False)
    
    return response

@app.route('/brute_force_login', methods=['POST'])
def brute_force_login():
    """A07:2021 - No brute force protection"""
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    
    # No rate limiting or account lockout
    user = User.query.filter_by(username=username, password=password).first()
    
    if user:
        return "Login successful"
    else:
        # Information disclosure - different messages for invalid user vs wrong password
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            return "Wrong password"
        else:
            return "User does not exist"

@app.route('/change_password')
def change_password():
    """A07:2021 - Weak password policy"""
    new_password = request.args.get('password', '')
    
    # No password complexity requirements
    if len(new_password) > 0:
        if 'user_id' in session:
            user = User.query.get(session['user_id'])
            user.password = new_password  # Plain text storage
            db.session.commit()
            return "Password changed successfully"
    
    return "Password change failed"

# ==================== A08:2021 – Software and Data Integrity Failures ====================

@app.route('/update_profile')
def update_profile():
    """A08:2021 - Insufficient integrity verification"""
    # Accepts unsigned user profile updates
    profile_data = request.args.get('profile', '{}')
    
    try:
        # No signature verification for critical profile updates
        import json
        profile = json.loads(profile_data)
        
        if 'user_id' in session:
            user = User.query.get(session['user_id'])
            # Dangerous - allows privilege escalation
            if 'role' in profile:
                user.role = profile['role']  # Can set admin role
            if 'email' in profile:
                user.email = profile['email']
            
            db.session.commit()
            return f"Profile updated: {profile}"
    
    except json.JSONDecodeError:
        return "Invalid profile data"
    
    return "Update failed"

@app.route('/upload_plugin')
def upload_plugin():
    """A08:2021 - Insecure plugin/component loading"""
    plugin_url = request.args.get('url', '')
    
    if plugin_url:
        try:
            # Dangerous - downloads and executes untrusted code
            response = requests.get(plugin_url)
            plugin_code = response.text
            
            # Executes arbitrary code from untrusted source
            exec(plugin_code)
            
            return "Plugin loaded successfully"
        except Exception as e:
            return f"Plugin load error: {str(e)}"
    
    return "No plugin URL provided"

# ==================== A10:2021 – Server-Side Request Forgery (SSRF) ====================

@app.route('/fetch_url')
def fetch_url():
    """A10:2021 - Server-Side Request Forgery (SSRF)"""
    url = request.args.get('url', '')
    
    if url:
        try:
            # SSRF vulnerability - no URL validation
            response = requests.get(url, timeout=10)
            return f"Content: {response.text[:500]}..."
        except requests.RequestException as e:
            return f"Request failed: {str(e)}"
    
    return "No URL provided"

@app.route('/proxy')
def proxy_request():
    """A10:2021 - SSRF via proxy functionality"""
    target = request.args.get('target', '')
    
    if target:
        # No validation - can access internal services
        try:
            # Dangerous - allows access to internal networks
            response = requests.get(f"http://{target}")
            return response.text
        except Exception as e:
            return f"Proxy error: {str(e)}"
    
    return "No target specified"

@app.route('/webhook')
def webhook():
    """A10:2021 - SSRF via webhook"""
    callback_url = request.args.get('callback', '')
    data = request.args.get('data', 'test')
    
    if callback_url:
        try:
            # SSRF via webhook - no URL validation
            requests.post(callback_url, json={'data': data})
            return "Webhook sent successfully"
        except Exception as e:
            return f"Webhook error: {str(e)}"
    
    return "No callback URL provided"

# ==================== Additional Common Vulnerabilities ====================

@app.route('/reflect')
def reflected_xss():
    """Cross-Site Scripting (XSS) - Reflected"""
    name = request.args.get('name', 'Guest')
    
    # XSS vulnerability - user input directly reflected without sanitization
    return f"<h1>Hello {name}!</h1>"

@app.route('/search_results')
def stored_xss():
    """Cross-Site Scripting (XSS) - Stored"""
    query = request.args.get('q', '')
    
    if query:
        # Simulated storage of user input
        # In real app, this would be stored in database
        stored_queries = session.get('queries', [])
        stored_queries.append(query)
        session['queries'] = stored_queries
    
    # XSS vulnerability - stored user input rendered without sanitization
    queries_html = "".join([f"<li>{q}</li>" for q in session.get('queries', [])])
    
    return f"""
    <h1>Search Results</h1>
    <form>
        <input type="text" name="q" placeholder="Search...">
        <input type="submit" value="Search">
    </form>
    <h2>Previous Searches:</h2>
    <ul>{queries_html}</ul>
    """

@app.route('/download')
def path_traversal():
    """Path Traversal vulnerability"""
    filename = request.args.get('file', 'default.txt')
    
    # Path traversal vulnerability - no path sanitization
    try:
        return send_file(filename)
    except FileNotFoundError:
        return f"File {filename} not found"

@app.route('/template')
def template_injection():
    """Server-Side Template Injection (SSTI)"""
    template = request.args.get('template', 'Hello World!')
    
    # SSTI vulnerability - user input directly used in template
    return render_template_string(template)

@app.route('/redirect')
def open_redirect():
    """Open Redirect vulnerability"""
    url = request.args.get('url', '/')
    
    # Open redirect vulnerability - no URL validation
    return redirect(url)

@app.route('/cors')
def cors_misconfiguration():
    """CORS Misconfiguration"""
    origin = request.headers.get('Origin', '*')
    
    # Dangerous CORS policy
    response = jsonify({'data': 'sensitive information'})
    response.headers['Access-Control-Allow-Origin'] = origin
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    
    return response

# ==================== False Positive Cases ====================

@app.route('/safe_sql')
def safe_sql():
    """FALSE POSITIVE - Safe SQL query using parameterization"""
    username = request.args.get('username', '')
    
    # This is SAFE - using parameterized query
    user = User.query.filter_by(username=username).first()
    
    if user:
        return f"User found: {user.username}"
    return "User not found"

@app.route('/safe_command')
def safe_command():
    """FALSE POSITIVE - Safe command execution with validation"""
    action = request.args.get('action', 'status')
    
    # This is SAFE - whitelist approach
    allowed_actions = ['status', 'info', 'help']
    
    if action in allowed_actions:
        # Safe - no user input passed directly to shell
        if action == 'status':
            return "System status: OK"
        elif action == 'info':
            return "System info: Flask App"
        else:
            return "Help: Available actions - status, info, help"
    
    return "Invalid action"

@app.route('/safe_template')
def safe_template():
    """FALSE POSITIVE - Safe template rendering"""
    name = request.args.get('name', 'Guest')
    
    # This is SAFE - using template with proper escaping
    template = """
    <h1>Hello {{ name }}!</h1>
    <p>Welcome to our secure application.</p>
    """
    
    # Flask automatically escapes variables in templates
    return render_template_string(template, name=name)

@app.route('/safe_auth')
def safe_auth():
    """FALSE POSITIVE - Proper authentication check"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # This is SAFE - proper authorization check
    if session.get('role') != 'admin':
        return "Access denied - Admin role required"
    
    return "Admin area - access granted"

@app.route('/safe_crypto')
def safe_crypto():
    """FALSE POSITIVE - Strong cryptography implementation"""
    data = request.args.get('data', 'secret')
    
    # This is SAFE - using strong encryption
    key = get_random_bytes(32)  # 256-bit key for AES
    cipher = AES.new(key, AES.MODE_GCM)
    
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())
    
    return f"Safely encrypted with AES-256-GCM"

@app.route('/safe_hash')
def safe_hash():
    """FALSE POSITIVE - Strong password hashing"""
    password = request.args.get('password', 'secret')
    
    # This is SAFE - using bcrypt with salt
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    
    return f"Safely hashed with bcrypt"

# ==================== Dashboard and Utility Routes ====================

@app.route('/')
def dashboard():
    """Main dashboard showing all available vulnerable endpoints"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    endpoints = """
    <h1>Vulnerable Flask Application - SAST Testing</h1>
    <p><strong>WARNING: This application contains intentional vulnerabilities!</strong></p>
    
    <h2>OWASP Top 10 Vulnerabilities:</h2>
    <ul>
        <li><a href="/admin">A01 - Broken Access Control</a></li>
        <li><a href="/encrypt?data=secret">A02 - Cryptographic Failures</a></li>
        <li><a href="/search?q=test">A03 - Injection (NoSQL)</a></li>
        <li><a href="/reset_password?username=admin">A04 - Insecure Design</a></li>
        <li><a href="/weak_session?username=test">A07 - Authentication Failures</a></li>
        <li><a href="/update_profile?profile={\"role\":\"admin\"}">A08 - Data Integrity Failures</a></li>
        <li><a href="/fetch_url?url=http://localhost:8080">A10 - SSRF</a></li>
    </ul>
    
    <h2>Additional Vulnerabilities:</h2>
    <ul>
        <li><a href="/reflect?name=<script>alert('XSS')</script>">XSS - Reflected</a></li>
        <li><a href="/search_results">XSS - Stored</a></li>
        <li><a href="/download?file=../../../etc/passwd">Path Traversal</a></li>
        <li><a href="/template?template={{7*7}}">Template Injection</a></li>
        <li><a href="/redirect?url=http://evil.com">Open Redirect</a></li>
    </ul>
    
    <h2>False Positive Tests:</h2>
    <ul>
        <li><a href="/safe_sql?username=test">Safe SQL Query</a></li>
        <li><a href="/safe_command?action=status">Safe Command</a></li>
        <li><a href="/safe_template?name=test">Safe Template</a></li>
        <li><a href="/safe_auth">Safe Auth Check</a></li>
    </ul>
    
    <p><a href="/logout">Logout</a></p>
    """
    
    return endpoints

@app.route('/logout')
def logout():
    """Logout functionality"""
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Create default admin user if not exists
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin', password='admin123', email='admin@example.com', role='admin')
            db.session.add(admin)
            db.session.commit()
    
    # A05:2021 – Security Misconfiguration - Running on all interfaces
    app.run(host='0.0.0.0', port=5000, debug=True)
