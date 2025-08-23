import os
import re
import json
import joblib
import socket
import ssl
import whois
import requests
from datetime import datetime
from urllib.parse import urlparse
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, jsonify, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from database import Database

# ------------------------------------------------------------------
# Paths
# ------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
MODEL_DIR = os.path.join(BASE_DIR, "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_xgb_model.pkl")
USER_DB_PATH = os.path.join(BASE_DIR, "users.json")

# Debug print
print("=== SMART SHIELD STARTUP DEBUG ===")
print("BASE_DIR     :", BASE_DIR)
print("TEMPLATE_DIR :", TEMPLATE_DIR)
print("MODEL_PATH   :", MODEL_PATH)
print("USER_DB_PATH :", USER_DB_PATH)
if os.path.isdir(TEMPLATE_DIR):
    print("Templates found:", os.listdir(TEMPLATE_DIR))
else:
    print("!! TEMPLATE DIR NOT FOUND !!")
print("===================================")

# ------------------------------------------------------------------
# Flask App
# ------------------------------------------------------------------
app = Flask(__name__, template_folder=TEMPLATE_DIR)
app.secret_key = "secret_key_123"  # change in production!

# ------------------------------------------------------------------
# User database helpers
# ------------------------------------------------------------------
def load_users():
    """Load user credentials from JSON file."""
    if not os.path.exists(USER_DB_PATH):
        # seed with default admin
        return {"admin": generate_password_hash("admin123")}
    try:
        with open(USER_DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception as e:
        print("Error loading users.json:", e)
        return {}

def save_users(users: dict):
    """Save user credentials to JSON file."""
    try:
        with open(USER_DB_PATH, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=2)
    except Exception as e:
        print("Error saving users.json:", e)

# Initialize database
db = Database(BASE_DIR)

# ------------------------------------------------------------------
# Enhanced Feature Extraction and Analysis
# ------------------------------------------------------------------
def get_ssl_info(domain):
    """Get SSL certificate information."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                return {
                    'valid': True,
                    'issuer': dict(x[0] for x in cert['issuer']),
                    'expiry': cert['notAfter'],
                    'subject': dict(x[0] for x in cert['subject'])
                }
    except:
        return {'valid': False}

def get_domain_age(domain):
    """Get domain registration age."""
    try:
        w = whois.whois(domain)
        if w.creation_date:
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            else:
                creation_date = w.creation_date
            age_days = (datetime.now() - creation_date).days
            return age_days if age_days > 0 else None
    except:
        pass
    return None

def get_ip_address(domain):
    """Get IP address of the domain."""
    try:
        return socket.gethostbyname(domain)
    except:
        return None

def extract_features(url: str):
    """Return feature vector used by the model."""
    features = []
    
    try:
        # Ensure URL has protocol
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        path = parsed_url.path.lower()
    except:
        # If URL parsing fails, use default values
        domain = ""
        path = ""
        url = str(url)  # Ensure it's a string
    
    # 1. IP Address in URL
    features.append(1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}", url) else 0)
    
    # 2. URL Length
    features.append(len(url))
    
    # 3. @ symbol
    features.append(1 if "@" in url else 0)
    
    # 4. Redirecting with //
    features.append(1 if url.count("//") > 1 else 0)
    
    # 5. Prefix-Suffix (- in domain)
    features.append(1 if '-' in domain else 0)
    
    # 6. Subdomain count
    features.append(len(domain.split('.')) - 1)
    
    # 7. Domain length
    features.append(len(domain))
    
    # 8. Path length
    features.append(len(path))
    
    # 9. Number of dots in domain
    features.append(domain.count('.'))
    
    # 10. Number of hyphens in domain
    features.append(domain.count('-'))
    
    # 11. Number of underscores in domain
    features.append(domain.count('_'))
    
    # 12. Number of slashes in path
    features.append(path.count('/'))
    
    # 13. Number of equal signs in URL
    features.append(url.count('='))
    
    # 14. Number of question marks in URL
    features.append(url.count('?'))
    
    # 15. Number of percent signs in URL
    features.append(url.count('%'))
    
    # 16. Number of ampersands in URL
    features.append(url.count('&'))
    
    # 17. Number of tildes in URL
    features.append(url.count('~'))
    
    # 18. Number of spaces in URL
    features.append(url.count(' '))
    
    # 19. Number of tabs in URL
    features.append(url.count('\t'))
    
    # 20. Number of dots in path
    features.append(path.count('.'))
    
    # 21. Suspicious keywords in URL
    suspicious_keywords = ['login', 'signin', 'bank', 'secure', 'update', 'verify', 'account']
    features.append(sum(1 for keyword in suspicious_keywords if keyword in url.lower()))
    
    return features

# ------------------------------------------------------------------
# Load Model
# ------------------------------------------------------------------
try:
    model = joblib.load(MODEL_PATH)
    print("Model loaded successfully.")
except Exception as e:
    print("ERROR loading model:", e)
    model = None  # graceful fail

# ------------------------------------------------------------------
# Validation Utilities
# ------------------------------------------------------------------
ALLOWED_PW_CHARS_RE = re.compile(r'^[A-Za-z0-9!@#$%^&*()_\-+=\[\]{}|;:\'",.<>/?`~]*$')
UPPER_RE = re.compile(r'[A-Z]')
SPECIAL_RE = re.compile(r'[!@#$%^&*()_\-+=\[\]{}|;:\'",.<>/?`~]')

def validate_password(pw: str):
    """Server-side password validation."""
    if not ALLOWED_PW_CHARS_RE.fullmatch(pw):
        return False, "Password contains invalid characters."
    if not UPPER_RE.search(pw):
        return False, "Password must contain at least one uppercase letter."
    if not SPECIAL_RE.search(pw):
        return False, "Password must contain at least one special character."
    return True, ""

def validate_username(name: str):
    """Allow simple alphanumeric + underscore usernames."""
    if not name:
        return False, "Username is required."
    if not re.fullmatch(r'[A-Za-z0-9_]+', name):
        return False, "Username may contain letters, numbers, underscore only."
    return True, ""

# ------------------------------------------------------------------
# Routes
# ------------------------------------------------------------------
@app.route("/")
def landing():
    return render_template("landing.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        user_data = db.get_user(username)
        if user_data and check_password_hash(user_data["password"], password) and user_data["is_active"]:
            session["user"] = username
            session["role"] = user_data["role"]
            return redirect(url_for("home"))
        else:
            error = "Invalid username or password."
    return render_template("login.html", error=error)

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    success = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()

        ok_u, msg_u = validate_username(username)
        if not ok_u:
            error = msg_u
        elif db.get_user(username):
            error = "Username already exists. Please choose another."
        else:
            ok_p, msg_p = validate_password(password)
            if not ok_p:
                error = msg_p
            else:
                hashed_password = generate_password_hash(password)
                if db.add_user(username, hashed_password, email):
                    success = "Registration successful! Please log in."
                    return redirect(url_for("login"))
                else:
                    error = "Registration failed. Please try again."

    return render_template("register.html", error=error, success=success)

@app.route("/home", methods=["GET", "POST"])
def home():
    if "user" not in session:
        return redirect(url_for("login"))

    result = None
    url_value = ""
    detailed_info = {}
    
    if request.method == "POST":
        url_value = request.form.get("url", "").strip()
        if url_value:
            if model is None:
                result = "⚠️ Model not loaded — cannot classify."
            else:
                try:
                    # Ensure URL has protocol
                    if not url_value.startswith(('http://', 'https://')):
                        url_value = 'https://' + url_value
                    
                    parsed_url = urlparse(url_value)
                    domain = parsed_url.netloc.lower()
                    
                    # Get additional information
                    ssl_info = get_ssl_info(domain)
                    domain_age = get_domain_age(domain)
                    ip_address = get_ip_address(domain)
                    
                    # Extract features and predict
                    features = extract_features(url_value)
                    prediction = model.predict([features])[0]
                    confidence = model.predict_proba([features])[0]
                    confidence_score = confidence[prediction]
                    
                    # Add debugging information
                    print(f"URL: {url_value}")
                    print(f"Features: {features}")
                    print(f"Prediction: {prediction}")
                    print(f"Confidence: {confidence_score:.3f}")
                    
                    # Prepare detailed information
                    detailed_info = {
                        'url': url_value,
                        'domain': domain,
                        'ssl_valid': ssl_info['valid'],
                        'ssl_issuer': ssl_info.get('issuer', {}).get('commonName', 'Unknown') if ssl_info['valid'] else 'No SSL',
                        'domain_age': domain_age if domain_age and domain_age > 0 else None,
                        'ip_address': ip_address if ip_address else None,
                        'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                        'confidence': f"{confidence_score:.1%}"
                    }
                    
                    # Improve prediction accuracy for well-known domains
                    trusted_domains = [
                        'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'instagram.com',
                        'linkedin.com', 'github.com', 'stackoverflow.com', 'reddit.com', 'amazon.com',
                        'microsoft.com', 'apple.com', 'netflix.com', 'spotify.com', 'discord.com',
                        'whatsapp.com', 'telegram.org', 'zoom.us', 'slack.com', 'dropbox.com',
                        'flipkart.com', 'snapdeal.com', 'myntra.com', 'paytmmall.com', 'ajio.com',
                        'nykaa.com', 'croma.com', 'reliance.com', 'tata.com', 'infosys.com',
                        'wipro.com', 'tcs.com', 'hcl.com', 'techmahindra.com', 'mindtree.com'
                    ]
                    
                    # Additional security checks for suspicious domains
                    suspicious_indicators = 0
                    
                    # Check for suspicious patterns
                    if not ssl_info['valid']:
                        suspicious_indicators += 1
                    if domain_age is None or domain_age < 30:  # Less than 30 days old
                        suspicious_indicators += 1
                    if ip_address is None:
                        suspicious_indicators += 1
                    if len(domain) > 20:  # Very long domain names
                        suspicious_indicators += 1
                    if domain.count('.') > 2:  # Too many subdomains
                        suspicious_indicators += 1
                    
                    # If it's a trusted domain, override the prediction
                    if domain.lower() in trusted_domains or any(trusted in domain.lower() for trusted in trusted_domains):
                        detailed_info['prediction'] = 'Legitimate'
                        detailed_info['confidence'] = '95.0%'
                        detailed_info['hide_details'] = False  # Show details for trusted sites
                        prediction = 0  # Override for result display
                        result = f"✅ Legitimate Website (Confidence: 95.0%)"
                        detailed_info['is_trusted'] = True
                    else:
                        # Use actual model confidence for non-trusted domains
                        detailed_info['confidence'] = f"{confidence_score:.1%}"
                        detailed_info['is_trusted'] = False
                        
                        # If multiple suspicious indicators, mark as phishing
                        if suspicious_indicators >= 2:
                            detailed_info['prediction'] = 'Phishing'
                            detailed_info['hide_details'] = True  # Hide all details for phishing
                            result = f"⚠️ Phishing Website (High Risk - Multiple Suspicious Indicators)"
                        elif prediction == 1:
                            detailed_info['prediction'] = 'Phishing'
                            detailed_info['hide_details'] = True  # Hide all details for phishing
                            result = f"⚠️ Phishing Website (Confidence: {confidence_score:.1%})"
                        else:
                            detailed_info['hide_details'] = False  # Show details for legitimate sites
                            result = f"✅ Legitimate Website (Confidence: {confidence_score:.1%})"
                    
                    # Save to history
                    db.add_history_entry(session.get("user"), url_value, result, detailed_info)
                        
                except Exception as e:
                    result = f"Error classifying URL: {e}"
                    detailed_info = {'error': str(e)}
    
    return render_template("index.html", result=result, url_value=url_value, 
                         user=session.get("user"), role=session.get("role"), detailed_info=detailed_info)

@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("role", None)
    return redirect(url_for("landing"))

@app.route("/about")
def about():
    if "user" not in session:
        return redirect(url_for("login"))
    
    return render_template("about.html", user=session.get("user"), role=session.get("role"))




@app.route("/history")
def history():
    if "user" not in session:
        return redirect(url_for("login"))
    
    user_history = db.get_user_history(session.get("user"))
    return render_template("history.html", user=session.get("user"), role=session.get("role"), history=user_history)

@app.route("/admin")
def admin():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    users = db.get_all_users()
    history = db.get_all_history()
    return render_template("admin.html", user=session.get("user"), users=users, history=history)

@app.route("/admin/delete_user/<username>")
def delete_user(username):
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    if db.delete_user(username):
        flash(f"User {username} deleted successfully.")
    else:
        flash(f"Failed to delete user {username}.")
    
    return redirect(url_for("admin"))

@app.route("/admin/toggle_user/<username>")
def toggle_user(username):
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    user_data = db.get_user(username)
    if user_data:
        new_status = not user_data["is_active"]
        if db.update_user_status(username, new_status):
            status = "activated" if new_status else "deactivated"
            flash(f"User {username} {status} successfully.")
        else:
            flash(f"Failed to update user {username}.")
    
    return redirect(url_for("admin"))

@app.route("/admin/clear_history/<username>")
def clear_user_history(username):
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    if db.clear_user_history(username):
        flash(f"History cleared for user {username}.")
    else:
        flash(f"Failed to clear history for user {username}.")
    
    return redirect(url_for("admin"))

@app.route("/admin/clear_all_history")
def clear_all_history():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    if db.clear_all_history():
        flash("All history cleared successfully.")
    else:
        flash("Failed to clear all history.")
    
    return redirect(url_for("admin"))

@app.route("/admin/mark_contact_read/<int:index>")
def mark_contact_read(index):
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    if db.mark_contact_read(index):
        flash("Message marked as read.")
    else:
        flash("Failed to mark message as read.")
    
    return redirect(url_for("admin"))

@app.route("/admin/delete_contact/<int:index>")
def delete_contact(index):
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))
    
    if db.delete_contact_message(index):
        flash("Message deleted successfully.")
    else:
        flash("Failed to delete message.")
    
    return redirect(url_for("admin"))

# ------------------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True)
