# model_training/train_model_fixed.py
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.preprocessing import StandardScaler
import joblib
import re
from urllib.parse import urlparse
import numpy as np

# ---------- Balanced Feature Extraction Function ----------
def extract_balanced_features(url):
    features = []
    
    try:
        # Ensure URL has protocol
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        path = parsed_url.path.lower()
    except:
        # If URL parsing fails, use default values
        domain = ""
        path = ""
        url = str(url)
    
    # Core phishing indicators (more reliable)
    features.append(1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}", url) else 0)  # IP Address
    features.append(1 if "@" in url else 0)  # @ symbol
    features.append(1 if url.count("//") > 1 else 0)  # Double slash redirect
    features.append(1 if '-' in domain else 0)  # Hyphens in domain
    features.append(1 if '_' in domain else 0)  # Underscores in domain
    
    # URL structure features
    features.append(len(url))  # URL length
    features.append(len(domain))  # Domain length
    features.append(len(path))  # Path length
    features.append(len(domain.split('.')) - 1)  # Subdomain count
    
    # Character frequency (normalized)
    features.append(domain.count('.') / max(len(domain), 1))  # Dot density
    features.append(domain.count('-') / max(len(domain), 1))  # Hyphen density
    features.append(domain.count('_') / max(len(domain), 1))  # Underscore density
    
    # Suspicious patterns
    features.append(1 if any(word in domain for word in ['secure', 'login', 'signin', 'account']) else 0)
    features.append(1 if any(word in domain for word in ['paypal', 'bank', 'credit', 'card']) else 0)
    features.append(1 if any(word in domain for word in ['update', 'verify', 'confirm']) else 0)
    
    # Path analysis
    features.append(path.count('/'))  # Directory depth
    features.append(path.count('.'))  # Files in path
    features.append(1 if '?' in url else 0)  # Has query parameters
    features.append(1 if '=' in url else 0)  # Has form data
    
    # Domain age indicators (simplified)
    features.append(1 if len(domain.split('.')) > 2 else 0)  # Deep subdomains
    features.append(1 if any(char.isdigit() for char in domain) else 0)  # Numbers in domain
    
    return features

# ---------- Load and Balance Dataset ----------
print("Loading dataset...")
df = pd.read_csv('../dataset/phishing_site_urls.csv')
print(f"Original dataset: {len(df)} URLs")

# Balance the dataset
good_urls = df[df['Label'] == 'good']
bad_urls = df[df['Label'] == 'bad']

# Take equal samples from both classes
min_samples = min(len(good_urls), len(bad_urls))
balanced_df = pd.concat([
    good_urls.sample(n=min_samples, random_state=42),
    bad_urls.sample(n=min_samples, random_state=42)
]).sample(frac=1, random_state=42).reset_index(drop=True)

print(f"Balanced dataset: {len(balanced_df)} URLs")
print(f"Good URLs: {len(balanced_df[balanced_df['Label'] == 'good'])}")
print(f"Bad URLs: {len(balanced_df[balanced_df['Label'] == 'bad'])}")

# ---------- Feature Extraction ----------
print("Extracting features...")
feature_list = []
for i, url in enumerate(balanced_df['URL']):
    if i % 10000 == 0:
        print(f"Processed {i}/{len(balanced_df)} URLs")
    feature_list.append(extract_balanced_features(url))

# Feature names
feature_names = [
    'ip_address', 'at_symbol', 'double_slash', 'hyphens_in_domain', 'underscores_in_domain',
    'url_length', 'domain_length', 'path_length', 'subdomain_count',
    'dot_density', 'hyphen_density', 'underscore_density',
    'security_keywords', 'financial_keywords', 'action_keywords',
    'directory_depth', 'files_in_path', 'has_query', 'has_form_data',
    'deep_subdomains', 'numbers_in_domain'
]

X = pd.DataFrame(feature_list, columns=feature_names)
print(f"Features extracted: {X.shape}")

# ---------- Label Conversion ----------
y = balanced_df['Label'].map({'good': 0, 'bad': 1})
print(f"Labels: {y.value_counts()}")

# ---------- Feature Scaling ----------
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# ---------- Train-Test Split ----------
X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42, stratify=y)
print(f"Training set: {X_train.shape}, Test set: {X_test.shape}")

# ---------- Model Training with Better Parameters ----------
print("Training balanced XGBoost model...")
model = xgb.XGBClassifier(
    n_estimators=50,
    max_depth=4,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    random_state=42,
    eval_metric='logloss',
    scale_pos_weight=1  # Balanced classes
)
model.fit(X_train, y_train)

# ---------- Evaluation ----------
print("\nModel Evaluation:")
y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred))

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
print(f"\nConfusion Matrix:")
print(cm)

# Feature Importance
feature_importance = pd.DataFrame({
    'feature': feature_names,
    'importance': model.feature_importances_
}).sort_values('importance', ascending=False)

print(f"\nTop 10 Most Important Features:")
print(feature_importance.head(10))

# ---------- Save Model and Scaler ----------
joblib.dump(model, '../backend/model/phishing_xgb_model.pkl')
joblib.dump(scaler, '../backend/model/scaler.pkl')
print("\n✅ Balanced model and scaler saved")

# Test with known legitimate and suspicious URLs
test_urls = [
    ("google.com", "Legitimate"),
    ("facebook.com", "Legitimate"),
    ("https://www.google.com", "Legitimate"),
    ("https://www.facebook.com", "Legitimate"),
    ("youtube.ct", "Suspicious"),
    ("paypal-secure-login.com", "Suspicious"),
    ("192.168.1.1", "Suspicious"),
    ("login@microsoft.com", "Suspicious"),
    ("http://suspicious-site.com/login", "Suspicious"),
    ("amazon.com", "Legitimate"),
    ("netflix.com", "Legitimate")
]

print("\nTesting with known URLs:")
for url, expected in test_urls:
    features = extract_balanced_features(url)
    features_scaled = scaler.transform([features])
    prediction = model.predict(features_scaled)[0]
    confidence = model.predict_proba(features_scaled)[0]
    confidence_score = confidence[prediction]
    
    result = "PHISHING" if prediction == 1 else "LEGITIMATE"
    status = "✅" if (prediction == 1 and expected == "Suspicious") or (prediction == 0 and expected == "Legitimate") else "❌"
    
    print(f"{status} {url:30} -> {result:10} (confidence: {confidence_score:.1%}) - Expected: {expected}")
