# model_training/train_model_improved.py
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import re
from urllib.parse import urlparse
import numpy as np

# ---------- Improved Feature Extraction Function ----------
def extract_improved_features(url):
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
    
    return features

# ---------- Load Dataset ----------
print("Loading dataset...")
df = pd.read_csv('../dataset/phishing_site_urls.csv')
print(f"Dataset loaded: {len(df)} URLs")

# ---------- Feature Extraction ----------
print("Extracting features...")
feature_list = []
for i, url in enumerate(df['URL']):
    if i % 10000 == 0:
        print(f"Processed {i}/{len(df)} URLs")
    feature_list.append(extract_improved_features(url))

# Feature names
feature_names = [
    'having_IP_Address', 'URL_Length', 'having_At_Symbol',
    'double_slash_redirecting', 'prefix_suffix', 'subdomain_count',
    'domain_length', 'path_length', 'dots_in_domain', 'hyphens_in_domain',
    'underscores_in_domain', 'slashes_in_path', 'equal_signs', 'question_marks',
    'percent_signs', 'ampersands', 'tildes', 'spaces', 'tabs', 'dots_in_path'
]

X = pd.DataFrame(feature_list, columns=feature_names)
print(f"Features extracted: {X.shape}")

# ---------- Label Conversion ----------
y = df['Label'].map({'good': 0, 'bad': 1})
print(f"Labels: {y.value_counts()}")

# ---------- Train-Test Split ----------
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"Training set: {X_train.shape}, Test set: {X_test.shape}")

# ---------- Model Training ----------
print("Training XGBoost model...")
model = xgb.XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1,
    random_state=42,
    eval_metric='logloss'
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

# ---------- Save Model ----------
joblib.dump(model, '../backend/model/phishing_xgb_model.pkl')
print("\n✅ Improved model saved to ../backend/model/phishing_xgb_model.pkl")

# Test some example URLs
test_urls = [
    "google.com",
    "youtube.ct",  # Suspicious
    "paypal-secure-login.com",  # Suspicious
    "facebook.com",
    "192.168.1.1",
    "login@microsoft.com",
    "https://www.google.com",
    "http://suspicious-site.com/login"
]

print("\nTesting example URLs:")
for url in test_urls:
    features = extract_improved_features(url)
    prediction = model.predict([features])[0]
    confidence = model.predict_proba([features])[0]
    result = "PHISHING" if prediction == 1 else "LEGITIMATE"
    print(f"{url:30} -> {result:10} (confidence: {confidence[prediction]:.3f})")
