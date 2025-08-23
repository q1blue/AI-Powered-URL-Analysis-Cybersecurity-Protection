# model_training/train_model.py
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib
import re
from urllib.parse import urlparse

# ---------- Feature Extraction Function ----------
def extract_features(url):
    features = []
    features.append(1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}", url) else 0)  # IP in URL
    features.append(len(url))  # URL length
    features.append(1 if "@" in url else 0)  # @ symbol
    features.append(1 if url.count("//") > 1 else 0)  # Redirect
    features.append(1 if '-' in urlparse(url).netloc else 0)  # Prefix/Suffix
    return features

# ---------- Load Dataset ----------
df = pd.read_csv('../dataset/phishing_site_urls.csv')

# ---------- Feature Extraction ----------
feature_list = []
for url in df['URL']:
    feature_list.append(extract_features(url))

X = pd.DataFrame(feature_list, columns=[
    'having_IP_Address', 'URL_Length', 'having_At_Symbol',
    'double_slash_redirecting', 'prefix_suffix'
])

# ---------- Label Conversion ----------
y = df['Label'].map({'good': 0, 'bad': 1})  # Convert string labels to numeric

# ---------- Train-Test Split ----------
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# ---------- Model Training ----------
model = xgb.XGBClassifier(use_label_encoder=False, eval_metric='logloss')
model.fit(X_train, y_train)

# ---------- Evaluation ----------
y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred))

# ---------- Save Model ----------
joblib.dump(model, '../backend/model/phishing_xgb_model.pkl')
print("✅ Model saved to ../backend/model/phishing_xgb_model.pkl")
