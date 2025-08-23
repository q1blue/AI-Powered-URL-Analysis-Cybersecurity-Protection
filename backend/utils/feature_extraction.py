# backend/utils/feature_extraction.py
import re
import urllib
from urllib.parse import urlparse

def extract_features(url):
    features = []

    # 1. IP Address in URL
    features.append(1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}", url) else 0)

    # 2. URL Length
    features.append(len(url))

    # 3. "@" symbol
    features.append(1 if "@" in url else 0)

    # 4. Redirecting with //
    features.append(1 if url.rfind("//") > 6 else 0)

    # 5. Prefix-Suffix
    features.append(1 if '-' in urlparse(url).netloc else 0)

    return features
