import pandas as pd
import xgboost as xgb
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.preprocessing import LabelEncoder
import tldextract
import numpy as np

# Load dataset
df = pd.read_csv('malicious_phish.csv')

# Feature extraction function (Ensure this matches the one in app.py)
def extract_features(url):
    ext = tldextract.extract(url)
    domain_length = len(ext.domain)
    subdomain_length = len(ext.subdomain)
    url_length = len(url)
    count_http = url.count('http')
    count_www = url.count('www')

    suspicious_keywords = ['login', 'account', 'password', 'bank', 'secure']
    keyword_count = sum(kw in url for kw in suspicious_keywords)

    # Adding more features
    count_special_chars = sum([not c.isalnum() for c in url])
    count_slashes = url.count('/')

    return [url_length, domain_length, subdomain_length, count_http, count_www, keyword_count, count_special_chars, count_slashes]

# Extract features (X) and labels (y)
X = df['url'].apply(lambda url: extract_features(url)).values
y = df['type'].values  # Assuming 'type' is the column with malicious/benign labels

# Convert X to a proper 2D array (XGBoost requires 2D input)
X = np.array(X.tolist())

# Encode the labels into integers
label_encoder = LabelEncoder()
y_encoded = label_encoder.fit_transform(y)  # Encode labels as integers

# Save the label encoder
joblib.dump(label_encoder, 'label_encoder.pkl')

# Split the dataset into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(X, y_encoded, test_size=0.2, random_state=42)

# Train an XGBoost classifier
model = xgb.XGBClassifier()
model.fit(X_train, y_train)

# Predict and evaluate the model
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)
print(f"Model accuracy: {accuracy * 100:.2f}%")

# Save the trained model to a .pkl file
joblib.dump(model, 'malicious_url_model.pkl')
print("Model trained and saved!")
