from flask import Flask, render_template, request
import joblib
import tldextract
import numpy as np

app = Flask(_name_)

# Load the pre-trained model and label encoder
model = joblib.load('malicious_url_model.pkl')
label_encoder = joblib.load('label_encoder.pkl')

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    url = request.form['url']
    prediction = predict_malicious(url)
    return render_template('index.html', prediction_text=prediction)

def predict_malicious(url):
    features = extract_features(url)
    prediction = model.predict([features])
    predicted_label = label_encoder.inverse_transform(prediction)
    return predicted_label[0]

def extract_features(url):
    ext = tldextract.extract(url)
    domain_length = len(ext.domain)
    subdomain_length = len(ext.subdomain)
    url_length = len(url)
    count_http = url.count('http')
    count_www = url.count('www')

    suspicious_keywords = ['login', 'account', 'password', 'bank', 'secure']
    keyword_count = sum(kw in url for kw in suspicious_keywords)

    count_special_chars = sum([not c.isalnum() for c in url])
    count_slashes = url.count('/')

    return [url_length, domain_length, subdomain_length, count_http, count_www, keyword_count, count_special_chars, count_slashes]

if _name_ == "_main_":
    app.run(debug=True)