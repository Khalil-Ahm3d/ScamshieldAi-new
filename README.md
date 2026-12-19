# Scam Shield

A Streamlit app for checking suspicious messages and URLs. Message classification uses local heuristic rules (not an AI model). URLs are checked against the OpenPhish Community Feed. PhishTank lookup is optional and requires an application key.

## Run locally
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Private PhishTank key
For local use, create `.streamlit/secrets.toml` (this file is ignored by Git) and add `PHISHTANK_APP_KEY = \"your-real-key\"`. On Streamlit Community Cloud, add the same setting under App settings > Secrets. Do not commit real keys. PhishTank is optional; OpenPhish checks run without it.

## Limitations
A no-match result is not proof of safety. Feeds can miss new or changed phishing URLs. The app does not visit submitted URLs.
