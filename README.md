# Scam Shield

A Streamlit app for checking suspicious messages and URLs.

- **Messages** are judged by the Groq AI model when `GROQ_API_KEY` is set in Streamlit Secrets. The AI answer comes
  in English and Urdu from one scan. Two safety floors cannot be lowered by the AI: a link listed as malicious,
  or a request for an OTP, PIN, password or CNIC, is always High Risk.
- **Without a key, or if Groq fails**, the app falls back to local heuristic rules (not an AI model), so it never breaks.
- **URLs** are checked against the OpenPhish Community Feed. PhishTank lookup is optional and requires an application key.

## Run locally
```bash
pip install -r requirements.txt
streamlit run app.py
```
## Live demo
https://scamshieldai-new.streamlit.app/

## Private keys (Streamlit Secrets)
For local use, create `.streamlit/secrets.toml` (this file is ignored by Git, see `.gitignore`) and add:
```toml
GROQ_API_KEY = "gsk_your_real_key"
PHISHTANK_APP_KEY = "your-real-key"   # optional
```
On Streamlit Community Cloud, add the same lines under App settings > Secrets. Do not commit real keys.
Optional: `GROQ_MODEL = "model-name"` if Groq renames its models.

Get a free Groq key (no credit card) at https://console.groq.com/keys.

## Tests
```bash
python -m unittest -v test_analyzer
```

## Limitations
A no-match result is not proof of safety. Feeds can miss new or changed phishing URLs, and the AI can make mistakes.
The app does not visit submitted URLs. When the AI model is used, the pasted message is sent to Groq, so do not
paste passwords or card numbers.
