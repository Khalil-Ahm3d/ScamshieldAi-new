import streamlit as st
import os
from modules.message_analyzer import analyze_message
from modules.report_export import build_report, json_bytes, pdf_bytes

st.set_page_config(
    page_title="Scam Shield",
    page_icon="🛡️",
    layout="centered",
)

# ---------- PALETTE ----------
NAVY = "#0B2A4A"      # main text, hero start
BLUE = "#0B2A4A"      # single accent colour (navy blue)
BLUE_DARK = "#163E6E"  # hover (slightly lighter navy)
MUTED = "#5B6B82"     # secondary text
BORDER = "#C9D6EA"    # input / card borders
BG = "#F3F6FB"        # page background
WHITE = "#FFFFFF"

# ---------- TEXT (English / Urdu) ----------
TEXT = {
    "English": {
        "title": "🛡️ Scam Shield",
        "subtitle": "Message and phishing-link safety checker",
        "intro_title": "Stay One Step Ahead of Scammers",
        "intro": "Analyze suspicious SMS, email and WhatsApp messages to spot possible online fraud.",
        "lang_label": "Language",
        "input_title": "📩 Check a Suspicious Message",
        "input_label": "Paste your message below",
        "placeholder": "Paste your suspicious SMS, email or WhatsApp message here...",
        "chars": "characters",
        "check": "🔍 Check Message",
        "clear": "🗑️ Clear",
        
 
  
   










   







  

