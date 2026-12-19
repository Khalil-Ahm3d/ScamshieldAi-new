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
        "example": "✨ Try an example",
        "example_text": (
            "URGENT: Your bank account will be blocked today. "
            "Click http://secure-bank-verify.example and share your OTP to avoid suspension."
        ),
        "result_title": "📊 Analysis Result",
        "result_empty_title": "No result yet",
        "result_empty": "Paste a message and press “Check Message”. Your result will appear here.",
        "result_pending_title": "Analysis Pending",
        "result_pending": "The scam detection engine will be integrated in the next development stage.",
        "verdict_title": "Quick Verdict",
        "report_title": "📄 Analysis Report",
        "risk_label": "Risk Level",
        "confidence_label": "Confidence",
        "reasons_label": "Why it was flagged",
        "verdict_scam": "🚨 Likely a Scam",
        "verdict_suspicious": "⚠️ Suspicious Message",
        "verdict_safe": "✅ No clear warning signs",
        "verdict_pending": "⏳ Waiting for AI engine...",
        "risk_pending": "Pending",
        "reasons_pending": "Detailed reasons will appear here once the AI engine is connected.",
        "warn_empty": "Please enter a message first.",
        "tips_title": "Quick safety tips",
        "tips": [
            ("🔐", "Never share OTPs", "Banks and apps never ask for your OTP or PIN."),
            ("🔗", "Don't trust urgent links", "Scammers create panic to make you click fast."),
            ("📞", "Verify directly", "Call the official helpline, not the number in the message."),
        ],
        "privacy": "🔒 Don't paste passwords or card numbers. Only paste the suspicious message.",
        "footer": "🛡️ Scam Shield | Stay Alert, Stay Safe",
    },
    "Urdu": {
        "title": "🛡️ اسکیم شیلڈ",
        "subtitle": "آپ کا اے آئی پر مبنی دھوکہ دہی کی نشاندہی کا معاون",
        "intro_title": "دھوکہ بازوں سے ایک قدم آگے رہیں",
        "intro": "مشکوک ایس ایم ایس، ای میل اور واٹس ایپ پیغامات چیک کریں تاکہ آن لائن فراڈ کی نشاندہی ہو سکے۔",
        "lang_label": "زبان",
        "input_title": "📩 مشکوک پیغام چیک کریں",
        "input_label": "اپنا پیغام یہاں پیسٹ کریں",
        "placeholder": "اپنا مشکوک ایس ایم ایس، ای میل یا واٹس ایپ پیغام یہاں پیسٹ کریں...",
        "chars": "حروف",
        "check": "🔍 پیغام چیک کریں",
        "clear": "🗑️ صاف کریں",
        "example": "✨ مثال آزمائیں",
        "example_text": (
            "فوری اطلاع: آپ کا بینک اکاؤنٹ آج بلاک ہو جائے گا۔ "
            "بندش سے بچنے کے لیے http://secure-bank-verify.example پر کلک کریں اور اپنا OTP بھیجیں۔"
        ),
        "result_title": "📊 تجزیے کا نتیجہ",
        "result_empty_title": "ابھی کوئی نتیجہ نہیں",
        "result_empty": "پیغام پیسٹ کریں اور “پیغام چیک کریں” دبائیں۔ نتیجہ یہاں ظاہر ہوگا۔",
        "result_pending_title": "تجزیہ زیرِ التوا",
        "result_pending": "فراڈ کی نشاندہی کا نظام اگلے مرحلے میں شامل کیا جائے گا۔",
        "verdict_title": "فوری نتیجہ",
        "report_title": "📄 تجزیاتی رپورٹ",
        "risk_label": "خطرے کی سطح",
        "confidence_label": "یقین کی شرح",
        "reasons_label": "مشکوک ہونے کی وجوہات",
        "verdict_scam": "🚨 غالباً دھوکہ ہے",
        "verdict_suspicious": "⚠️ مشکوک پیغام",
        "verdict_safe": "✅ محفوظ لگتا ہے",
        "verdict_pending": "⏳ اے آئی انجن کا انتظار ہے...",
        "risk_pending": "زیرِ التوا",
        "reasons_pending": "اے آئی انجن منسلک ہونے کے بعد تفصیلی وجوہات یہاں ظاہر ہوں گی۔",
        "warn_empty": "براہِ کرم پہلے کوئی پیغام درج کریں۔",
        "tips_title": "حفاظتی مشورے",
        "tips": [
            ("🔐", "OTP کبھی شیئر نہ کریں", "بینک اور ایپس کبھی آپ سے OTP یا PIN نہیں مانگتے۔"),
            ("🔗", "جلدی والے لنکس پر بھروسہ نہ کریں", "فراڈ کرنے والے گھبراہٹ پیدا کر کے کلک کرواتے ہیں۔"),
            ("📞", "خود تصدیق کریں", "پیغام والے نمبر کے بجائے سرکاری ہیلپ لائن پر کال کریں۔"),
        ],
        "privacy": "🔒 پاس ورڈ یا کارڈ نمبر پیسٹ نہ کریں۔ صرف مشکوک پیغام پیسٹ کریں۔",
        "footer": "🛡️ اسکیم شیلڈ | چوکس رہیں، محفوظ رہیں",
    },
}

# ---------- SESSION STATE ----------
st.session_state.setdefault("message", "")
st.session_state.setdefault("result_state", "empty")  # "empty" | "done"
st.session_state.setdefault(
    "analysis",
    {
        "verdict": "pending",     # "scam" | "suspicious" | "safe" | "pending"
        "summary": "",            # 1-line plain-language advice
        "risk_level": "Pending",  # "High" | "Medium" | "Low" | "Pending"
        "confidence": 0,          # 0 to 100
        "reasons": [],            # list of short strings
    },
)


def load_example():
    lang_now = st.session_state.get("lang", "English")
    st.session_state["message"] = TEXT[lang_now]["example_text"]
    st.session_state["result_state"] = "empty"


def clear_message():
    st.session_state["message"] = ""
    st.session_state["result_state"] = "empty"
    st.session_state["analysis"] = {
        "verdict": "pending",
        "summary": "",
        "risk_level": "Pending",
        "confidence": 0,
        "reasons": [],
    }


# ---------- LANGUAGE ----------
lang = st.session_state.get("lang", "English")
t = TEXT[lang]
is_rtl = lang == "Urdu"
direction = "rtl" if is_rtl else "ltr"
align = "right" if is_rtl else "left"
border_side = "right" if is_rtl else "left"
urdu_font = "font-family: 'Noto Nastaliq Urdu', serif; line-height: 2.1;" if is_rtl else ""

# ---------- CUSTOM DESIGN ----------
st.markdown(
    f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Noto+Nastaliq+Urdu:wght@400;700&display=swap');

#MainMenu, footer {{ visibility: hidden; }}
header[data-testid="stHeader"] {{ background: transparent; }}

.stApp {{
    background: {BG};
    color: {NAVY};
}}
.block-container {{
    max-width: 760px;
    padding-top: 2rem;
    padding-bottom: 2rem;
}}

label, label p,
[data-testid="stWidgetLabel"],
[data-testid="stWidgetLabel"] p {{
    color: {NAVY} !important;
    font-weight: 600;
    direction: {direction};
    text-align: {align};
}}
[data-testid="stCaptionContainer"], .stCaption {{
    color: {MUTED} !important;
}}

.rtl-block {{
    direction: {direction};
    text-align: {align};
    {urdu_font}
}}

.hero {{
    background: linear-gradient(135deg, {NAVY} 0%, #1B4B82 100%);
    border-radius: 18px;
    padding: 30px 20px 26px 20px;
    text-align: center;
    margin-bottom: 18px;
    box-shadow: 0 8px 24px rgba(11, 42, 74, 0.20);
}}
.main-title {{
    color: {WHITE};
    font-size: 44px;
    font-weight: 800;
    margin: 0;
    {"font-family: 'Noto Nastaliq Urdu', serif; line-height: 1.9;" if is_rtl else ""}
}}
.subtitle {{
    color: #D6E4FF;
    font-size: 17px;
    margin-top: 6px;
    {"font-family: 'Noto Nastaliq Urdu', serif; line-height: 2;" if is_rtl else ""}
}}

.intro-title {{
    color: {NAVY};
    font-size: 24px;
    font-weight: 700;
    margin-bottom: 4px;
}}
.intro-text {{
    color: {MUTED};
    font-size: 16px;
}}
.section-title {{
    color: {NAVY};
    font-size: 20px;
    font-weight: 700;
    margin: 6px 0;
}}

div[role="radiogroup"] {{
    gap: 8px;
}}
div[role="radiogroup"] label[data-baseweb="radio"] {{
    background: {WHITE};
    border: 1px solid {BORDER};
    border-radius: 999px;
    padding: 6px 20px;
    margin: 0;
    cursor: pointer;
    transition: all 0.15s ease;
}}
div[role="radiogroup"] label[data-baseweb="radio"] > div:first-child {{
    display: none;
}}
div[role="radiogroup"] label[data-baseweb="radio"] p {{
    color: {NAVY} !important;
    font-weight: 600;
    margin: 0;
}}
div[role="radiogroup"] label[data-baseweb="radio"]:hover {{
    border-color: {BLUE};
}}
div[role="radiogroup"] label[data-baseweb="radio"]:has(input:checked) {{
    background: {BLUE};
    border-color: {BLUE};
}}
div[role="radiogroup"] label[data-baseweb="radio"]:has(input:checked) p {{
    color: {WHITE} !important;
}}

.stButton > button {{
    border-radius: 10px;
    height: 48px;
    font-weight: 700;
    transition: all 0.15s ease;
}}
.stButton > button[kind="primary"],
.stButton > button[data-testid="stBaseButton-primary"] {{
    background-color: {BLUE};
    border: 1px solid {BLUE};
    color: {WHITE};
}}
.stButton > button[kind="primary"] p,
.stButton > button[data-testid="stBaseButton-primary"] p {{
    color: {WHITE} !important;
}}
.stButton > button[kind="primary"]:hover,
.stButton > button[data-testid="stBaseButton-primary"]:hover {{
    background-color: {BLUE_DARK};
    border-color: {BLUE_DARK};
}}
.stButton > button[kind="secondary"],
.stButton > button[data-testid="stBaseButton-secondary"] {{
    background-color: {WHITE};
    border: 1px solid {BORDER};
    color: {NAVY};
}}
.stButton > button[kind="secondary"] p,
.stButton > button[data-testid="stBaseButton-secondary"] p {{
    color: {NAVY} !important;
}}
.stButton > button[kind="secondary"]:hover,
.stButton > button[data-testid="stBaseButton-secondary"]:hover {{
    border-color: {BLUE};
    background-color: #EEF3FF;
}}

div[data-baseweb="textarea"],
div[data-baseweb="base-input"] {{
    background-color: {WHITE} !important;
    border-radius: 12px !important;
}}
div[data-baseweb="textarea"] {{
    border: 1px solid {BORDER} !important;
}}
div[data-baseweb="textarea"]:focus-within {{
    border-color: {BLUE} !important;
    box-shadow: 0 0 0 3px rgba(11, 42, 74, 0.18);
}}
.stTextArea textarea {{
    background-color: {WHITE} !important;
    color: {NAVY} !important;
    -webkit-text-fill-color: {NAVY};
    direction: {direction};
    text-align: {align};
    {urdu_font}
}}
.stTextArea textarea::placeholder {{
    color: #8A9AB3 !important;
    -webkit-text-fill-color: #8A9AB3;
    opacity: 1;
}}

.result-card {{
    background-color: {WHITE};
    padding: 22px;
    border-radius: 14px;
    border: 1px solid {BORDER};
    border-{border_side}: 6px solid #8FA6C4;
    box-shadow: 0 2px 10px rgba(11, 42, 74, 0.06);
    direction: {direction};
    text-align: {align};
    {"font-family: 'Noto Nastaliq Urdu', serif;" if is_rtl else ""}
}}
.result-card h3 {{ color: {NAVY}; margin: 0 0 6px 0; }}
.result-card p  {{ color: {MUTED}; margin: 0; {"line-height: 2;" if is_rtl else ""} }}
.result-card ul {{ color: {NAVY}; margin: 8px 0 0 0; padding-{border_side}: 20px; }}
.result-card li {{ margin-bottom: 4px; {"line-height: 2;" if is_rtl else ""} }}

.tip-card {{
    background: {WHITE};
    border: 1px solid {BORDER};
    border-top: 4px solid {BLUE};
    border-radius: 14px;
    padding: 16px;
    height: 100%;
    direction: {direction};
    text-align: {align};
    {"font-family: 'Noto Nastaliq Urdu', serif;" if is_rtl else ""}
}}
.tip-icon  {{ font-size: 26px; }}
.tip-title {{ color: {NAVY}; font-weight: 700; margin: 6px 0 4px 0; font-size: 15px; }}
.tip-text  {{ color: {MUTED}; font-size: 13px; {"line-height: 2;" if is_rtl else ""} }}

.privacy-note {{
    background: #FFF7E0;
    border: 1px solid #F0DB9A;
    color: #6B5300;
    border-radius: 10px;
    padding: 10px 14px;
    font-size: 14px;
    direction: {direction};
    text-align: {align};
    {"font-family: 'Noto Nastaliq Urdu', serif; line-height: 2;" if is_rtl else ""}
}}

hr {{ border-color: {BORDER} !important; }}

.footer {{
    text-align: center;
    color: {MUTED};
    font-size: 13px;
}}

/* High-contrast analysis metrics: prevent faded risk/confidence text */
div[data-testid="stMetric"] {
    background: #FFFFFF !important;
    border: 1px solid #C9D6EA !important;
    border-radius: 12px !important;
    padding: 16px !important;
    opacity: 1 !important;
}
div[data-testid="stMetric"] label,
div[data-testid="stMetric"] label p,
div[data-testid="stMetricValue"],
div[data-testid="stMetricValue"] div {
    color: #0B2A4A !important;
    -webkit-text-fill-color: #0B2A4A !important;
    opacity: 1 !important;
    font-weight: 800 !important;
}
div[data-testid="stMetricValue"] {
    font-size: 28px !important;
}

</style>
""",
    unsafe_allow_html=True,
)

# ---------- HEADER ----------
st.markdown(
    f"""
<div class="hero">
    <div class="main-title">{t['title']}</div>
    <div class="subtitle">{t['subtitle']}</div>
</div>
""",
    unsafe_allow_html=True,
)

# ---------- LANGUAGE SELECTION ----------
st.radio(
    t["lang_label"],
    ["English", "Urdu"],
    key="lang",
    horizontal=True,
    label_visibility="collapsed",
    format_func=lambda x: "English" if x == "English" else "اردو",
)

# ---------- INTRODUCTION ----------
st.markdown(
    f"""
<div class="rtl-block">
    <div class="intro-title">{t['intro_title']}</div>
    <div class="intro-text">{t['intro']}</div>
</div>
""",
    unsafe_allow_html=True,
)

st.divider()

# ---------- MESSAGE INPUT ----------
st.markdown(
    f'<div class="section-title rtl-block">{t["input_title"]}</div>',
    unsafe_allow_html=True,
)

st.button(t["example"], on_click=load_example)

message = st.text_area(
    t["input_label"],
    key="message",
    placeholder=t["placeholder"],
    height=180,
)

st.caption(f"{len(message)} {t['chars']}")

st.markdown(
    f'<div class="privacy-note">{t["privacy"]}</div>',
    unsafe_allow_html=True,
)

st.write("")

# ---------- ACTION BUTTONS ----------
col_check, col_clear = st.columns([3, 1])

with col_check:
    check_clicked = st.button(t["check"], type="primary", use_container_width=True)

with col_clear:
    st.button(t["clear"], on_click=clear_message, use_container_width=True)

if check_clicked:
    if message.strip():
        st.session_state["result_state"] = "done"

        # =====================================================================
        # === AI INTEGRATION HOOK (For teammate to replace at midnight) ===
        # Call your AI function here using `message` and `lang`, then assign
        # the returned dictionary to `st.session_state["analysis"]`:
        #
        #   st.session_state["analysis"] = {
        #       "verdict": "scam",         # "scam" | "suspicious" | "safe"
        #       "summary": "1-line advice for everyday users.",
        #       "risk_level": "High",      # "High" | "Medium" | "Low"
        #       "confidence": 92,          # integer 0-100
        #       "reasons": [
        #           "Reason 1",
        #           "Reason 2",
        #       ],
        #   }
        # =====================================================================
        try:
            key = st.secrets.get("PHISHTANK_APP_KEY", os.getenv("PHISHTANK_APP_KEY", ""))
        except Exception:
            key = os.getenv("PHISHTANK_APP_KEY", "")
        result = analyze_message(message, lang, key)
        risk = result["risk_level"]
        verdict = "scam" if risk == "High Risk" else "suspicious" if risk == "Suspicious" else "safe"
        summary = result["safe_next_step"]
        st.session_state["analysis"] = {
            "verdict": verdict, "summary": summary, "risk_level": risk,
            "confidence": 0, "reasons": result["reasons"], "links": result["links"]
        }
    else:
        st.session_state["result_state"] = "empty"
        st.warning(t["warn_empty"])

# ---------- RESULT AREA (Quick Verdict + Analysis Report) ----------
st.write("")
st.markdown(
    f'<div class="section-title rtl-block">{t["result_title"]}</div>',
    unsafe_allow_html=True,
)

if st.session_state["result_state"] == "done":
    data = st.session_state["analysis"]

    verdict_map = {
        "scam": (t["verdict_scam"], "#C0392B", "#FDEDEC"),
        "suspicious": (t["verdict_suspicious"], "#D97706", "#FFF7E0"),
        "safe": (t["verdict_safe"], "#1E7E34", "#EAFAF1"),
        "pending": (t["verdict_pending"], BLUE, WHITE),
    }
    v_label, v_color, v_bg = verdict_map.get(data["verdict"], verdict_map["pending"])
    summary_text = data["summary"] or t["result_pending"]

    # 1. Quick Verdict (Top Banner)
    st.markdown(
        f"""
<div class="result-card" style="background:{v_bg}; border-{border_side}: 8px solid {v_color}; margin-bottom: 14px;">
    <div style="font-size:13px; color:{MUTED}; font-weight:600; margin-bottom:4px;">{t['verdict_title']}</div>
    <h3 style="color:{v_color}; font-size:24px; margin:0 0 6px 0;">{v_label}</h3>
    <p style="color:{NAVY}; font-size:15px;">{summary_text}</p>
</div>
""",
        unsafe_allow_html=True,
    )

    # 2. Analysis Report (Detailed Breakdown)
    st.markdown(
        f'<div class="section-title rtl-block" style="font-size:17px;">{t["report_title"]}</div>',
        unsafe_allow_html=True,
    )
    m_col1, m_col2 = st.columns(2)
    with m_col1:
        st.metric(
            t["risk_label"],
            data["risk_level"] if data["risk_level"] != "Pending" else t["risk_pending"],
        )
    with m_col2:
        st.metric(
            t["confidence_label"],
            f"{data['confidence']}%" if data.get("confidence") else "Not calculated",
        )

    if data["confidence"]:
        st.progress(data["confidence"] / 100)

    if data["reasons"]:
        reasons_html = "".join(f"<li>{r}</li>" for r in data["reasons"])
        st.markdown(
            f'<div class="result-card"><strong>{t["reasons_label"]}</strong><ul>{reasons_html}</ul></div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f'<div class="result-card"><p>{t["reasons_pending"]}</p></div>',
            unsafe_allow_html=True,
        )

    if data.get("links"):
        st.markdown("**URL reputation checks**")
        for item in data["links"]:
            status = item["status"].replace("_", " ").title()
            st.write(f"- `{item['url']}` — **{status}** ({item.get('source','')})")
        st.caption("No match does not mean a URL is safe. The app checks reputation feeds; it does not open submitted links.")

    # ---------- DOWNLOADABLE SCAN REPORTS ----------
    report_data = build_report(message, data, lang)
    pdf_report = pdf_bytes(report_data)
    json_report = json_bytes(report_data)

    st.markdown("### Download Your Scan Report")
    report_pdf_col, report_json_col = st.columns(2)

    with report_pdf_col:
        st.download_button(
            "📄 Download PDF Report",
            data=pdf_report,
            file_name="scam-shield-report.pdf",
            mime="application/pdf",
            use_container_width=True,
            key="download_scam_shield_pdf",
        )

    with report_json_col:
        st.download_button(
            "🧾 Download JSON Report",
            data=json_report,
            file_name="scam-shield-report.json",
            mime="application/json",
            use_container_width=True,
            key="download_scam_shield_json",
        )
else:
    st.markdown(
        f"""
<div class="result-card">
    <h3>{t['result_empty_title']}</h3>
    <p>{t['result_empty']}</p>
</div>
""",
        unsafe_allow_html=True,
    )

# ---------- SAFETY TIPS ----------
st.write("")
st.markdown(
    f'<div class="section-title rtl-block">{t["tips_title"]}</div>',
    unsafe_allow_html=True,
)

tip_cols = st.columns(3)
for col, (icon, title, text) in zip(tip_cols, t["tips"]):
    with col:
        st.markdown(
            f"""
<div class="tip-card">
    <div class="tip-icon">{icon}</div>
    <div class="tip-title">{title}</div>
    <div class="tip-text">{text}</div>
</div>
""",
            unsafe_allow_html=True,
        )

# ---------- FOOTER ----------
st.write("")
st.divider()
st.markdown(
    f'<div class="footer">{t["footer"]}</div>',
    unsafe_allow_html=True,
)



        
 
  
   










   







  

