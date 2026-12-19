"""Generate downloadable JSON and PDF scan reports (English and Urdu)."""

import io
import json
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)

# --------------------------------------------------------------------------
# Urdu support: Amiri font (Urdu + Latin glyphs) + reshaping + bidi ordering
# --------------------------------------------------------------------------
try:
    import arabic_reshaper
    try:
        from bidi import get_display            # python-bidi >= 0.5
    except ImportError:                         # pragma: no cover
        from bidi.algorithm import get_display  # older python-bidi
    _RTL_OK = True
except ImportError:                             # pragma: no cover
    _RTL_OK = False

_FONT_DIR = Path(__file__).resolve().parent.parent / "fonts"
_FONT_CACHE = Path(tempfile.gettempdir()) / "scamshield_fonts"
_NOTO_URL = "https://github.com/notofonts/notofonts.github.io/raw/main/fonts/NotoNaskhArabic/hinted/ttf/"
_AMIRI_ZIP = "https://github.com/aliftype/amiri/releases/download/1.000/Amiri-1.000.zip"

# Noto Naskh Arabic draws Urdu letters correctly (e.g. Urdu heh goal) but has no
# Latin letters; Amiri covers English letters, digits and symbols.
_URDU_REG, _URDU_BOLD = "NotoNaskhScam", "NotoNaskhScam-Bold"
_LATIN_REG, _LATIN_BOLD = "AmiriScam", "AmiriScam-Bold"
_FONT_FILES = {
    _URDU_REG: "NotoNaskhArabic-Regular.ttf",
    _URDU_BOLD: "NotoNaskhArabic-Bold.ttf",
    _LATIN_REG: "Amiri-Regular.ttf",
    _LATIN_BOLD: "Amiri-Bold.ttf",
}


def _find_font(filename):
    """Use fonts/<file> from the repo; otherwise download it once and cache it."""
    local = _FONT_DIR / filename
    if local.exists():
        return str(local)
    cached = _FONT_CACHE / filename
    if cached.exists():
        return str(cached)
    import requests
    _FONT_CACHE.mkdir(parents=True, exist_ok=True)
    if filename.startswith("Noto"):
        response = requests.get(_NOTO_URL + filename, timeout=60)
        response.raise_for_status()
        cached.write_bytes(response.content)
        return str(cached)
    response = requests.get(_AMIRI_ZIP, timeout=60)
    response.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        for name in archive.namelist():
            if name.endswith("/" + filename):
                cached.write_bytes(archive.read(name))
                return str(cached)
    raise FileNotFoundError(f"Font {filename} not found")


def _register_urdu_fonts():
    if not _RTL_OK:
        raise RuntimeError(
            "Urdu PDF needs the 'arabic-reshaper' and 'python-bidi' packages. "
            "Add them to requirements.txt."
        )
    registered = pdfmetrics.getRegisteredFontNames()
    for name, filename in _FONT_FILES.items():
        if name not in registered:
            pdfmetrics.registerFont(TTFont(name, _find_font(filename)))


_MIRROR = str.maketrans("()[]{}<>", ")(][}{><")


def _has_rtl(text):
    return any("\u0600" <= ch <= "\u06ff" or "\u0750" <= ch <= "\u077f"
               or "\ufb50" <= ch <= "\ufdff" or "\ufe70" <= ch <= "\ufeff"
               for ch in str(text))


def _shape(text):
    """Logical Urdu text -> visual order string reportlab can draw."""
    if not _has_rtl(text):
        return str(text)  # pure English/numbers keep their natural left-to-right order
    visual = get_display(arabic_reshaper.reshape(str(text)), base_dir="R")
    return visual.translate(_MIRROR)  # brackets are not mirrored by python-bidi


def _runs(visual, urdu_font, latin_font):
    """Split a visual string into (font, text) runs: Urdu glyphs vs English."""
    urdu_glyphs = pdfmetrics.getFont(urdu_font).face.charToGlyph
    runs = []
    for ch in visual:
        if ch == " " and runs:
            font = runs[-1][0]
        elif ord(ch) < 128 or ord(ch) not in urdu_glyphs:
            font = latin_font
        else:
            font = urdu_font
        if runs and runs[-1][0] == font:
            runs[-1][1] += ch
        else:
            runs.append([font, ch])
    return runs


def _width(visual, urdu_font, latin_font, size):
    return sum(stringWidth(t, f, size) for f, t in _runs(visual, urdu_font, latin_font))


def _markup(visual, urdu_font, latin_font):
    return "".join(
        f'<font name="{f}">{escape(t)}</font>' for f, t in _runs(visual, urdu_font, latin_font)
    )


def _break_long_word(word, fonts, size, max_width):
    chunks, current = [], ""
    for ch in word:
        if current and _width(_shape(current + ch), *fonts, size) > max_width:
            chunks.append(current)
            current = ch
        else:
            current += ch
    if current:
        chunks.append(current)
    return chunks


def _rtl_lines(text, fonts, size, max_width):
    """Wrap logical text into lines first, then shape every line on its own.

    Shaping a whole paragraph and letting reportlab wrap it would put the
    wrapped lines in the wrong order for right-to-left text.
    """
    lines = []
    for paragraph in str(text).split("\n"):
        words = []
        for word in paragraph.split():
            if _width(_shape(word), *fonts, size) > max_width:
                words.extend(_break_long_word(word, fonts, size, max_width))
            else:
                words.append(word)
        if not words:
            lines.append("")
            continue
        current = []
        for word in words:
            trial = " ".join(current + [word])
            if current and _width(_shape(trial), *fonts, size) > max_width:
                lines.append(" ".join(current))
                current = [word]
            else:
                current.append(word)
        lines.append(" ".join(current))
    return lines


# --------------------------------------------------------------------------
# Text for both languages
# --------------------------------------------------------------------------
STRINGS = {
    "English": {
        "title": "Scam Shield - Scan Report",
        "generated": "Generated (UTC)",
        "summary": "Scan Summary",
        "verdict": "Verdict",
        "risk": "Risk Level",
        "confidence": "Confidence",
        "language": "Language",
        "not_calculated": "Not calculated",
        "confidence_note": "Not calculated. Rule-based detection is not a calibrated probability.",
        "submitted": "Submitted Message",
        "reasons": "Reasons for the Result",
        "next_step": "Recommended Next Step",
        "no_rec": "No recommendation available.",
        "urls": "URL Reputation Checks",
        "no_url": "No URL detected in the submitted message.",
        "prevent": "How to Prevent Scams",
        "limits": "Important Limitations",
        "verdicts": {},
        "risks": {},
        "statuses": {},
        "languages": {"English": "English", "Urdu": "Urdu"},
        "advice": [
            "Never share OTPs, PINs, passwords or recovery codes.",
            "Never pay advance fees to receive a job or prize.",
            "Avoid clicking unexpected or suspicious links.",
            "Verify requests through official company apps or websites.",
            "Check your actual bank or wallet transaction history before returning money.",
            "Never install unknown applications at the request of strangers.",
            "If you shared account details, contact your bank immediately.",
            "Keep screenshots and transaction references if reporting fraud.",
        ],
        "limitations": [
            "This report is an automated screening aid, not proof of fraud.",
            "A URL with no threat-feed match is not guaranteed safe.",
            "Message analysis uses the Groq LLM together with rule-based and link reputation checks.",
            "Confidence is not calculated because the system is not a calibrated AI model.",
            "Submitted URLs are checked against reputation feeds; destination pages are not opened.",
        ],
    },
    "Urdu": {
        "title": "اسکیم شیلڈ - اسکین رپورٹ",
        "generated": "تیار کردہ",
        "summary": "اسکین کا خلاصہ",
        "verdict": "فیصلہ",
        "risk": "خطرے کی سطح",
        "confidence": "یقین کی شرح",
        "language": "زبان",
        "not_calculated": "شمار نہیں کیا گیا",
        "confidence_note": "شمار نہیں کیا گیا۔ اصول پر مبنی جانچ کوئی کیلبریٹڈ امکان نہیں ہوتی۔",
        "submitted": "جمع کرایا گیا پیغام",
        "reasons": "نتیجے کی وجوہات",
        "next_step": "تجویز کردہ اگلا قدم",
        "no_rec": "کوئی سفارش دستیاب نہیں۔",
        "urls": "لنک کی ساکھ کی جانچ",
        "no_url": "جمع کرائے گئے پیغام میں کوئی لنک نہیں ملا۔",
        "prevent": "دھوکہ دہی سے بچاؤ کیسے کریں",
        "limits": "اہم حدود",
        "verdicts": {"scam": "غالباً دھوکہ", "suspicious": "مشکوک پیغام",
                     "safe": "کوئی واضح علامت نہیں", "pending": "زیرِ التوا",
                     "unknown": "نامعلوم"},
        "risks": {"High Risk": "زیادہ خطرہ", "Suspicious": "مشکوک",
                  "No clear warning signs": "کوئی واضح انتباہی علامت نہیں",
                  "Pending": "زیرِ التوا", "Unknown": "نامعلوم"},
        "statuses": {"known_malicious": "معلوم نقصان دہ لنک",
                     "listed_unverified": "فہرست میں موجود، غیر تصدیق شدہ",
                     "unavailable": "دستیاب نہیں",
                     "no_match": "کوئی مماثلت نہیں"},
        "languages": {"English": "انگریزی", "Urdu": "اردو"},
        "advice": [
            "او ٹی پی، پن، پاس ورڈ یا ریکوری کوڈ کبھی کسی سے شیئر نہ کریں۔",
            "نوکری یا انعام حاصل کرنے کے لیے کبھی پیشگی فیس ادا نہ کریں۔",
            "غیر متوقع یا مشکوک لنکس پر کلک کرنے سے گریز کریں۔",
            "درخواستوں کی تصدیق متعلقہ ادارے کی سرکاری ایپ یا ویب سائٹ سے کریں۔",
            "رقم واپس بھیجنے سے پہلے اپنے بینک یا والٹ کی اصل ٹرانزیکشن ہسٹری چیک کریں۔",
            "اجنبی لوگوں کے کہنے پر کوئی نامعلوم ایپلیکیشن انسٹال نہ کریں۔",
            "اگر آپ نے اکاؤنٹ کی تفصیلات شیئر کر دی ہیں تو فوراً اپنے بینک سے رابطہ کریں۔",
            "دھوکہ دہی کی رپورٹ کرنے کے لیے اسکرین شاٹس اور ٹرانزیکشن کے حوالے محفوظ رکھیں۔",
        ],
        "limitations": [
            "یہ رپورٹ ایک خودکار جانچ کا معاون ہے، دھوکہ دہی کا ثبوت نہیں۔",
            "جس لنک کا تھریٹ فیڈ میں کوئی میچ نہ ملے، اس کے محفوظ ہونے کی ضمانت نہیں۔",
            "پیغام کا تجزیہ Groq LLM کے ساتھ اصولوں پر مبنی جانچ اور لنک کی ساکھ کی جانچ کی مدد سے کیا جاتا ہے۔",
            "یقین کی شرح شمار نہیں کی جاتی کیونکہ یہ نظام کیلبریٹڈ اے آئی ماڈل نہیں ہے۔",
            "جمع کرائے گئے لنکس کو ساکھ کی فہرستوں سے جانچا جاتا ہے؛ منزل کے صفحات کھولے نہیں جاتے۔",
        ],
    },
}


def _strings(language):
    return STRINGS["Urdu" if language == "Urdu" else "English"]


# --------------------------------------------------------------------------
# Report data (this is also what the JSON download contains)
# --------------------------------------------------------------------------
def build_report(message, analysis, language="English"):
    language = "Urdu" if language == "Urdu" else "English"
    s = _strings(language)
    key = "ur" if language == "Urdu" else "en"
    confidence = analysis.get("confidence")

    reasons = analysis.get(f"reasons_{key}") or analysis.get("reasons", [])
    next_step = analysis.get(f"summary_{key}") or analysis.get("summary", "")

    return {
        "report_title": "Scam Shield Scan Report",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "language": language,
        "scan": {
            "submitted_message": message,
            "verdict": analysis.get("verdict", "unknown"),
            "risk_level": analysis.get("risk_level", "Unknown"),
            "confidence": (
                {"value": confidence, "unit": "percent"}
                if isinstance(confidence, (int, float)) and confidence > 0
                else {"value": None, "note": s["confidence_note"]}
            ),
            "reasons": reasons,
            "safe_next_step": next_step,
            "missing_information": analysis.get("missing_information", "Not assessed"),
            "url_checks": analysis.get("links", []),
        },
        "prevention_advice": s["advice"],
        "limitations": s["limitations"],
    }


def json_bytes(report):
    return json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------
NAVY = colors.HexColor("#0B2A4A")


def pdf_bytes(report, language=None):
    """Build the PDF. `language` defaults to the report's own language."""
    language = language or report.get("language", "English")
    language = "Urdu" if language == "Urdu" else "English"
    if language == "Urdu":
        return _pdf_urdu(report)
    return _pdf_english(report)


def _pdf_english(report):
    s = STRINGS["English"]
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="Scam Shield Scan Report",
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"],
                              textColor=NAVY, fontSize=19, leading=23))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"],
                              textColor=NAVY, fontSize=12, leading=15,
                              spaceBefore=10, spaceAfter=5))
    styles.add(ParagraphStyle(name="ReportBody", parent=styles["BodyText"],
                              fontSize=9, leading=13, wordWrap="CJK"))

    scan = report["scan"]
    story = [
        Paragraph(s["title"], styles["ReportTitle"]),
        Paragraph(f"{s['generated']}: " + escape(report["generated_at_utc"]), styles["ReportBody"]),
        Paragraph(s["summary"], styles["Section"]),
    ]

    confidence = scan["confidence"]["value"]
    confidence_text = f"{confidence}%" if confidence is not None else s["not_calculated"]

    table = Table([
        [s["verdict"], str(scan["verdict"]).title()],
        [s["risk"], str(scan["risk_level"])],
        [s["confidence"], confidence_text],
        [s["language"], "English"],
    ], colWidths=[38 * mm, 125 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F8")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#142B45")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9D6EA")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    story.extend([
        table,
        Paragraph(s["submitted"], styles["Section"]),
        Paragraph(escape(scan.get("submitted_message", "")).replace("\n", "<br/>"), styles["ReportBody"]),
        Paragraph(s["reasons"], styles["Section"]),
    ])
    for reason in scan.get("reasons", []):
        story.append(Paragraph("• " + escape(str(reason)), styles["ReportBody"]))

    story.extend([
        Paragraph(s["next_step"], styles["Section"]),
        Paragraph(escape(scan.get("safe_next_step", "") or s["no_rec"]), styles["ReportBody"]),
        Paragraph(s["urls"], styles["Section"]),
    ])
    if scan.get("url_checks"):
        for item in scan["url_checks"]:
            line = f"{item.get('url', '')} — {item.get('status', 'unknown')} ({item.get('source', '')})"
            story.append(Paragraph(escape(line), styles["ReportBody"]))
    else:
        story.append(Paragraph(s["no_url"], styles["ReportBody"]))

    story.append(Paragraph(s["prevent"], styles["Section"]))
    for tip in report["prevention_advice"]:
        story.append(Paragraph("• " + escape(tip), styles["ReportBody"]))

    story.append(Paragraph(s["limits"], styles["Section"]))
    for limitation in report["limitations"]:
        story.append(Paragraph("• " + escape(limitation), styles["ReportBody"]))

    doc.build(story)
    return buffer.getvalue()


def _pdf_urdu(report):
    _register_urdu_fonts()
    s = STRINGS["Urdu"]
    scan = report["scan"]

    page_w, _ = A4
    margin = 18 * mm
    content_w = page_w - 2 * margin
    body_size, body_lead = 12, 20
    head_size = 15
    title_size = 22
    reg = (_URDU_REG, _LATIN_REG)
    bold = (_URDU_BOLD, _LATIN_BOLD)

    title_style = ParagraphStyle("UrTitle", fontName=_URDU_BOLD, fontSize=title_size,
                                 leading=34, alignment=TA_CENTER, textColor=NAVY)
    head_style = ParagraphStyle("UrHead", fontName=_URDU_BOLD, fontSize=head_size,
                                leading=26, alignment=TA_RIGHT, textColor=NAVY)
    body_style = ParagraphStyle("UrBody", fontName=_URDU_REG, fontSize=body_size,
                                leading=body_lead, alignment=TA_RIGHT,
                                textColor=colors.HexColor("#142B45"))

    def block(text, style, fonts, size, width=content_w, bullet=False):
        """One flowable per visual line so right-to-left wrapping stays correct."""
        text = ("• " if bullet else "") + str(text)
        flow = []
        for line in _rtl_lines(text, fonts, size, width - 4):
            markup = _markup(_shape(line), *fonts) if line else "&nbsp;"
            flow.append(Paragraph(markup, style))
        flow.append(Spacer(1, 3))
        return flow

    def heading(text):
        return [Spacer(1, 6)] + block(text, head_style, bold, head_size)

    def body(text, bullet=False):
        return block(text, body_style, reg, body_size, bullet=bullet)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=margin, leftMargin=margin,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="Scam Shield Scan Report",
    )

    generated = report["generated_at_utc"][:16].replace("T", " ") + " UTC"

    story = []
    story += block(s["title"], title_style, bold, title_size)
    story += body(s["generated"] + ":")
    story += body(generated)
    story += heading(s["summary"])

    confidence = scan["confidence"]["value"]
    confidence_text = f"{confidence}%" if confidence is not None else s["not_calculated"]
    verdict = s["verdicts"].get(str(scan["verdict"]).lower(), str(scan["verdict"]))
    risk = s["risks"].get(str(scan["risk_level"]), str(scan["risk_level"]))

    label_w, value_w = 42 * mm, content_w - 42 * mm

    def cell(text, width):
        return block(text, body_style, reg, body_size, width=width - 14)[:-1]

    rows = [
        [cell(verdict, value_w), cell(s["verdict"], label_w)],
        [cell(risk, value_w), cell(s["risk"], label_w)],
        [cell(confidence_text, value_w), cell(s["confidence"], label_w)],
        [cell(s["languages"]["Urdu"], value_w), cell(s["language"], label_w)],
    ]
    table = Table(rows, colWidths=[value_w, label_w])
    table.setStyle(TableStyle([
        ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#EAF0F8")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9D6EA")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(table)

    story += heading(s["submitted"])
    story += body(scan.get("submitted_message", ""))

    story += heading(s["reasons"])
    for reason in scan.get("reasons", []):
        story += body(reason, bullet=True)

    story += heading(s["next_step"])
    story += body(scan.get("safe_next_step", "") or s["no_rec"])

    story += heading(s["urls"])
    if scan.get("url_checks"):
        for item in scan["url_checks"]:
            status = s["statuses"].get(item.get("status", ""), item.get("status", "unknown"))
            source = item.get("source", "")
            story += body(f"{item.get('url', '')} — {status}" + (f" — {source}" if source else ""))
    else:
        story += body(s["no_url"])

    story += heading(s["prevent"])
    for tip in report["prevention_advice"]:
        story += body(tip, bullet=True)

    story += heading(s["limits"])
    for limitation in report["limitations"]:
        story += body(limitation, bullet=True)

    doc.build(story)
    return buffer.getvalue()


# --------------------------------------------------------------------------
# PDF preview (renders pages to PNG so it works in any browser)
# --------------------------------------------------------------------------
def pdf_preview_images(pdf_data, scale=1.6, max_pages=6):
    """Return a list of PNG byte strings, one per page."""
    import pypdfium2 as pdfium

    pdf = pdfium.PdfDocument(pdf_data)
    images = []
    for index in range(min(len(pdf), max_pages)):
        pil_image = pdf[index].render(scale=scale).to_pil()
        out = io.BytesIO()
        pil_image.save(out, format="PNG")
        images.append(out.getvalue())
    return images
