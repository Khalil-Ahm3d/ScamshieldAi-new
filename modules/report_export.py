
"""Generate downloadable JSON and PDF scan reports."""

import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)


def build_report(message, analysis, language="English"):
    confidence = analysis.get("confidence")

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
                if isinstance(confidence, (int, float))
                and confidence > 0
                else {
                    "value": None,
                    "note": "Not calculated. Rule-based detection is not a calibrated probability."
                }
            ),
            "reasons": analysis.get("reasons", []),
            "safe_next_step": analysis.get("summary", ""),
            "missing_information": analysis.get(
                "missing_information", "Not assessed"
            ),
            "url_checks": analysis.get("links", []),
        },
        "prevention_advice": [
            "Never share OTPs, PINs, passwords or recovery codes.",
            "Never pay advance fees to receive a job or prize.",
            "Avoid clicking unexpected or suspicious links.",
            "Verify requests through official company apps or websites.",
            "Check your actual bank or wallet transaction history before returning money.",
            "Never install unknown applications at the request of strangers.",
            "If you shared account details, contact your bank immediately.",
            "Keep screenshots and transaction references if reporting fraud."
        ],
        "limitations": [
            "This report is an automated screening aid, not proof of fraud.",
            "A URL with no threat-feed match is not guaranteed safe.",
            "Message classification currently uses rule-based checks.",
            "Confidence is not calculated because the system is not a calibrated AI model.",
            "Submitted URLs are checked against reputation feeds; destination pages are not opened."
        ]
    }


def json_bytes(report):
    return json.dumps(
        report, ensure_ascii=False, indent=2
    ).encode("utf-8")


def pdf_bytes(report):
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Scam Shield Scan Report"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#0B2A4A"),
        fontSize=19,
        leading=23
    ))

    styles.add(ParagraphStyle(
        name="Section",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0B2A4A"),
        fontSize=12,
        leading=15,
        spaceBefore=10,
        spaceAfter=5
    ))

    styles.add(ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        wordWrap="CJK"
    ))

    scan = report["scan"]
    story = [
        Paragraph("Scam Shield - Scan Report", styles["ReportTitle"]),
        Paragraph(
            "Generated: " + escape(report["generated_at_utc"]),
            styles["ReportBody"]
        ),
        Paragraph("Scan Summary", styles["Section"])
    ]

    confidence = scan["confidence"]["value"]
    confidence_text = (
        f"{confidence}%" if confidence is not None
        else "Not calculated"
    )

    table = Table([
        ["Verdict", str(scan["verdict"]).title()],
        ["Risk Level", str(scan["risk_level"])],
        ["Confidence", confidence_text],
        ["Language", str(report["language"])]
    ], colWidths=[38 * mm, 125 * mm])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F8")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#142B45")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9D6EA")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.extend([
        table,
        Paragraph("Submitted Message", styles["Section"]),
        Paragraph(
            escape(scan.get("submitted_message", "")).replace("\n", "<br/>"),
            styles["ReportBody"]
        ),
        Paragraph("Reasons for the Result", styles["Section"])
    ])

    for reason in scan.get("reasons", []):
        story.append(Paragraph(
            "• " + escape(str(reason)),
            styles["ReportBody"]
        ))

    story.extend([
        Paragraph("Recommended Next Step", styles["Section"]),
        Paragraph(
            escape(scan.get("safe_next_step", "") or "No recommendation available."),
            styles["ReportBody"]
        ),
        Paragraph("URL Reputation Checks", styles["Section"])
    ])

    if scan.get("url_checks"):
        for item in scan["url_checks"]:
            line = (
                f"{item.get('url', '')} — "
                f"{item.get('status', 'unknown')} "
                f"({item.get('source', '')})"
            )
            story.append(Paragraph(
                escape(line), styles["ReportBody"]
            ))
    else:
        story.append(Paragraph(
            "No URL detected in the submitted message.",
            styles["ReportBody"]
        ))

    story.append(
        Paragraph("How to Prevent Scams", styles["Section"])
    )

    for tip in report["prevention_advice"]:
        story.append(Paragraph(
            "• " + escape(tip),
            styles["ReportBody"]
        ))

    story.append(
        Paragraph("Important Limitations", styles["Section"])
    )

    for limitation in report["limitations"]:
        story.append(Paragraph(
            "• " + escape(limitation),
            styles["ReportBody"]
        ))

    doc.build(story)
    return buffer.getvalue()
