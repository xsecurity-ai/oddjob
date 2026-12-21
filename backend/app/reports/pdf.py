"""Render authored Markdown only. Never interpret HTML or load URLs/files."""
from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from markdown_it import MarkdownIt
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def render(title: str, markdown: str, *, identity: str, severity: str | None,
           targets: list[str], type_name: str | None, revision: int) -> bytes:
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, title=title, author="",
                            leftMargin=22 * mm, rightMargin=22 * mm,
                            topMargin=20 * mm, bottomMargin=20 * mm)
    styles = getSampleStyleSheet()
    body = ParagraphStyle("ReportBody", parent=styles["BodyText"], fontSize=10.5,
                          leading=15, spaceAfter=7, textColor=colors.HexColor("#263544"))
    code = ParagraphStyle("ReportCode", parent=body, fontName="Courier", fontSize=9,
                          backColor=colors.HexColor("#edf1f5"), borderPadding=5,
                          spaceBefore=6, spaceAfter=10)
    story = [Paragraph(escape(title), styles["Title"]),
             Paragraph(escape(f"{identity}  |  Revision {revision}  |  {type_name or 'Report'}"
                              f"  |  Severity: {severity or 'Unrated'}"), body),
             Paragraph("Targets: " + escape(", ".join(targets) or "Unlinked"), body),
             Spacer(1, 10)]
    heading = None
    list_depth = 0
    item = False
    for token in MarkdownIt("commonmark", {"html": False}).parse(markdown):
        kind = token.type
        if kind == "heading_open":
            heading = min(6, int(token.tag[1:]))
        elif kind == "heading_close":
            heading = None
        elif kind in ("bullet_list_open", "ordered_list_open"):
            list_depth += 1
        elif kind in ("bullet_list_close", "ordered_list_close"):
            list_depth -= 1
        elif kind == "list_item_open":
            item = True
        elif kind in ("fence", "code_block"):
            story.append(Paragraph(escape(token.content).replace("\n", "<br/>"), code))
        elif kind == "inline":
            parts = []
            for child in token.children or []:
                if child.type in ("text", "code_inline", "html_inline"):
                    parts.append(escape(child.content))
                elif child.type in ("softbreak", "hardbreak"):
                    parts.append("<br/>")
                elif child.type in ("strong_open", "strong_close", "em_open", "em_close"):
                    parts.append({"strong_open": "<b>", "strong_close": "</b>",
                                  "em_open": "<i>", "em_close": "</i>"}[child.type])
                elif child.type == "image":
                    label = child.content or child.attrGet("src") or "see ZIP"
                    parts.append(escape(f"[Image: {label}]"))
            text = "".join(parts) or "&#160;"
            if item and list_depth:
                text = "&#8226; " + text
                item = False
            story.append(Paragraph(text, styles[f"Heading{heading}"] if heading else body))
    doc.build(story)
    return output.getvalue()
