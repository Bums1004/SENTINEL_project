import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm

# Smartphone-first portrait page: approximately 9:16 ratio.
MOBILE_PAGE_WIDTH = 100 * mm
MOBILE_PAGE_HEIGHT = 177.78 * mm
MOBILE_CONTENT_WIDTH = 84 * mm

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
)


# ==========================================
# Configuration
# ==========================================

OUTPUT_DIR = Path("generated_reports")

FONT_PATH = Path("C:/Windows/Fonts/malgun.ttf")
FONT_BOLD_PATH = Path("C:/Windows/Fonts/malgunbd.ttf")

NAVY = colors.HexColor("#17243A")
BLUE = colors.HexColor("#2563EB")
LIGHT_BLUE = colors.HexColor("#EFF6FF")
LIGHT_GRAY = colors.HexColor("#F8FAFC")
DARK_GRAY = colors.HexColor("#334155")
MUTED = colors.HexColor("#334155")
BORDER = colors.HexColor("#CBD5E1")


# ==========================================
# Font
# ==========================================

def register_korean_fonts():

    if not FONT_PATH.exists():
        raise FileNotFoundError(
            f"한글 폰트를 찾을 수 없습니다: {FONT_PATH}"
        )

    registered = pdfmetrics.getRegisteredFontNames()

    if "Malgun" not in registered:
        pdfmetrics.registerFont(
            TTFont("Malgun", str(FONT_PATH))
        )

    bold_font = "Malgun"

    if FONT_BOLD_PATH.exists():

        if "Malgun-Bold" not in registered:
            pdfmetrics.registerFont(
                TTFont("Malgun-Bold", str(FONT_BOLD_PATH))
            )

        bold_font = "Malgun-Bold"

    pdfmetrics.registerFontFamily(
        "Malgun",
        normal="Malgun",
        bold=bold_font,
        italic="Malgun",
        boldItalic=bold_font,
    )


# ==========================================
# Styles
# ==========================================

def make_styles():

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportCoverTitle",
        fontName="Malgun-Bold",
        fontSize=24,
        leading=30,
        alignment=TA_CENTER,
        textColor=NAVY,
        spaceAfter=12,
    ))

    styles.add(ParagraphStyle(
        name="ReportCoverSubtitle",
        fontName="Malgun",
        fontSize=10,
        leading=15,
        alignment=TA_CENTER,
        textColor=MUTED,
    ))

    styles.add(ParagraphStyle(
        name="ReportHeading",
        fontName="Malgun-Bold",
        fontSize=18,
        leading=27,
        textColor=NAVY,
        spaceBefore=13,
        spaceAfter=10,
        keepWithNext=True,
    ))

    styles.add(ParagraphStyle(
        name="ReportSubheading",
        fontName="Malgun-Bold",
        fontSize=13,
        leading=20,
        textColor=BLUE,
        spaceBefore=9,
        spaceAfter=6,
        keepWithNext=True,
    ))

    styles.add(ParagraphStyle(
        name="ReportBullet",
        fontName="Malgun",
        fontSize=9.5,
        leading=17,
        leftIndent=14,
        firstLineIndent=-10,
        textColor=DARK_GRAY,
        spaceAfter=8,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="ReportBody",
        fontName="Malgun",
        fontSize=9.5,
        leading=17,
        alignment=0,
        textColor=DARK_GRAY,
        spaceBefore=2,
        spaceAfter=9,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="ReportSmall",
        fontName="Malgun",
        fontSize=9,
        leading=15,
        textColor=colors.HexColor("#334155"),
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="ReportTable",
        fontName="Malgun",
        fontSize=9.5,
        leading=14,
        textColor=DARK_GRAY,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="ReportTableHeader",
        fontName="Malgun-Bold",
        fontSize=9.5,
        leading=14,
        textColor=colors.white,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="ReportQuote",
        fontName="Malgun",
        fontSize=10.5,
        leading=17,
        leftIndent=10,
        borderColor=BLUE,
        borderWidth=2,
        borderPadding=7,
        textColor=DARK_GRAY,
        backColor=LIGHT_BLUE,
        spaceBefore=5,
        spaceAfter=8,
        wordWrap="CJK",
    ))

    return styles


# ==========================================
# Text formatting
# ==========================================

def make_paragraph(text, style):

    if text is None:
        text = "-"

    safe_text = escape(str(text))
    safe_text = safe_text.replace("\n", "<br/>")

    return Paragraph(safe_text, style)


def markdown_inline(text):
    """일부 Markdown 인라인 문법을 ReportLab 태그로 변환."""

    text = escape(str(text))

    # Bold: **text**
    text = re.sub(
        r"\*\*(.+?)\*\*",
        r"<b>\1</b>",
        text
    )

    # Inline code: `text`
    text = re.sub(
        r"`(.+?)`",
        r'<font name="Malgun" color="#2563EB">\1</font>',
        text
    )

    return text


def make_markdown_paragraph(text, style):

    formatted = markdown_inline(text)
    formatted = formatted.replace("\n", "<br/>")

    return Paragraph(formatted, style)


# ==========================================
# Table
# ==========================================

def make_table(data, col_widths=None):

    table = Table(
        data,
        colWidths=col_widths,
        repeatRows=1,
        hAlign="LEFT",
        splitByRow=1,
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            LIGHT_GRAY,
        ]),
    ]))

    return table


def make_key_value_table(rows, styles, col_widths=None):

    data = [[
        make_paragraph("항목", styles["ReportTableHeader"]),
        make_paragraph("내용", styles["ReportTableHeader"]),
    ]]

    for key, value in rows:

        data.append([
            make_paragraph(key, styles["ReportTable"]),
            make_paragraph(value, styles["ReportTable"]),
        ])

    return make_table(data, col_widths)


# ==========================================
# AI Markdown
# ==========================================

def _is_markdown_table_separator(line):
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return bool(cells) and all(
        re.fullmatch(r":?-{3,}:?", cell) for cell in cells
    )


def _split_markdown_table_row(line):
    """Split a Markdown pipe-table row into cells."""
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _make_markdown_table(rows, styles):
    """Build a styled ReportLab table from Markdown table rows."""
    if len(rows) < 2:
        return None

    header = rows[0]
    body = rows[1:]
    column_count = max(len(row) for row in rows)
    if column_count < 2:
        return None

    normalized_rows = []
    normalized_rows.append(header + [""] * (column_count - len(header)))
    for row in body:
        normalized_rows.append(row + [""] * (column_count - len(row)))

    table_data = []
    for row_index, row in enumerate(normalized_rows):
        style = styles["ReportTableHeader"] if row_index == 0 else styles["ReportTable"]
        table_data.append([
            make_markdown_paragraph(cell, style)
            for cell in row
        ])

    available_width = MOBILE_CONTENT_WIDTH
    table = Table(
        table_data,
        colWidths=[available_width / column_count] * column_count,
        repeatRows=1,
        hAlign="LEFT",
        splitByRow=1,
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_GRAY]),
    ]))
    return table


def add_ai_analysis(story, ai_text, styles):

    if not ai_text:
        story.append(
            make_paragraph(
                "AI 분석 내용이 없습니다.",
                styles["ReportBody"]
            )
        )
        return

    lines = str(ai_text).splitlines()
    index = 0
    pending_table_rows = []

    def flush_table():
        if pending_table_rows:
            table = _make_markdown_table(pending_table_rows, styles)
            if table is not None:
                story.append(table)
                story.append(Spacer(1, 6))
            pending_table_rows.clear()

    while index < len(lines):
        line = lines[index].strip()

        # Markdown pipe table: header row followed by a separator row.
        if (
            "|" in line
            and index + 1 < len(lines)
            and _is_markdown_table_separator(lines[index + 1].strip())
        ):
            flush_table()
            pending_table_rows.append(_split_markdown_table_row(line))
            index += 2  # consume header and separator

            while index < len(lines):
                candidate = lines[index].strip()
                if not candidate or "|" not in candidate:
                    break
                pending_table_rows.append(_split_markdown_table_row(candidate))
                index += 1

            flush_table()
            continue

        flush_table()

        if not line or line == "---":
            index += 1
            continue

        if line.startswith("### "):
            story.append(make_markdown_paragraph(line[4:], styles["ReportSubheading"]))
        elif line.startswith("## "):
            story.append(make_markdown_paragraph(line[3:], styles["ReportSubheading"]))
        elif line.startswith("# "):
            story.append(make_markdown_paragraph(line[2:], styles["ReportSubheading"]))
        elif line.startswith("> "):
            story.append(make_markdown_paragraph(line[2:], styles["ReportQuote"]))
        elif line.startswith("- "):story.append(make_markdown_paragraph("• " + line[2:],
            styles["ReportBullet"]))
        elif re.match(r"^\d+\.\s", line):
            story.append(make_markdown_paragraph(line, styles["ReportBody"]))
        else:
            story.append(make_markdown_paragraph(line, styles["ReportBody"]))

        index += 1

    flush_table()


# ==========================================
# Page Header / Footer
# ==========================================

def add_page_header(canvas, doc):

    canvas.saveState()

    width, height = doc.pagesize

    canvas.setFont("Malgun", 9)
    canvas.setFillColor(MUTED)

    canvas.drawString(
        8 * mm,
        height - 7 * mm,
        "SENTINEL | SECURITY ASSESSMENT REPORT"
    )

    canvas.setFont("Malgun", 9)

    canvas.drawString(
        8 * mm,
        6 * mm,
        "CONFIDENTIAL - SENTINEL"
    )

    canvas.drawRightString(
        width - 8 * mm,
        6 * mm,
        f"Page {doc.page}"
    )

    canvas.restoreState()


# ==========================================
# Report Content
# ==========================================

def build_report_content(report_data, styles):

    story = []

    assessment = report_data.get("assessment", {})
    summary = report_data.get("summary", {})
    findings = report_data.get("findings", [])

    # ======================================
    # 1. Cover
    # ======================================

    story.append(Spacer(1, 14 * mm))

    story.append(
        make_paragraph(
            "SENTINEL",
            styles["ReportCoverTitle"]
        )
    )

    story.append(
        make_paragraph(
            "SECURITY ASSESSMENT REPORT",
            styles["ReportCoverSubtitle"]
        )
    )

    story.append(Spacer(1, 4 * mm))

    story.append(
        make_paragraph(
            "WEB APPLICATION SECURITY DIAGNOSIS",
            styles["ReportSmall"]
        )
    )

    story.append(Spacer(1, 12 * mm))

    target_url = assessment.get("target_url") or "-"

    cover_rows = [
        ("Assessment ID", assessment.get("assessment_id", "-")),
        ("Project ID", assessment.get("project_id", "-")),
        ("Target URL", target_url),
        ("Assessment Status", assessment.get("status", "-")),
        ("Generated At", report_data.get("generated_at", "-")),
        ("Total Findings", summary.get("total_findings", 0)),
    ]

    story.append(
        make_key_value_table(
            cover_rows,
            styles,
            [25 * mm, 59 * mm]
        )
    )

    story.append(Spacer(1, 14 * mm))

    story.append(
        make_paragraph(
            "본 문서는 SENTINEL 보안 진단 시스템이 수집한 증거와 "
            "분석 결과를 기반으로 생성되었습니다.",
            styles["ReportSmall"]
        )
    )

    story.append(PageBreak())

    # ======================================
    # 2. Executive Summary
    # ======================================

    story.append(
        make_paragraph(
            "1. 진단 결과 요약",
            styles["ReportHeading"]
        )
    )

    story.append(
        make_paragraph(
            f"전체 발견 항목: {summary.get('total_findings', 0)}건",
            styles["ReportBody"]
        )
    )

    severity_counts = summary.get("severity_counts", {})

    severity_rows = [
        ("Critical", severity_counts.get("Critical", 0)),
        ("High", severity_counts.get("High", 0)),
        ("Medium", severity_counts.get("Medium", 0)),
        ("Low", severity_counts.get("Low", 0)),
        ("Info", severity_counts.get("Info", 0)),
        ("미평가", severity_counts.get("미평가", 0)),
    ]

    story.append(
        make_key_value_table(
            severity_rows,
            styles,
            [42 * mm, 42 * mm]
        )
    )

    story.append(Spacer(1, 8))

    
    # ======================================
    # 3. Vulnerability Groups
    # ======================================

    story.append(
        make_paragraph(
            "2. 주요 취약점",
            styles["ReportHeading"]
        )
    )

    all_vulnerability_groups = report_data.get("vulnerability_groups", [])
    if "priority_vulnerability_groups" in report_data:
        vulnerability_groups = report_data.get("priority_vulnerability_groups", [])
    else:
        vulnerability_groups = all_vulnerability_groups[:5]

    if vulnerability_groups:
        omitted_count = max(0, len(all_vulnerability_groups) - len(vulnerability_groups))
        story.append(make_paragraph(
            f"전체 {len(all_vulnerability_groups)}개 취약점 유형 중 우선순위 상위 "
            f"{len(vulnerability_groups)}개를 상세히 소개합니다. "
            "발견 URL은 목록으로 제공하며, URL별 세부 분석은 수행하지 않습니다.",
            styles["ReportSmall"]
        ))

        for index, group in enumerate(vulnerability_groups, start=1):
            title = str(group.get("title", "기타 취약점"))
            guidance = group.get("remediation_guidance", {})
            if not isinstance(guidance, dict):
                guidance = {}

            severities = group.get("severities", {})
            if isinstance(severities, dict):
                severity_text = ", ".join(
                    f"{key} ({value}건)" for key, value in severities.items()
                ) or "미평가"
            elif isinstance(severities, list):
                severity_text = ", ".join(str(value) for value in severities) or "미평가"
            else:
                severity_text = "미평가"

            group_header = [
                make_paragraph(f"3-{index}. {title}", styles["ReportSubheading"]),
                make_key_value_table(
                    [
                        ("발견 건수", group.get("total_count", 0)),
                        ("확정", group.get("confirmed_count", 0)),
                        ("미확정", group.get("unconfirmed_count", 0)),
                        ("심각도", severity_text),
                    ],
                    styles,
                    [27 * mm, 57 * mm]
                )
            ]
            story.append(KeepTogether(group_header))

            # URL은 개별 증거 분석 없이 목록으로만 표시합니다.
            urls = group.get("urls", [])
            unique_urls = []
            seen_urls = set()
            for url in urls if isinstance(urls, list) else []:
                value = str(url).strip()
                if value and value not in seen_urls:
                    seen_urls.add(value)
                    unique_urls.append(value)

            story.append(make_paragraph("발견 URL", styles["ReportSubheading"]))
            if unique_urls:
                for url in unique_urls:
                    story.append(make_paragraph("• " + url, styles["ReportBody"]))
            else:
                story.append(make_paragraph("수집된 URL이 없습니다.", styles["ReportBody"]))

            story.append(make_paragraph("취약점 개요", styles["ReportSubheading"]))
            story.append(make_paragraph(
                str(guidance.get("description") or "취약점 개요를 생성하지 못했습니다."),
                styles["ReportBody"]
            ))

            story.append(make_paragraph("위험성 및 파급력", styles["ReportSubheading"]))
            story.append(make_paragraph(
                str(guidance.get("risk_impact") or "위험성 설명을 생성하지 못했습니다."),
                styles["ReportBody"]
            ))

            story.append(make_paragraph("조치 및 방어 방법", styles["ReportSubheading"]))
            story.append(make_paragraph(
                str(guidance.get("prevention") or "방어 방법을 생성하지 못했습니다."),
                styles["ReportBody"]
            ))

        if omitted_count:
            priority_titles = {str(g.get("title")) for g in vulnerability_groups}
            omitted_groups = [
                group for group in all_vulnerability_groups
                if str(group.get("title")) not in priority_titles
            ]
            story.append(make_paragraph("기타 발견 취약점 요약", styles["ReportSubheading"]))
            for group in omitted_groups:
                severities = group.get("severities", {})
                if isinstance(severities, dict):
                    severity_text = ", ".join(
                        f"{key}: {value}건" for key, value in severities.items()
                    ) or "미평가"
                elif isinstance(severities, list):
                    severity_text = ", ".join(str(value) for value in severities) or "미평가"
                else:
                    severity_text = "미평가"
                story.append(make_paragraph(
                    f"• {group.get('title', '기타 취약점')} — "
                    f"{group.get('total_count', 0)}건 "
                    f"(확정 {group.get('confirmed_count', 0)}건 / "
                    f"미확정 {group.get('unconfirmed_count', 0)}건), "
                    f"심각도: {severity_text}",
                    styles["ReportBody"]
                ))
    elif findings:
        # 구버전 데이터 호환: 그룹 정보가 없으면 상위 5개 Finding 제목만 간략히 표시합니다.
        for index, finding in enumerate(findings[:5], start=1):
            story.append(make_paragraph(
                f"3-{index}. {finding.get('title', 'Untitled Finding')}",
                styles["ReportSubheading"]
            ))
            story.append(make_paragraph(
                finding.get("description", "-"),
                styles["ReportBody"]
            ))
    else:
        story.append(make_paragraph("발견된 항목이 없습니다.", styles["ReportBody"]))

    # ======================================
    # 5. Limitations
    # ======================================

    limitations = report_data.get("limitations", [])

    if limitations:

        story.append(
            make_paragraph(
                "4. 진단 한계 및 유의사항",
                styles["ReportHeading"]
            )
        )

        for limitation in limitations:
            story.append(
                make_paragraph(
                    "• " + str(limitation),
                    styles["ReportBody"]
                )
            )

        story.append(Spacer(1, 10))

    story.append(
        KeepTogether([    
            make_paragraph(
                "본 보고서의 발견 항목은 수집된 증거와 검증 결과를 기반으로 합니다. "
                "취약점 확정 여부는 별도로 표시된 상태를 기준으로 판단해야 합니다.",
                styles["ReportSmall"]
            )
        ])    
    )            

    return story


# ==========================================
# PDF Generator
# ==========================================

def generate_pdf(report_content, output_path):

    if isinstance(report_content, str):

        report_data = json.loads(report_content)

    elif isinstance(report_content, dict):

        report_data = report_content

    else:

        raise ValueError(
            "올바르지 않은 보고서 데이터입니다."
        )

    if not isinstance(report_data, dict):
        raise ValueError("보고서 JSON은 객체 형태여야 합니다.")

    register_korean_fonts()

    styles = make_styles()

    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=(MOBILE_PAGE_WIDTH, MOBILE_PAGE_HEIGHT),
        rightMargin=8 * mm,
        leftMargin=8 * mm,
        topMargin=14 * mm,
        bottomMargin=15 * mm,
        title="SENTINEL Security Assessment Report",
        author="SENTINEL",
    )

    story = build_report_content(
        report_data,
        styles
    )

    doc.build(
        story,
        onFirstPage=add_page_header,
        onLaterPages=add_page_header,
    )

    return output_path
