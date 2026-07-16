import csv
import io

from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone

from accounts.models import LoginHistory
from logs_app.models import ActivityLog
from threats.models import ThreatAlert
from scanner.models import URLScanResult, FileScanResult
from dashboard.scoring import calculate_security_score


@login_required
def security_summary_view(request):
    user = request.user
    score_data = calculate_security_score(user)

    context = {
        "score_data": score_data,
        "total_logins": LoginHistory.objects.filter(user=user, was_successful=True).count(),
        "failed_logins": LoginHistory.objects.filter(user=user, was_successful=False).count(),
        "total_threats": ThreatAlert.objects.filter(user=user).count(),
        "total_url_scans": URLScanResult.objects.filter(user=user).count(),
        "total_file_scans": FileScanResult.objects.filter(user=user).count(),
        "generated_at": timezone.now(),
    }
    return render(request, "reports/security_summary.html", context)


@login_required
def export_pdf_report(request):
    """Generates a downloadable PDF security report using ReportLab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

    user = request.user
    score_data = calculate_security_score(user)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleStyle", parent=styles["Title"], textColor=colors.HexColor("#0B1E3A"))
    heading_style = ParagraphStyle("HeadingStyle", parent=styles["Heading2"], textColor=colors.HexColor("#0EA5E9"))

    elements = []
    elements.append(Paragraph("CyberGuard AI - Security Report", title_style))
    elements.append(Paragraph(f"Generated for: {user.get_full_name() or user.username} ({user.email})", styles["Normal"]))
    elements.append(Paragraph(f"Generated at: {timezone.now():%Y-%m-%d %H:%M}", styles["Normal"]))
    elements.append(Spacer(1, 20))

    elements.append(Paragraph(f"Security Health Score: {score_data['score']}/100 ({score_data['label']})", heading_style))
    table_data = [["Factor", "Points", "Max"]]
    for item in score_data["breakdown"]:
        table_data.append([item["factor"], str(item["points"]), str(item["max_points"])])

    t = Table(table_data, colWidths=[8 * cm, 4 * cm, 4 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1E3A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Recommendations", heading_style))
    for rec in score_data["recommendations"]:
        elements.append(Paragraph(f"- {rec}", styles["Normal"]))
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Activity Summary", heading_style))
    summary_data = [
        ["Successful Logins", str(LoginHistory.objects.filter(user=user, was_successful=True).count())],
        ["Failed Logins", str(LoginHistory.objects.filter(user=user, was_successful=False).count())],
        ["Threat Alerts", str(ThreatAlert.objects.filter(user=user).count())],
        ["URL Scans Performed", str(URLScanResult.objects.filter(user=user).count())],
        ["File Scans Performed", str(FileScanResult.objects.filter(user=user).count())],
    ]
    t2 = Table(summary_data, colWidths=[8 * cm, 8 * cm])
    t2.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.whitesmoke, colors.white]),
    ]))
    elements.append(t2)

    doc.build(elements)
    buffer.seek(0)

    response = HttpResponse(buffer, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="cyberguard_security_report_{user.username}.pdf"'

    ActivityLog.objects.create(user=user, action="profile_update", description="Downloaded security PDF report.")
    return response


@login_required
def export_activity_csv(request):
    """Download the user's activity logs as a CSV file."""
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="activity_logs_{request.user.username}.csv"'

    writer = csv.writer(response)
    writer.writerow(["Timestamp", "Action", "Description", "IP Address"])

    logs = ActivityLog.objects.filter(user=request.user)
    for log in logs:
        writer.writerow([log.timestamp.strftime("%Y-%m-%d %H:%M:%S"), log.get_action_display(),
                          log.description, log.ip_address or ""])

    return response
