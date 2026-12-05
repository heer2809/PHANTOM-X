import os
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

from sqlalchemy.orm import Session
from sqlalchemy import func
from app.models import AttackEvent, AttackerProfile, ThreatAlert, HoneypotService
from app.threat_intel.intelligence import threat_intel

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

class PDFReportGenerator:
    def generate_report(self, db: Session) -> str:
        timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"DECOY_X_Threat_Report_{timestamp_str}.pdf"
        filepath = REPORTS_DIR / filename

        doc = SimpleDocTemplate(
            str(filepath),
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Typography
        title_style = ParagraphStyle(
            "CyberTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#0f172a"),
            alignment=TA_LEFT
        )
        subtitle_style = ParagraphStyle(
            "CyberSubTitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#0284c7"),
            alignment=TA_LEFT
        )
        h1_style = ParagraphStyle(
            "CyberH1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=14,
            spaceAfter=6
        )
        body_style = ParagraphStyle(
            "CyberBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#334155")
        )
        table_cell_style = ParagraphStyle(
            "CyberTableCell",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#1e293b")
        )
        table_header_style = ParagraphStyle(
            "CyberTableHeader",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.white
        )

        story = []

        # 1. Header Banner
        story.append(Paragraph("PHANTOM-X // CYBER DECEPTION INTELLIGENCE REPORT", title_style))
        story.append(Paragraph(f"AI-Powered Threat Detection & Attacker Profiling System | Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", subtitle_style))
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284c7"), spaceAfter=12))

        # 2. Executive Summary from real DB records
        total_events = db.query(AttackEvent).count()
        unique_ips = db.query(AttackEvent.source_ip).distinct().count()
        critical_count = db.query(AttackEvent).filter(AttackEvent.severity == "Critical").count()
        high_count = db.query(AttackEvent).filter(AttackEvent.severity == "High").count()
        anomalies = db.query(AttackEvent).filter(AttackEvent.is_anomaly == True).count()
        active_honeypots = db.query(HoneypotService).filter(HoneypotService.status == "running").count()

        summary_text = (
            f"This threat intelligence report synthesizes deceptive telemetry captured by the PHANTOM-X "
            f"adaptive honeypot infrastructure. Over the monitored duration, the system recorded a total of "
            f"<b>{total_events} attack events</b> across <b>{unique_ips} distinct simulated attacker origins</b>. "
            f"The hybrid AI engine (Random Forest classifier + Isolation Forest anomaly detector) classified "
            f"<b>{critical_count} critical-severity incidents</b>, <b>{high_count} high-severity incidents</b>, "
            f"and isolated <b>{anomalies} statistical anomalies</b>. Adaptive deception mechanisms actively "
            f"mitigated reconnaissance sweeps by presenting dynamic canary lures and synthetic file structures."
        )
        story.append(Paragraph("1. EXECUTIVE SUMMARY", h1_style))
        story.append(Paragraph(summary_text, body_style))
        story.append(Spacer(1, 12))

        # 3. High-Level Metrics Table
        metrics_data = [
            [
                Paragraph("<b>Total Events</b>", table_header_style),
                Paragraph("<b>Attacker Entities</b>", table_header_style),
                Paragraph("<b>Active Decoys</b>", table_header_style),
                Paragraph("<b>Critical Alerts</b>", table_header_style),
                Paragraph("<b>AI Anomalies</b>", table_header_style)
            ],
            [
                Paragraph(str(total_events), table_cell_style),
                Paragraph(str(unique_ips), table_cell_style),
                Paragraph(f"{active_honeypots} / 5", table_cell_style),
                Paragraph(str(critical_count), table_cell_style),
                Paragraph(str(anomalies), table_cell_style)
            ]
        ]
        metrics_table = Table(metrics_data, colWidths=[108, 108, 108, 108, 108])
        metrics_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f1f5f9")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#0284c7")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
        ]))
        story.append(metrics_table)
        story.append(Spacer(1, 14))

        # 4. Attack Category Breakdown Table
        story.append(Paragraph("2. ATTACK VECTOR & CATEGORY BREAKDOWN", h1_style))
        cat_counts = db.query(AttackEvent.category, func.count(AttackEvent.id)).group_by(AttackEvent.category).all()
        
        cat_table_data = [
            [
                Paragraph("<b>Attack Category</b>", table_header_style),
                Paragraph("<b>Event Count</b>", table_header_style),
                Paragraph("<b>Percentage</b>", table_header_style),
                Paragraph("<b>Primary Target Service</b>", table_header_style)
            ]
        ]
        
        for cat, cnt in cat_counts:
            pct = f"{(cnt / max(1, total_events)) * 100:.1f}%"
            # Top service for this category
            top_svc_row = db.query(AttackEvent.service_name).filter(
                AttackEvent.category == cat
            ).group_by(AttackEvent.service_name).order_by(func.count(AttackEvent.id).desc()).first()
            top_svc = top_svc_row[0] if top_svc_row else "Multiple"

            cat_table_data.append([
                Paragraph(cat, table_cell_style),
                Paragraph(str(cnt), table_cell_style),
                Paragraph(pct, table_cell_style),
                Paragraph(top_svc, table_cell_style)
            ])

        if len(cat_table_data) == 1:
            cat_table_data.append([Paragraph("No attack events captured yet.", table_cell_style), Paragraph("0", table_cell_style), Paragraph("0%", table_cell_style), Paragraph("N/A", table_cell_style)])

        cat_table = Table(cat_table_data, colWidths=[180, 80, 80, 200])
        cat_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)
        ]))
        story.append(cat_table)
        story.append(Spacer(1, 14))

        # 5. Attacker Behavior Profiles
        story.append(Paragraph("3. ATTACKER BEHAVIOR PROFILING (TOP THREAT ENTITIES)", h1_style))
        profiles = db.query(AttackerProfile).order_by(AttackerProfile.threat_score.desc()).limit(5).all()
        
        profile_table_data = [
            [
                Paragraph("<b>Source IP</b>", table_header_style),
                Paragraph("<b>Threat Score</b>", table_header_style),
                Paragraph("<b>Risk Level</b>", table_header_style),
                Paragraph("<b>Events</b>", table_header_style),
                Paragraph("<b>Primary Category</b>", table_header_style)
            ]
        ]

        for p in profiles:
            profile_table_data.append([
                Paragraph(p.ip_address, table_cell_style),
                Paragraph(f"{p.threat_score:.1f} / 100", table_cell_style),
                Paragraph(p.risk_level, table_cell_style),
                Paragraph(str(p.total_events), table_cell_style),
                Paragraph(p.primary_category, table_cell_style)
            ])

        if len(profile_table_data) == 1:
            profile_table_data.append([Paragraph("No attacker profiles generated yet.", table_cell_style), Paragraph("-", table_cell_style), Paragraph("-", table_cell_style), Paragraph("-", table_cell_style), Paragraph("-", table_cell_style)])

        profile_table = Table(profile_table_data, colWidths=[120, 90, 80, 70, 180])
        profile_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)
        ]))
        story.append(profile_table)
        story.append(Spacer(1, 14))

        # 6. Suspicious Commands Audit
        story.append(Paragraph("4. SUSPICIOUS COMMANDS & INTERACTION AUDIT", h1_style))
        cmd_events = db.query(AttackEvent).filter(
            AttackEvent.command_executed.isnot(None),
            AttackEvent.command_executed != ""
        ).order_by(AttackEvent.timestamp.desc()).limit(6).all()

        cmd_table_data = [
            [
                Paragraph("<b>Timestamp</b>", table_header_style),
                Paragraph("<b>Service</b>", table_header_style),
                Paragraph("<b>Captured Command / Query</b>", table_header_style),
                Paragraph("<b>Threat Score</b>", table_header_style)
            ]
        ]
        for c in cmd_events:
            cmd_table_data.append([
                Paragraph(c.timestamp.strftime("%H:%M:%S") if c.timestamp else "N/A", table_cell_style),
                Paragraph(c.service_name, table_cell_style),
                Paragraph(c.command_executed[:60], table_cell_style),
                Paragraph(f"{c.threat_score:.1f}", table_cell_style)
            ])

        if len(cmd_table_data) == 1:
            cmd_table_data.append([Paragraph("-", table_cell_style), Paragraph("-", table_cell_style), Paragraph("No commands recorded.", table_cell_style), Paragraph("-", table_cell_style)])

        cmd_table = Table(cmd_table_data, colWidths=[80, 120, 260, 80])
        cmd_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)
        ]))
        story.append(cmd_table)
        story.append(Spacer(1, 14))

        # 7. Strategic Recommendations
        story.append(Paragraph("5. ACTIONABLE DEFENSIVE RECOMMENDATIONS", h1_style))
        recs = [
            "<b>Network Isolation:</b> Segregate all honeypot decoys into private Docker bridge networks with strict egress filtering.",
            "<b>SSH Credential Hardening:</b> Enforce ed25519 public key authentication and disallow password-based logins on real perimeter hosts.",
            "<b>Web Application Firewall (WAF):</b> Implement signature-based and behavioral inspection to deflect automated directory traversal and SQLi.",
            "<b>IoT Mutual TLS:</b> Require client certificates (mTLS) for all MQTT brokers and isolate operational SCADA controllers on separate subnets.",
            "<b>Continuous Anomaly Inspection:</b> Maintain active retrained Isolation Forest baselines to detect low-and-slow exfiltration tactics."
        ]
        for r in recs:
            story.append(Paragraph(f"• {r}", body_style))
            story.append(Spacer(1, 3))

        # Build Document
        doc.build(story)
        print(f"[+] PDF threat report generated: {filepath}")
        return filename

pdf_generator = PDFReportGenerator()
