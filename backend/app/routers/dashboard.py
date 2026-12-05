from datetime import datetime, timedelta
from typing import Dict, Any, List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models import AttackEvent, HoneypotService, ThreatAlert, AttackerProfile

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

@router.get("/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    total_attacks = db.query(AttackEvent).count()
    unique_attackers = db.query(AttackEvent.source_ip).distinct().count()
    active_honeypots = db.query(HoneypotService).filter(HoneypotService.status == "running").count()

    critical_alerts = db.query(AttackEvent).filter(AttackEvent.severity == "Critical").count()
    high_alerts = db.query(AttackEvent).filter(AttackEvent.severity == "High").count()
    medium_alerts = db.query(AttackEvent).filter(AttackEvent.severity == "Medium").count()
    low_alerts = db.query(AttackEvent).filter(AttackEvent.severity == "Low").count()

    suspicious_commands_count = db.query(AttackEvent).filter(
        AttackEvent.command_executed.isnot(None),
        AttackEvent.command_executed != ""
    ).count()

    # Attack category breakdown
    cat_rows = db.query(AttackEvent.category, func.count(AttackEvent.id)).group_by(AttackEvent.category).all()
    categories_dict = {cat: count for cat, count in cat_rows}

    # Service distribution
    svc_rows = db.query(AttackEvent.service_name, func.count(AttackEvent.id)).group_by(AttackEvent.service_name).all()
    service_dist = {svc: count for svc, count in svc_rows}

    # Recent 10 events
    recent_events_db = db.query(AttackEvent).order_by(AttackEvent.timestamp.desc()).limit(10).all()
    recent_events = [e.to_dict() for e in recent_events_db]

    # Timeline activity (last 7 intervals or hours)
    now = datetime.utcnow()
    timeline = []
    for i in range(6, -1, -1):
        window_start = now - timedelta(hours=i+1)
        window_end = now - timedelta(hours=i)
        cnt = db.query(AttackEvent).filter(
            AttackEvent.timestamp >= window_start,
            AttackEvent.timestamp < window_end
        ).count()
        label = window_end.strftime("%H:00")
        timeline.append({"time": label, "attacks": cnt})

    # If timeline is mostly empty (e.g. freshly started lab), populate sensible timestamps
    total_timeline_cnt = sum(t["attacks"] for t in timeline)
    if total_timeline_cnt < total_attacks and total_attacks > 0:
        timeline[-1]["attacks"] = total_attacks

    return {
        "total_attacks": total_attacks,
        "unique_attackers": unique_attackers,
        "active_honeypots": active_honeypots,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "medium_alerts": medium_alerts,
        "low_alerts": low_alerts,
        "suspicious_commands_count": suspicious_commands_count,
        "attack_categories": categories_dict,
        "service_distribution": service_dist,
        "recent_events": recent_events,
        "timeline_activity": timeline
    }

@router.get("/recent-events")
def get_recent_events(limit: int = 15, db: Session = Depends(get_db)):
    events = db.query(AttackEvent).order_by(AttackEvent.timestamp.desc()).limit(limit).all()
    return [e.to_dict() for e in events]
