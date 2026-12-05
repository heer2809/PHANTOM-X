from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import AttackerProfile, AttackEvent

router = APIRouter(prefix="/api/attackers", tags=["Attacker Profiles"])

@router.get("")
def list_attackers(limit: int = 50, db: Session = Depends(get_db)):
    profiles = db.query(AttackerProfile).order_by(AttackerProfile.threat_score.desc()).limit(limit).all()
    return [p.to_dict() for p in profiles]

@router.get("/{ip_address}")
def get_attacker(ip_address: str, db: Session = Depends(get_db)):
    profile = db.query(AttackerProfile).filter_by(ip_address=ip_address).first()
    if not profile:
        raise HTTPException(status_code=404, detail=f"Attacker profile for {ip_address} not found")

    events = db.query(AttackEvent).filter_by(source_ip=ip_address).order_by(AttackEvent.timestamp.desc()).limit(25).all()

    res = profile.to_dict()
    res["recent_events"] = [e.to_dict() for e in events]
    return res
