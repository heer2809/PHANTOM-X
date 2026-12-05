from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import DeceptionProfile, HoneypotService
from app.schemas import DeceptionProfileUpdate
from app.adaptive_engine.engine import adaptive_engine, DEFAULT_PROFILES

router = APIRouter(prefix="/api/adaptive", tags=["Adaptive Deception"])

@router.get("/profiles")
def get_all_profiles(db: Session = Depends(get_db)):
    services = ["SSH Honeypot", "Telnet Honeypot", "HTTP Honeypot", "IoT Device Honeypot", "Fake Database Honeypot"]
    profiles = []
    for svc in services:
        prof = adaptive_engine.get_profile(db, svc)
        profiles.append(prof)
    return profiles

@router.put("/profiles/{service_name}")
def update_profile(service_name: str, req: DeceptionProfileUpdate, db: Session = Depends(get_db)):
    prof = db.query(DeceptionProfile).filter_by(service_name=service_name).first()
    if not prof:
        raise HTTPException(status_code=404, detail="Service deception profile not found")

    if req.profile_level not in ["Basic", "Intermediate", "Advanced"]:
        raise HTTPException(status_code=400, detail="Profile level must be Basic, Intermediate, or Advanced")

    prof.profile_level = req.profile_level
    if req.delay_ms is not None:
        prof.delay_ms = req.delay_ms
    if req.fake_tokens_enabled is not None:
        prof.fake_tokens_enabled = req.fake_tokens_enabled

    # Sync with HoneypotService table
    svc = db.query(HoneypotService).filter_by(name=service_name).first()
    if svc:
        svc.deception_profile = req.profile_level

    db.commit()
    db.refresh(prof)
    return prof.to_dict()

@router.get("/presets")
def get_presets():
    return DEFAULT_PROFILES
