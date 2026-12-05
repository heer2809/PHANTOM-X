from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import HoneypotService
from app.schemas import HoneypotControlReq
from app.honeypots.manager import honeypot_manager

router = APIRouter(prefix="/api/honeypots", tags=["Honeypots"])

@router.get("")
def list_honeypots(db: Session = Depends(get_db)):
    services = db.query(HoneypotService).all()
    # Sync with in-memory actual running state
    result = []
    for s in services:
        status_info = honeypot_manager.get_service_status(s.name)
        if status_info:
            actual_status = "running" if status_info["running"] else "stopped"
            if s.status != actual_status:
                s.status = actual_status
                db.commit()
        result.append(s.to_dict())
    return result

@router.post("/{name}/control")
def control_honeypot(name: str, req: HoneypotControlReq, db: Session = Depends(get_db)):
    svc = db.query(HoneypotService).filter_by(name=name).first()
    if not svc:
        raise HTTPException(status_code=404, detail=f"Honeypot '{name}' not found")

    action = req.action.lower()
    if action == "start":
        success = honeypot_manager.start_service(name)
    elif action == "stop":
        success = honeypot_manager.stop_service(name)
    elif action == "restart":
        success = honeypot_manager.restart_service(name)
    else:
        raise HTTPException(status_code=400, detail="Action must be start, stop, or restart")

    db.refresh(svc)
    return {
        "success": success,
        "service": svc.to_dict(),
        "action": action
    }

@router.post("/control-all")
def control_all_honeypots(req: HoneypotControlReq, db: Session = Depends(get_db)):
    action = req.action.lower()
    if action == "start":
        results = honeypot_manager.start_all()
    elif action == "stop":
        results = honeypot_manager.stop_all()
    else:
        raise HTTPException(status_code=400, detail="Action must be start or stop")

    services = db.query(HoneypotService).all()
    return {
        "results": results,
        "services": [s.to_dict() for s in services]
    }
