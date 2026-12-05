from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import SimulationHistory
from app.schemas import SimulationTriggerReq
from app.simulation.lab import attack_lab

router = APIRouter(prefix="/api/simulation", tags=["Simulation"])

@router.post("/run")
def run_simulation(req: SimulationTriggerReq):
    res = attack_lab.run_simulation(
        scenario=req.scenario,
        intensity=req.intensity or "medium",
        source_ip=req.source_ip
    )
    if res.get("status") == "error":
        raise HTTPException(status_code=400, detail=res["message"])
    return res

@router.get("/history")
def get_simulation_history(limit: int = 20, db: Session = Depends(get_db)):
    history = db.query(SimulationHistory).order_by(SimulationHistory.timestamp.desc()).limit(limit).all()
    return [h.to_dict() for h in history]
