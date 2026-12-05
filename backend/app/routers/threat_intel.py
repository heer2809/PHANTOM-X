from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.threat_intel.intelligence import threat_intel

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])

@router.get("/summary")
def get_threat_intel_summary(db: Session = Depends(get_db)):
    return threat_intel.get_summary(db)
