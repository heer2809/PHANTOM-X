from typing import Optional, List
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import AttackEvent

router = APIRouter(prefix="/api/events", tags=["Events"])

@router.get("")
def list_events(
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    honeypot: Optional[str] = Query(None),
    source_ip: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(AttackEvent)

    if category and category != "All":
        query = query.filter(AttackEvent.category == category)
    if severity and severity != "All":
        query = query.filter(AttackEvent.severity == severity)
    if honeypot and honeypot != "All":
        query = query.filter(AttackEvent.service_name == honeypot)
    if source_ip:
        query = query.filter(AttackEvent.source_ip.contains(source_ip))

    total = query.count()
    events = query.order_by(AttackEvent.timestamp.desc()).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [e.to_dict() for e in events]
    }

@router.get("/{event_id}")
def get_event(event_id: int, db: Session = Depends(get_db)):
    event = db.query(AttackEvent).filter_by(id=event_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event.to_dict()

@router.delete("/clear")
def clear_all_events(db: Session = Depends(get_db)):
    deleted = db.query(AttackEvent).delete()
    db.commit()
    return {"message": f"Successfully cleared {deleted} events."}
