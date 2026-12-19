from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.api.auth import get_current_user
from app.models.threats import Threat
from app.models.captures import Capture
from app.schemas.threat import ThreatOut

router = APIRouter()

@router.get("/threats", response_model=list[ThreatOut])
def list_threats(
    threat_type: str | None = Query(None, description="bruteforce/ddos/blacklist"),
    severity: str | None = Query(None, description="low/medium/high"),
    capture_id: int | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):

    # берём только угрозы из загрузок этого пользователя
    q = (db.query(Threat)
           .join(Capture, Threat.capture_id == Capture.id)
           .filter(Capture.user_id == user.id))
    if threat_type:
        q = q.filter(Threat.threat_type == threat_type)
    if severity:
        q = q.filter(Threat.severity == severity)
    if capture_id:
        q = q.filter(Threat.capture_id == capture_id)
    return q.order_by(Threat.detected_at.desc()).all()


@router.patch("/threats/{threat_id}/resolve")
def resolve_threat(threat_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    threat = db.query(Threat).get(threat_id)
    if not threat:
        return {"error": "not found"}
    threat.is_resolved = True
    db.commit()
    return {"id": threat_id, "is_resolved": True}
