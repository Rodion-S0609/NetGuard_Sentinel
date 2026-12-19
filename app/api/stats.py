from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.api.auth import get_current_user
from app.models.threats import Threat
from app.models.captures import Capture

router = APIRouter()

@router.get("/stats")
def get_stats(db: Session = Depends(get_db), user=Depends(get_current_user)):
    # все угрозы пользователя
    base = (db.query(Threat)
              .join(Capture, Threat.capture_id == Capture.id)
              .filter(Capture.user_id == user.id))
    total = base.count()
    high = base.filter(Threat.severity == "high").count()
    # разбивка по типам (для круговой диаграммы)
    by_type = dict(
        db.query(Threat.threat_type, func.count(Threat.id))
          .join(Capture, Threat.capture_id == Capture.id)
          .filter(Capture.user_id == user.id)
          .group_by(Threat.threat_type).all()
    )

    # общий цвет индикатора
    if high > 0:
        status = "red"
    elif total > 0:
        status = "yellow"
    else:
        status = "green"
    return {
        "status": status,
        "total_threats": total,
        "high_threats": high,
        "by_type": by_type,   # {"bruteforce": 5, "ddos": 2, "blacklist": 1}
    }
