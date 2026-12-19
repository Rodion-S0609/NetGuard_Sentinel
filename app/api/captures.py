from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.captures import Capture
from app.models.users import User
from app.schemas.capture import CaptureOut

router = APIRouter()


@router.get("/captures", response_model=list[CaptureOut])
def list_captures(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[Capture]:
    """Список загрузок текущего пользователя (новые сверху)."""
    return (
        db.query(Capture)
        .filter(Capture.user_id == user.id)
        .order_by(Capture.uploaded_at.desc(), Capture.id.desc())
        .all()
    )
