from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database import get_db
from app.api.auth import get_current_user
from app.models.blocked_ips import BlockedIP
from app.core.blocking import block_ip, unblock_ip

router = APIRouter()

class BlockRequest(BaseModel):
    ip_address: str
    reason: str = "Заблокировано вручную"

@router.get("/blocked")
def list_blocked(db: Session = Depends(get_db), user=Depends(get_current_user)):
    """Список всех заблокированных IP."""
    return db.query(BlockedIP).order_by(BlockedIP.blocked_at.desc()).all()

@router.post("/blocked")
def create_block(req: BlockRequest, db: Session = Depends(get_db), user=Depends(get_current_user)):
    """Заблокировать IP вручную (кнопка на Dashboard)."""
    record = block_ip(db, ip=req.ip_address, reason=req.reason,
                      user_id=user.id, is_auto=False)
    if record is None:
        raise HTTPException(400, "IP уже заблокирован или пустой")
    return {"id": record.id, "ip_address": record.ip_address, "blocked": True}

@router.delete("/blocked/{block_id}")
def delete_block(block_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    """Разблокировать IP."""
    ok = unblock_ip(db, block_id)
    if not ok:
        raise HTTPException(404, "Запись не найдена")
    return {"id": block_id, "unblocked": True}
