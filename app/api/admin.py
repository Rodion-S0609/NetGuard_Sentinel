from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.auth.auth import require_admin
from app.database import get_db
from app.models.users import User

router = APIRouter()


class UserAdminOut(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


@router.get("/admin/all-users", response_model=list[UserAdminOut])
def all_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[User]:
    return db.query(User).all()