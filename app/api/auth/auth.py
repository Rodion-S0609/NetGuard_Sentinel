from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import User
from app.schemas.user import UserRegister, UserLogin, Token
from app.core.security import (
    hash_password, verify_password, create_access_token, decode_token,
)

router = APIRouter()

# Токен берётся из заголовка Authorization: Bearer <token>.
# tokenUrl указывает на form-эндпоинт, который использует кнопка Authorize в Swagger.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token")


def authenticate(db: Session, email: str, password: str) -> User:
    """Проверяет email и пароль, возвращает пользователя или бросает 401/403."""
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Неверный email или пароль")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Аккаунт заблокирован")
    return user


@router.post("/register", response_model=Token)
def register(data: UserRegister, db: Session = Depends(get_db)):
    """Регистрация нового пользователя (JSON)."""
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(400, "Пользователь с таким email уже существует")
    user = User(
        email=data.email,
        hashed_password=hash_password(data.password),
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return Token(access_token=create_access_token(user.id))


@router.post("/login", response_model=Token)
def login(data: UserLogin, db: Session = Depends(get_db)):
    """Логин через JSON: {"email": "...", "password": "..."}."""
    user = authenticate(db, data.email, data.password)
    return Token(access_token=create_access_token(user.id))


@router.post("/token", response_model=Token)
def login_form(
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """Логин через форму (для кнопки Authorize в Swagger). username = email."""
    user = authenticate(db, form.username, form.password)
    return Token(access_token=create_access_token(user.id))


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Достаёт пользователя по токену. Используется через Depends(get_current_user)."""
    user_id = decode_token(token)
    if user_id is None:
        raise HTTPException(401, "Недействительный или просроченный токен")
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "Пользователь не найден или заблокирован")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Пропускает только администраторов."""
    if user.role != "admin":
        raise HTTPException(403, "Требуются права администратора")
    return user


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    """Данные текущего пользователя."""
    return {"id": user.id, "email": user.email, "role": user.role}