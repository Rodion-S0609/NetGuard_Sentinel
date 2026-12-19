from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.context import CryptContext
from app.config import settings

# контекст для хеширования паролей (алгоритм bcrypt)
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
ALGORITHM = "HS256"   # алгоритм подписи JWT

def hash_password(password: str) -> str:
    """Превращает пароль в хеш для хранения в БД."""
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    """Сравнивает введённый пароль с хешем из БД."""
    return pwd_context.verify(plain, hashed)

def create_access_token(user_id: int) -> str:
    """Создаёт JWT-токен для пользователя."""
    expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user_id),   # 'sub' (subject) — кому принадлежит токен
        "exp": expire,         # 'exp' — когда истекает
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)

def decode_token(token: str) -> int | None:
    """
    Проверяет токен и достаёт id пользователя.
    :return: user_id или None, если токен плохой/просрочен
    """
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
        return int(payload.get("sub"))
    except (JWTError, ValueError, TypeError):
        return None