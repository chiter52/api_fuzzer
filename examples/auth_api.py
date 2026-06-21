"""
Пример 3: Auth API — регистрация, логин, защищённые маршруты
Фичи: JWT-токены, Depends, Header-аутентификация
"""

from fastapi import FastAPI, HTTPException, Depends, Header
from pydantic import BaseModel
from typing import Optional
import hashlib, secrets, time
import uvicorn

app = FastAPI(title="Auth API", version="1.0.0")

# --- Простое хранилище ---

users_db: dict[str, dict] = {}       # email -> {password_hash, name}
tokens_db: dict[str, dict] = {}      # token -> {email, expires_at}


# --- Утилиты ---

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def create_token(email: str, ttl: int = 3600) -> str:
    token = secrets.token_hex(32)
    tokens_db[token] = {"email": email, "expires_at": time.time() + ttl}
    return token

def get_current_user(authorization: str = Header(...)) -> str:
    """Dependency: извлечь пользователя из заголовка Authorization: Bearer <token>"""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Неверный формат токена")
    token = authorization.removeprefix("Bearer ")
    entry = tokens_db.get(token)
    if not entry:
        raise HTTPException(status_code=401, detail="Токен не найден")
    if time.time() > entry["expires_at"]:
        del tokens_db[token]
        raise HTTPException(status_code=401, detail="Токен истёк")
    return entry["email"]


# --- Модели ---

class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 3600

class UserProfile(BaseModel):
    email: str
    name: str


# --- Маршруты ---

@app.post("/auth/register", status_code=201)
def register(data: RegisterRequest):
    """Зарегистрировать нового пользователя"""
    if data.email in users_db:
        raise HTTPException(status_code=409, detail="Email уже используется")
    if len(data.password) < 6:
        raise HTTPException(status_code=422, detail="Пароль слишком короткий (минимум 6 символов)")
    users_db[data.email] = {
        "name": data.name,
        "password_hash": hash_password(data.password),
    }
    return {"message": "Пользователь зарегистрирован"}


@app.post("/auth/login", response_model=TokenResponse)
def login(data: LoginRequest):
    """Войти и получить JWT-токен"""
    user = users_db.get(data.email)
    if not user or user["password_hash"] != hash_password(data.password):
        raise HTTPException(status_code=401, detail="Неверные учётные данные")
    token = create_token(data.email)
    return TokenResponse(access_token=token)


@app.get("/auth/me", response_model=UserProfile)
def get_me(email: str = Depends(get_current_user)):
    """Получить профиль текущего пользователя (требует токен)"""
    user = users_db[email]
    return UserProfile(email=email, name=user["name"])


@app.post("/auth/logout", status_code=204)
def logout(authorization: str = Header(...)):
    """Инвалидировать токен"""
    token = authorization.removeprefix("Bearer ")
    tokens_db.pop(token, None)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8003)
