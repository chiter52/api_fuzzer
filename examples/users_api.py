"""
Пример 1: CRUD API для пользователей
Маршруты: GET, POST, PUT, DELETE
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
from typing import Optional
import uvicorn

app = FastAPI(title="Users API", version="1.0.0")

# --- Модели ---

class UserCreate(BaseModel):
    name: str
    email: str
    age: Optional[int] = None

class UserUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    age: Optional[int] = None

class User(BaseModel):
    id: int
    name: str
    email: str
    age: Optional[int] = None

# --- "База данных" (словарь в памяти) ---

users_db: dict[int, User] = {
    1: User(id=1, name="Alice", email="alice@example.com", age=30),
    2: User(id=2, name="Bob",   email="bob@example.com",   age=25),
}
next_id = 3

# --- Маршруты ---

@app.get("/users", response_model=list[User])
def get_all_users():
    """Получить список всех пользователей"""
    return list(users_db.values())


@app.get("/users/{user_id}", response_model=User)
def get_user(user_id: int):
    """Получить пользователя по ID"""
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return users_db[user_id]


@app.post("/users", response_model=User, status_code=201)
def create_user(data: UserCreate):
    """Создать нового пользователя"""
    global next_id
    user = User(id=next_id, **data.model_dump())
    users_db[next_id] = user
    next_id += 1
    return user


@app.put("/users/{user_id}", response_model=User)
def update_user(user_id: int, data: UserUpdate):
    """Обновить данные пользователя"""
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    user = users_db[user_id]
    updated = user.model_dump()
    updated.update({k: v for k, v in data.model_dump().items() if v is not None})
    users_db[user_id] = User(**updated)
    return users_db[user_id]


@app.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int):
    """Удалить пользователя"""
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    del users_db[user_id]


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8001)
