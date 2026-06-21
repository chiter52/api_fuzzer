"""
Пример 2: API для задач (Todo List)
Фичи: query-параметры, фильтрация, статусы
"""

from fastapi import FastAPI, Query, HTTPException
from pydantic import BaseModel
from typing import Optional
from enum import Enum
import uvicorn

app = FastAPI(title="Todo API", version="1.0.0")


class Status(str, Enum):
    pending   = "pending"
    in_progress = "in_progress"
    done      = "done"


class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None
    status: Status = Status.pending
    priority: int = 1  # 1 (низкий) — 5 (высокий)


class Todo(TodoCreate):
    id: int


# --- "База данных" ---

todos_db: dict[int, Todo] = {
    1: Todo(id=1, title="Написать тесты",     status=Status.in_progress, priority=3),
    2: Todo(id=2, title="Сделать документацию", status=Status.pending,   priority=2),
    3: Todo(id=3, title="Задеплоить сервис",  status=Status.done,        priority=5),
}
next_id = 4


# --- Маршруты ---

@app.get("/todos", response_model=list[Todo])
def get_todos(
    status: Optional[Status] = Query(None, description="Фильтр по статусу"),
    min_priority: int = Query(1, ge=1, le=5, description="Минимальный приоритет"),
    limit: int = Query(10, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """Получить список задач с фильтрацией и пагинацией"""
    items = list(todos_db.values())
    if status:
        items = [t for t in items if t.status == status]
    items = [t for t in items if t.priority >= min_priority]
    return items[offset : offset + limit]


@app.get("/todos/{todo_id}", response_model=Todo)
def get_todo(todo_id: int):
    if todo_id not in todos_db:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return todos_db[todo_id]


@app.post("/todos", response_model=Todo, status_code=201)
def create_todo(data: TodoCreate):
    global next_id
    todo = Todo(id=next_id, **data.model_dump())
    todos_db[next_id] = todo
    next_id += 1
    return todo


@app.patch("/todos/{todo_id}/status", response_model=Todo)
def change_status(todo_id: int, status: Status):
    """Быстро поменять статус задачи"""
    if todo_id not in todos_db:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    todos_db[todo_id].status = status
    return todos_db[todo_id]


@app.delete("/todos/{todo_id}", status_code=204)
def delete_todo(todo_id: int):
    if todo_id not in todos_db:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    del todos_db[todo_id]


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8002)
