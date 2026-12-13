"""ПРИЛОЖУХА"""

import getpass
import platform
import sys
from fastapi import FastAPI
from pydantic import BaseModel, Field


app = FastAPI(title="DevSecOps Demo Service", version="1.0.0")

ITEMS_DB: list[dict[str, str | float]] = []

class Item(BaseModel):
    """Модель входящего элемента"""
    name: str = Field(..., min_length=1, max_length=100)
    price: float = Field(..., gt=0)


@app.get("/health")
def health_check() -> dict[str, str]:
    """ПРоверка работоспособности"""
    return {"status": "ok",  "version": "1.0.0"}


@app.post("/CREATE_items", status_code=201)
def create_item(item: Item) -> dict[str, str | float]:
    """Создание нового элемента"""
    new_item: dict[str, str | float] = {"name": item.name, "price": item.price}
    ITEMS_DB.append(new_item)
    return new_item

@app.get("/info")
def get_info() -> dict[str, str]:
    """Информация о среде выполнения и пользователе"""
    return {
        "user": getpass.getuser(),
        "os": platform.platform(),
        "python_version": sys.version.split()[0],
    }

@app.get("/GET_items")
def get_items() -> list[dict[str, str | float]]:
    """Список элементов"""
    return ITEMS_DB
