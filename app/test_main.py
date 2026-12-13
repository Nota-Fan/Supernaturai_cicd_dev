"""Тесты для проверки роутов и валидации"""

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def test_health_check() -> None:
    """Тест эндпоинта /health."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "1.0.0"}

def test_get_info() -> None:
    """Тест получения информации о среде через /info."""
    response = client.get("/info")
    assert response.status_code == 200
    data = response.json()
    assert "user" in data
    assert "os" in data
    assert "python_version" in data

def test_create_and_get_items() -> None:
    """Позитивный тест создания и получения списка элементов (201 и 200)."""
    payload = {"name": "Security Scanner", "price": 1500.0}
    post_response = client.post("/CREATE_items", json=payload)
    assert post_response.status_code == 201
    assert post_response.json() == payload

    get_response = client.get("/GET_items")
    assert get_response.status_code == 200
    assert payload in get_response.json()

def test_create_item_validation_error() -> None:
    """Негативный тест валидации: отрицательная цена должна вернуть 422."""
    bad_payload = {"name": "Broken Item", "price": -10.0}
    response = client.post("/CREATE_items", json=bad_payload)
    assert response.status_code == 422
