"""Тесты для проверки роутов и валидации"""

from fastapi.testclient import TestClient
import main

client = TestClient(main.app)

def test_health_check() -> None:
    """Тест эндпоинта /health."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": "1.0.0"
    }

def test_get_info(monkeypatch) -> None:
    """Тест получения информации о среде через /info"""
    monkeypatch.setenv("BUILD_SHA", "test123")

    response = client.get("/info")

    assert response.status_code == 200

    data = response.json()

    assert "user" in data
    assert "os" in data
    assert "python_version" in data

    assert data["build_sha"] == "test123"
    assert isinstance(data["non_root"], bool)
    assert isinstance(data["protections"], list)
    assert len(data["protections"]) > 0

def test_create_and_get_items() -> None:
    """Позитивный тест создания и получения списка элементов (201 и 200)"""
    payload = {"name": "Security Scanner", "price": 1500.0}
    post_response = client.post("/CREATE_items", json=payload)
    assert post_response.status_code == 201
    assert post_response.json() == payload

    get_response = client.get("/GET_items")
    assert get_response.status_code == 200
    assert payload in get_response.json()

def test_create_item_validation_error() -> None:
    """Негативный тест валидации: отрицательная цена должна вернуть 422"""
    bad_payload = {"name": "Broken Item", "price": -10.0}
    response = client.post("/CREATE_items", json=bad_payload)
    assert response.status_code == 422

def test_non_root_status(monkeypatch) -> None:
    """Проверка определения непривилегированного пользователя"""
    monkeypatch.setattr(main.os, "geteuid", lambda: 1, raising=False)
    passport = main.get_security_passport()

    assert passport["non_root"] is True

def test_security_status(monkeypatch) -> None:
    """Проверка паспорта безопасности контейнера"""
    monkeypatch.setenv("BUILD_SHA", "smoke-test-sha")
    response = client.get("/security-status")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "ok"
    assert data["build_sha"] == "smoke-test-sha"
    assert isinstance(data["non_root"], bool)
    assert isinstance(data["protections"], list)
    assert len(data["protections"]) > 0
