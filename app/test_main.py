"""Автотесты для проверки pytest в CI."""
from app.main import health_check

def test_health_check():
    """Проверяет ответ health_check."""
    assert health_check() == "ok"
