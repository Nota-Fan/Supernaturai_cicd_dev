FROM python:3.11-slim

# Устанавливаем переменные окружения для корректной работы Python в контейнере
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Создаём непривилегированного системного пользователя appuser
RUN groupadd -r appgroup && useradd -r -g appgroup appuser

# Копируем и устанавливаем зависимости
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Копируем код приложения и передаём права пользователю appuser
COPY . .
RUN chown -R appuser:appgroup /app

# Переключаемся на непривилегированного пользователя (требование безопасности)
USER appuser

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]