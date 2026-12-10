FROM python:3.11-slim

WORKDIR /app

# Устанавливаем уязвимые библиотеки
COPY requirements.bad.txt .
RUN pip install --no-cache-dir -r requirements.bad.txt

COPY . .

# Явный запуск от суперпользователя root (должен блокироваться политикой OPA)
USER root

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
