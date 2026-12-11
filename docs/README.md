# Secure CI/CD и автоматизация SBOM для импортозамещённой инфраструктуры

Прототип защищённого CI/CD-конвейера на базе **GitLab CI**, разработанный в рамках **Кейса № 3** для Python-микросервисов (FastAPI), разворачиваемых в Docker-контейнерах под отечественные ОС (**Astra Linux / Альт**; для локальной отладки стенда также поддерживаются стандартные Debian-совместимые образы).

Решение автоматизирует статический анализ, тестирование, генерацию перечня компонентов **SBOM (CycloneDX)**, сканирование уязвимостей (**Trivy**) и проверку политик безопасности (**Open Policy Agent**) до слияния кода в основную ветку.

---

## Архитектура решения

Инфраструктура развёрнута автономно на базе **GitLab CE + GitLab Runner** в единой Docker-сети без зависимости от зарубежных облачных раннеров и коммерческих лицензий. В репозитории включено правило **`Pipelines must succeed`** — кнопка **Merge** автоматически блокируется при провале любого этапа безопасности.

### Технологический стек

| Компонент | Инструмент | Назначение |
| :--- | :--- | :--- |
| **Микросервис** | Python 3.11, FastAPI, Uvicorn | Тестовый сервис с валидацией данных и проверкой среды выполнения |
| **Тестирование и линтинг** | `pytest`, `httpx`, `pylint` | Юнит-тесты API и проверка качества/чистоты кода |
| **Контейнеризация** | Docker (`python:3.11-slim`) | Изоляция приложения и запуск от непривилегированного пользователя `appuser` |
| **CI/CD** | GitLab CE + GitLab Runner | Оркестрация конвейера и блокировка небезопасных Merge Request |
| **SBOM** | Trivy (`CycloneDX JSON`) | Генерация перечня и дерева зависимостей образа в формате `sbom.cdx.json` |
| **Сканер уязвимостей** | Trivy (`aquasec/trivy`) | Поиск CVE в системных пакетах и зависимостях образа (`trivy-report.json`) |
| **Policy-as-Code** | Open Policy Agent (`policy.rego`) | Блокировка сборки при наличии CRITICAL/HIGH CVE, `USER root` и запрещённых лицензий (например, `GPL-3.0`) |

---

## Схема пайплайна Secure CI/CD

Пайплайн запускается автоматически при создании **Merge Request** (`$CI_PIPELINE_SOURCE == "merge_request_event"`) и состоит из 4 последовательных этапов:

```mermaid
flowchart LR
    A[Merge Request] --> B[1. test_and_lint<br/>pylint + pytest]
    B --> C[2. build_and_sbom<br/>Docker build + CycloneDX SBOM]
    C --> D[3. vuln_scan<br/>Trivy scan + image metadata]
    D --> E[4. policy_gate<br/>OPA eval policy.rego]
    E -->|0 deny| F[Merge разрешён<br/>Артефакты сохранены]
    E -->|deny > 0| G[Пайплайн упал<br/>Merge заблокирован]
```

Текстовая схема конвейера (для просмотра без поддержки Mermaid):

```text
[Merge Request]
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ 1. test_and_lint                                         │
│    • pylint (проверка качества и стиля кода)             │
│    • pytest (прогон юнит-тестов FastAPI)                 │
└──────┬───────────────────────────────────────────────────┘
       ▼
┌──────────────────────────────────────────────────────────┐
│ 2. build_and_sbom                                        │
│    • docker build (сборка образа с USER appuser)         │
│    • trivy image --format cyclonedx -> sbom.cdx.json     │
└──────┬───────────────────────────────────────────────────┘
       ▼
┌──────────────────────────────────────────────────────────┐
│ 3. vuln_scan                                             │
│    • trivy image --format json -> trivy-report.json      │
│    • docker inspect -> image-config.json (метаданные)    │
└──────┬───────────────────────────────────────────────────┘
       ▼
┌──────────────────────────────────────────────────────────┐
│ 4. policy_gate                                           │
│    • opa eval policy.rego (проверка CVE, root, лицензий) │
└──────┬──────────────────────────────┬────────────────────┘
       │ (список deny пуст)           │ (сработал deny)
       ▼                              ▼
[Merge разрешён]               [Пайплайн упал]
[Артефакты сохранены]          [Merge заблокирован]
```

### Описание этапов и артефактов

1. **`test_and_lint`** — запуск `pylint` и юнит-тестов `pytest` для проверки работоспособности и валидации эндпоинтов.
2. **`build_and_sbom`** — сборка Docker-образа и генерация `sbom.cdx.json` в формате **CycloneDX** непосредственно по собранному образу (`trivy image --format cyclonedx --output sbom.cdx.json ...`) с сохранением в артефакты GitLab.
3. **`vuln_scan`** — сканирование того же собранного образа через Trivy с выгрузкой JSON-отчёта (`trivy-report.json`) и сохранением метаданных конфигурации образа (`image-config.json` через `docker inspect`).
4. **`policy_gate`** — проверка объединённых входных данных (`trivy-report.json`, `sbom.cdx.json`, `image-config.json`) через **OPA** (`policies/policy.rego`). Пайплайн блокирует Merge, если список `deny` не пуст — срабатывает хотя бы одно правило:
   * обнаружены уязвимости уровня `CRITICAL` или `HIGH`;
   * контейнер запускается от `root` вместо непривилегированного пользователя (`USER appuser`);
   * в SBOM найдены запрещённые копилефтные лицензии (например, `GPL-3.0`).

---

## Ответы на ключевые архитектурные вопросы кейса

1. **Интеграция CycloneDX SBOM без критического замедления пайплайна:**
   Генерация SBOM выполняется сразу после сборки образа с помощью open-source инструмента Trivy (`trivy image --format cyclonedx`), который анализирует уже собранные слои и зависимости приложения без повторной установки пакетов и без обращения к внешним коммерческим серверам.
2. **Критичные политики OPA для среды Astra Linux:**
   В контуре отечественных ОС (Astra Linux / Альт) критично предотвращать повышение привилегий при побеге из контейнера и поставку уязвимых пакетов. Поэтому в `policies/policy.rego` заложены обязательная проверка принципа наименьших привилегий (`non-root user` по конфигурации образа), блокировка `CRITICAL`/`HIGH` CVE и контроль лицензионной чистоты компонентов (`CycloneDX`).
3. **Подготовка артефактов для аттестации по ФСТЭК:**
   Пайплайн автоматически формирует машиночитаемые артефакты (`sbom.cdx.json` и `trivy-report.json`) и сохраняет их в разделе **Job Artifacts** GitLab для каждого Merge Request. Это упрощает формирование доказательной базы для аудита и содействует выполнению требований Приказов ФСТЭК № 239, № 21 и стандартов безопасной разработки (ГОСТ Р 56939-2016 / актуальной редакции ГОСТ Р 56939-2024).

---

## Структура репозитория

```text
Supernaturai_cicd_dev/
├── app/
│   ├── main.py                 # FastAPI-сервис (/health, /info, /CREATE_items, /GET_items)
│   ├── test_main.py            # Юнит-тесты pytest (позитивные и негативные сценарии)
│   ├── requirements.txt        # Безопасные зависимости приложения
│   ├── requirements.bad.txt    # Зависимости с уязвимой библиотекой PyYAML==5.3 (для демо)
│   ├── Dockerfile              # Безопасный образ (USER appuser, non-root)
│   ├── Dockerfile.bad          # Небезопасный образ (USER root + PyYAML==5.3 для демо)
│   └── .dockerignore           # Исключение служебных файлов из контекста сборки
├── policies/
│   └── policy.rego             # Политики безопасности Open Policy Agent (OPA)
├── docs/
│   └── COMPLIANCE_FSTEC.md     # Отчёт о соответствии требованиям ФСТЭК и ГОСТ Р 56939
├── .gitlab-ci.yml              # Конфигурация пайплайна GitLab CI
└── README.md                   # Документация проекта и инструкция по запуску
```

### Эндпоинты микросервиса (`app/main.py`)
* `GET /health` — проверка состояния сервиса (`{"status": "ok", "version": "1.0.0"}`).
* `GET /info` — информация о среде выполнения (`user`, `os`, `python_version`). Позволяет убедиться, что сервис внутри контейнера работает от `appuser`, а не `root`.
* `POST /CREATE_items` — добавление элемента (`name`, `price > 0`, код ответа `201`). При отрицательной цене возвращает `422`.
* `GET /GET_items` — получение списка добавленных элементов.

---

## Пошаговая инструкция запуска локально

### Предварительные требования
* **Python 3.11+**
* **Docker**
* **Trivy**, **OPA CLI** и **`jq`** (для локального прогона проверок безопасности и формирования JSON-входа для OPA)

### Шаг 1. Клонирование репозитория и запуск приложения локально
Подставьте актуальный адрес вашего локального GitLab CE (например, `http://localhost:8080/root/secure-cicd.git` или зеркало репозитория):
```bash
git clone http://<GITLAB_HOST>/Supernaturai_cicd_dev.git
cd Supernaturai_cicd_dev

python3 -m venv .venv
source .venv/bin/activate        # Для Linux / macOS (Astra Linux)
# .venv\Scripts\activate         # Для Windows

pip install -r app/requirements.txt
uvicorn main:app --app-dir app --host 0.0.0.0 --port 8000
```
После запуска сервис доступен по адресу `http://localhost:8000`, интерактивная документация Swagger — `http://localhost:8000/docs`.

### Шаг 2. Запуск тестов и линтера
```bash
cd app
pytest -v
pylint main.py test_main.py
cd ..
```

### Шаг 3. Сборка и запуск безопасного Docker-контейнера (`non-root`)
```bash
docker build -t devsecops-demo:safe -f app/Dockerfile app/
docker run --rm -p 8000:8000 devsecops-demo:safe
```
Проверка в соседнем терминале, что процесс запущен не от `root`:
```bash
curl http://localhost:8000/info
# Ожидаемый ответ: {"user":"appuser","os":"Linux-...","python_version":"3.11..."}
```

### Шаг 4. Локальная генерация SBOM (CycloneDX), сканирование образа и выгрузка метаданных
Чтобы SBOM и отчёт об уязвимостях относились к одному и тому же поставляемому артефакту, оба файла формируются из собранного образа `devsecops-demo:safe`:
```bash
# 1. Генерация CycloneDX SBOM с деревом зависимостей образа
trivy image --format cyclonedx --output sbom.cdx.json devsecops-demo:safe

# 2. Сканирование образа на уязвимости
trivy image --format json --output trivy-report.json devsecops-demo:safe

# 3. Выгрузка метаданных конфигурации образа (для проверки USER != root)
docker inspect devsecops-demo:safe > image-config.json
```

### Шаг 5. Проверка политик безопасности через OPA
1. Проверка синтаксиса файла политик:
```bash
opa check policies/policy.rego
```
2. Объединение отчёта уязвимостей, SBOM и конфигурации образа в единый входной JSON и проверка отсутствия нарушений (`deny` должен вернуть пустой массив `[]`, иначе `jq -e` завершит команду с ненулевым кодом ошибки):
```bash
jq -s '{trivy: .[0], sbom: .[1], image: .[2][0]}' \
  trivy-report.json sbom.cdx.json image-config.json > opa-input.json

opa eval --format values -i opa-input.json -d policies/policy.rego "data.security.deny" | \
  jq -e '.[0] | length == 0'
```
*(Примечание: после слияния ветки `feat/opa` сверьте имя пакета в `policies/policy.rego` — если вместо `package security` используется другое имя, замените `data.security.deny` на актуальный путь.)*

### Шаг 6. Демонстрация блокировки «плохого» коммита
В репозитории подготовлены `app/Dockerfile.bad` (явный `USER root`) и `app/requirements.bad.txt` (уязвимая библиотека `PyYAML==5.3`).

**Локальная проверка срабатывания политик:**
```bash
# Сборка небезопасного образа
docker build -t devsecops-demo:bad -f app/Dockerfile.bad app/

# Генерация артефактов для плохого образа
trivy image --format cyclonedx --output sbom-bad.cdx.json devsecops-demo:bad
trivy image --format json --output trivy-report-bad.json devsecops-demo:bad
docker inspect devsecops-demo:bad > image-config-bad.json

# Объединение и запуск OPA (команда вернёт список нарушений и завершится с ошибкой)
jq -s '{trivy: .[0], sbom: .[1], image: .[2][0]}' \
  trivy-report-bad.json sbom-bad.cdx.json image-config-bad.json > opa-input-bad.json

opa eval --format values -i opa-input-bad.json -d policies/policy.rego "data.security.deny" | \
  jq -e '.[0] | length == 0'
```

**Демонстрация в GitLab CI:**
Чтобы воспроизвести блокировку Merge Request на стенде GitLab, достаточно в отдельной тестовой ветке заменить `app/Dockerfile` содержимым `app/Dockerfile.bad` (или указать `-f app/Dockerfile.bad` в шаге сборки `.gitlab-ci.yml`) и открыть Merge Request. Этап `policy_gate` зафиксирует наличие `CRITICAL`/`HIGH` уязвимости и запуск от `root`, пайплайн завершится со статусом **Failed**, а правило **`Pipelines must succeed`** заблокирует кнопку **Merge**.

---

## Соответствие требованиям ФСТЭК
Подробное сопоставление артефактов пайплайна (`sbom.cdx.json`, `trivy-report.json`, `policies/policy.rego`, non-root изоляция) с пунктами **Приказа ФСТЭК № 239**, **Приказа № 21** и **ГОСТ Р 56939-2016** (с учётом актуальной редакции ГОСТ Р 56939-2024) приведено в документе [`docs/COMPLIANCE_FSTEC.md`](docs/COMPLIANCE_FSTEC.md).