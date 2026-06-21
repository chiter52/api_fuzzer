# REST API Фаззер

Это программа для автоматической проверки REST API на уязвимости.
Она читает описание API (OpenAPI/Swagger или обычный JSON-список),
подставляет в параметры разные "плохие" значения (payload'ы),
отправляет запросы и смотрит, что сервер отвечает.
В конце выдаёт список найденных проблем.

Я писал это как учебный проект, чтобы разобраться, как работают
SQL-инъекции, XSS, IDOR и обход авторизации.

## Что программа умеет искать

| Тип уязвимости      | Как находит |
|---------------------|-------------|
| SQL-инъекция        | Ищет ошибки базы данных в ответе сервера |
| Слепая SQL-инъекция | Отправляет SLEEP и смотрит, насколько долго отвечал сервер |
| XSS / SSTI          | Подставляет `<script>` и `{{7*7}}`, проверяет, отразилось ли в ответе |
| Path Traversal      | Пробует прочитать `/etc/passwd`, `win.ini` и т.п. |
| IDOR                | Меняет ID в запросе и сравнивает ответ с нормальным |
| Обход авторизации   | Убирает токен, подсовывает поддельные заголовки типа `X-Forwarded-For` |
| Утечка ошибок       | Ищет в ответе трейсбэки, пути на сервере, имена фреймворков |

## Установка

Нужен Python 3.10 или новее.

```bash
git clone https://github.com/chiter52/api-fuzzer
cd api-fuzzer
pip install -r requirements.txt
```

## Быстрый старт

Самый простой способ проверить, сколько запросов получится,
не отправляя их на самом деле (полезно, чтобы понять масштаб):

```bash
python fuzzer.py --spec example_endpoints.json --base-url http://localhost:8080 --dry-run
```

Запуск с OpenAPI-спекой:

```bash
python fuzzer.py --spec petstore.json --base-url https://petstore.example.com
```

С токеном авторизации:

```bash
python fuzzer.py --spec petstore.json --auth "Bearer eyJ..."
```

Только SQL-инъекции, плюс сохранить отчёт в файл:

```bash
python fuzzer.py --spec petstore.json --categories sqli --output reports/run1.json
```

Через Burp Suite (чтобы вручную смотреть трафик):

```bash
python fuzzer.py --spec petstore.json --proxy http://127.0.0.1:8080 --no-verify
```

Показывать каждый запрос в консоли:

```bash
python fuzzer.py --spec petstore.json --verbose
```

## Какие форматы входных данных понимает

### 1. OpenAPI 3.x / Swagger 2.x (JSON или YAML)

Обычный формат описания API. Программа сама вытащит адреса эндпоинтов,
параметры и схему тела запроса.

```bash
python fuzzer.py --spec openapi.yaml --base-url https://api.example.com
```

### 2. Простой JSON-список

Если OpenAPI-спеки нет, можно описать эндпоинты руками:

```json
[
  {
    "method": "GET",
    "url": "/users/{user_id}",
    "auth": true,
    "params": [
      { "name": "user_id", "in": "path", "required": true, "example": 42 }
    ]
  }
]
```

```bash
python fuzzer.py --spec endpoints.json --base-url https://api.example.com
```

## Пример вывода

```
========================================
          REST API Фаззер  v1.0
========================================

  Цель      : https://api.example.com
  Эндпоинты : 12
  Запросов  : 2847
  Время     : 2024-11-01 14:23:01

[*] Запускаю фаззинг...

  [========================================] 2847/2847

--------------------------------------------------
  НАЙДЕННЫЕ УЯЗВИМОСТИ (3)
--------------------------------------------------

  [ВЫСОКАЯ] SQL Injection — ошибка базы данных в ответе
  Тип       : sqli
  Эндпоинт  : GET https://api.example.com/users
  Параметр  : q  ->  "' OR '1'='1"
  Статус    : 500   (134 мс)

  [ВЫСОКАЯ] Слепая SQL-инъекция — сервер долго отвечал
  Тип       : sqli_time_blind
  Эндпоинт  : GET https://api.example.com/search
  Параметр  : q  ->  "1' AND SLEEP(3) --"
  Статус    : 200   (3284 мс)

  [СРЕДНЯЯ] Утечка стектрейса / внутренних путей
  Тип       : stack_trace
  Эндпоинт  : POST https://api.example.com/login
  Параметр  : username  ->  "A" * 1024
  Статус    : 500   (89 мс)

==================  ИТОГ  ==================

  Запросов  : 2847
  Ошибок    : 0
  Время     : 47.3 с

  ВЫСОКАЯ  : 2
  СРЕДНЯЯ  : 1
  НИЗКАЯ   : 0
```

## JSON-отчёт

Если запустить с параметром `--output report.json`, получится примерно такой файл:

```json
{
  "meta": {
    "tool": "REST API Фаззер v1.0",
    "target": "https://api.example.com",
    "generated_at": "2024-11-01T11:23:48+00:00",
    "total_requests": 2847,
    "total_findings": 3
  },
  "statistics": { "HIGH": 2, "MEDIUM": 1, "LOW": 0 },
  "findings": [
    {
      "severity": "HIGH",
      "vuln_type": "sqli",
      "title": "SQL Injection — ошибка базы данных в ответе",
      "endpoint": { "method": "GET", "url": "https://api.example.com/users" },
      "param_name": "q",
      "payload": "' OR '1'='1",
      "status_code": 500,
      "evidence": ["sql syntax", "mysql_fetch"]
    }
  ]
}
```

## Как устроен код

```
api-fuzzer/
|-- fuzzer.py              главная программа: читает аргументы и запускает всё
|-- core/                  ядро программы
|   |-- parser.py          читает спеку и делает список эндпоинтов
|   |-- mutator.py         мутирует параметры (подставляет payload'ы)
|   |-- runner.py          отправляет HTTP-запросы
|   |-- analyzer.py        ищет уязвимости в ответах
|   `-- reporter.py        печатает результат в консоль и сохраняет JSON
|-- payloads/
|   `-- __init__.py        наборы payload'ов (SQLi, XSS, path traversal и т.д.)
`-- examples/              примеры API на FastAPI для тренировки
```

## Что программа НЕ умеет

- Не работает с GraphQL и gRPC (только обычный REST/HTTP)
- Ссылки `$ref` в OpenAPI-спеке понимает не полностью
- В планах: лучше проверять XSS, режим пассивного сканирования

## Этика

Используйте эту программу только против API, которые ваши,
или на тестирование которых есть разрешение владельца.
