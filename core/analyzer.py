# -*- coding: utf-8 -*-
"""
analyzer.py — ищет уязвимости в ответах сервера.

Сравнивает каждый "мутантный" ответ с базовым (нормальным) ответом
на тот же эндпоинт. Если что-то подозрительное — создаёт Finding.

Важность (severity):
  HIGH   — сильный признак реальной уязвимости
  MEDIUM — возможно проблема, лучше проверить руками
  LOW    — слабый сигнал / просто информация
"""

import re
from dataclasses import dataclass, field
from typing import Optional

from core.runner import Response
from payloads import ERROR_SIGNATURES


@dataclass
class Finding:
    """Найденная уязвимость или подозрительное место."""
    severity: str          # HIGH / MEDIUM / LOW
    vuln_type: str         # тип: "sqli", "idor", "stack_trace" и т.д.
    title: str
    description: str
    endpoint_method: str
    endpoint_url: str
    param_name: str
    payload: str
    payload_label: str
    status_code: int
    response_snippet: str  # первые 300 символов ответа
    elapsed_ms: float
    evidence: list[str] = field(default_factory=list)  # что конкретно совпало


# --- Регулярки для поиска стектрейсов разных языков ---

_STACK_TRACE_PATTERNS = [
    re.compile(r"at [\w.$]+\([\w.]+:\d+\)"),          # Java
    re.compile(r'File ".*", line \d+', re.I),           # Python
    re.compile(r"#\d+ .+ called at "),                  # PHP
    re.compile(r"in /.+\.php on line \d+", re.I),       # PHP
    re.compile(r"^\s+at .+ \(.+:\d+:\d+\)", re.M),     # Node.js
]

# Признаки SQL-ошибки в ответе
_SQLI_CONFIRM = re.compile(
    r"(sql syntax|mysql_fetch|unclosed quotation|unterminated quoted|"
    r"ora-\d{5}|pg_query|sqlite3\.operationalerror|"
    r"you have an error in your sql|"
    r"warning.*mysql|supplied argument is not a valid mysql)",
    re.I,
)

# Если в ответе появилось "49" — значит {{7*7}} вычислилось (SSTI)
_SSTI_CONFIRM = re.compile(r"\b49\b")


def _snippet(body: str, max_len: int = 300) -> str:
    """Короткий кусок ответа в одну строку (для красивого вывода)."""
    return body[:max_len].replace("\n", " ").replace("\r", "")


def _find_error_sigs(body: str) -> list[str]:
    """Ищет в ответе известные слова-признаки ошибок."""
    lower = body.lower()
    return [sig for sig in ERROR_SIGNATURES if sig in lower]


def _has_stack_trace(body: str) -> bool:
    """Проверяет, есть ли в ответе стектрейс."""
    return any(p.search(body) for p in _STACK_TRACE_PATTERNS)


def analyze(responses: list[Response]) -> list[Finding]:
    """
    Главная функция: берёт все ответы и возвращает список уязвимостей.

    Сначала отделяет базовые ответы от мутантных (чтобы было с чем
    сравнивать), потом для каждого мутантного ответа вызывает _check.
    """
    # Базовые ответы — по одному на каждый эндпоинт
    baselines: dict[tuple[str, str], Response] = {}
    fuzz: list[Response] = []

    for r in responses:
        key = (r.case.method, r.case.endpoint.url)
        if r.case.category == "baseline":
            baselines[key] = r
        else:
            fuzz.append(r)

    findings: list[Finding] = []

    # Проверяем каждый мутантный ответ
    for r in fuzz:
        key = (r.case.method, r.case.endpoint.url)
        baseline = baselines.get(key)
        f = _check(r, baseline)
        findings.extend(f)

    # Убираем дубли (один и тот же тип на одном URL/параметре/payload'е)
    seen = set()
    unique: list[Finding] = []
    for f in findings:
        sig = (f.vuln_type, f.endpoint_url, f.param_name, f.payload_label)
        if sig not in seen:
            seen.add(sig)
            unique.append(f)

    # Сортируем: сначала HIGH, потом MEDIUM, потом LOW
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    unique.sort(key=lambda f: order.get(f.severity, 3))
    return unique


def _check(r: Response, baseline: Optional[Response]) -> list[Finding]:
    """
    Проверяет один ответ и возвращает список найденных проблем.
    Здесь все правила поиска уязвимостей.
    """
    findings: list[Finding] = []
    body = r.body.lower()
    case = r.case

    def make(severity, vuln_type, title, desc, evidence=None):
        """Короткая функция, чтобы не писать много раз одно и то же."""
        findings.append(Finding(
            severity=severity,
            vuln_type=vuln_type,
            title=title,
            description=desc,
            endpoint_method=case.method,
            endpoint_url=r.case.url,
            param_name=case.param_name,
            payload=case.payload,
            payload_label=case.payload_label,
            status_code=r.status_code,
            response_snippet=_snippet(r.body),
            elapsed_ms=r.elapsed_ms,
            evidence=evidence or [],
        ))

    # Сетевые ошибки (сервер не ответил) — пропускаем
    if r.error and r.status_code == 0:
        return findings

    # --- HTTP 500 — сервер упал на нашем payload'е ---
    if r.status_code == 500:
        sigs = _find_error_sigs(r.body)
        make("HIGH", "server_error_500",
             "HTTP 500 от payload'а",
             f"Сервер вернул 500, когда параметр '{case.param_name}' "
             f"был равен payload'у '{case.payload_label}'. "
             f"Возможно, там необработанная ошибка или инъекция.",
             evidence=sigs)

    # --- SQL-инъекция (по ошибке БД в ответе) ---
    if case.category == "sqli":
        if _SQLI_CONFIRM.search(r.body):
            sigs = _SQLI_CONFIRM.findall(r.body)
            make("HIGH", "sqli",
                 "SQL-инъекция — в ответе есть ошибка базы данных",
                 f"В ответе есть SQL-ошибка, когда параметр "
                 f"'{case.param_name}' равен payload'у "
                 f"'{case.payload[:60]}'. Совпадения: {sigs}",
                 evidence=[str(s) for s in sigs])

    # --- Стектрейс / пути на сервере ---
    if _has_stack_trace(r.body):
        make("MEDIUM", "stack_trace",
             "Утечка стектрейса / внутренних путей",
             f"В ответе есть стектрейс или путь к файлу на сервере. "
             f"Сработало на '{case.payload_label}' в параметре "
             f"'{case.param_name}'.")

    # --- Утечка ошибок фреймворка / базы ---
    error_sigs = _find_error_sigs(r.body)
    if error_sigs and r.status_code not in (400, 404, 422):
        make("LOW", "error_disclosure",
             "В ответе есть сообщение об ошибке фреймворка/БД",
             f"В теле ответа нашлись подозрительные слова: {error_sigs}. "
             f"Параметр '{case.param_name}', payload '{case.payload_label}'.",
             evidence=error_sigs)

    # --- SSTI: {{7*7}} вычислилось в 49 ---
    if case.payload_label in ("ssti_jinja", "ssti_el", "ssti_probe"):
        if _SSTI_CONFIRM.search(r.body):
            make("HIGH", "ssti",
                 "SSTI — серверная инъекция шаблонов",
                 f"Payload '{{{{7*7}}}}' вычислился в '49' в ответе "
                 f"для параметра '{case.param_name}'. "
                 f"Скорее всего, SSTI можно эксплуатировать.")

    # --- Path Traversal: прочитали системный файл ---
    if case.category == "path_traversal":
        if any(sig in body for sig in
               ("root:x:0:0", "[fonts]", "[extensions]", "/bin/bash")):
            make("HIGH", "path_traversal",
                 "Path Traversal — сервер отдал системный файл",
                 f"В ответе видно содержимое системного файла "
                 f"(/etc/passwd или win.ini), когда параметр "
                 f"'{case.param_name}' равен '{case.payload[:60]}'.")

    # --- IDOR: другой ID дал другой результат ---
    if case.category == "idor" and baseline:
        b_code = baseline.status_code
        r_code = r.status_code
        # Базовый запрос получил 401/403, а с другим ID — 200 (явный IDOR)
        if b_code in (401, 403) and r_code == 200:
            make("HIGH", "idor",
                 "Возможный IDOR — получили 200 там, где у базового нет доступа",
                 f"Базовый запрос вернул {b_code} для параметра "
                 f"'{case.param_name}', а с ID '{case.payload}' — 200 OK.")
        # Оба 200, но размер ответа сильно отличается (может быть чужая запись)
        elif b_code == 200 and r_code == 200:
            if abs(len(r.body) - len(baseline.body)) > 200:
                make("LOW", "idor",
                     "Возможный IDOR — размер ответа отличается для разных ID",
                     f"Размер ответа изменился на "
                     f"{len(r.body) - len(baseline.body)} байт, "
                     f"когда '{case.param_name}' = '{case.payload}'. "
                     f"Возможно, доступ к чужим данным.")

    # --- Обход авторизации ---
    if case.category == "auth_bypass" and baseline:
        if baseline.status_code in (401, 403) and r.status_code == 200:
            make("HIGH", "auth_bypass",
                 "Обход авторизации — получили 200 без нормального токена",
                 f"Базовый запрос с корректной авторизацией вернул "
                 f"{baseline.status_code}. Запрос без авторизации "
                 f"вернул 200 OK. Заголовки: {case.payload}")
        elif baseline.status_code == 200 and r.status_code == 200:
            # Оба 200 — тут сложно сказать, пропускаем
            pass

    # --- На защищённом эндпоинте вдруг 200 на payload ---
    if (case.endpoint.auth_required
            and r.status_code == 200
            and case.category not in ("baseline", "auth_bypass")):
        if baseline and baseline.status_code in (401, 403):
            make("MEDIUM", "auth_bypass",
                 "Payload мог обойти авторизацию",
                 f"Защищённый эндпоинт вернул 200 на payload "
                 f"'{case.payload_label}' в параметре '{case.param_name}'.")

    # --- Слепая SQL-инъекция по времени (SLEEP) ---
    if case.payload_label == "sqli_time_blind":
        if baseline and r.elapsed_ms > baseline.elapsed_ms + 2500:
            make("HIGH", "sqli_time_blind",
                 "Слепая SQL-инъекция — сервер очень долго отвечал",
                 f"Payload SLEEP(3) в параметре '{case.param_name}' "
                 f"замедлил ответ до {r.elapsed_ms:.0f} мс "
                 f"(базовый: {baseline.elapsed_ms:.0f} мс). "
                 f"Возможно, слепая SQL-инъекция.")

    # --- Необычный статус-код по сравнению с базовым ---
    if baseline and r.status_code not in (0, 400, 404, 405, 413, 422, 429):
        if r.status_code != baseline.status_code:
            make("LOW", "status_anomaly",
                 f"Статус-код изменился: {baseline.status_code} -> {r.status_code}",
                 f"Payload '{case.payload_label}' в параметре "
                 f"'{case.param_name}' поменял статус ответа "
                 f"с {baseline.status_code} на {r.status_code}.")

    return findings
