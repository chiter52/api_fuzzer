# -*- coding: utf-8 -*-
"""
REST API Фаззер — главная программа.

Запуск:
    python fuzzer.py --help
"""

import argparse
import json
import sys
import time

from core.parser import load_spec
from core.mutator import generate
from core.runner import run
from core.analyzer import analyze
from core import reporter


def parse_args():
    """Разбираем аргументы командной строки."""
    p = argparse.ArgumentParser(
        prog="fuzzer",
        description="REST API Фаззер — ищет SQL-инъекции, XSS, IDOR "
                    "и проблемы с авторизацией в REST API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:

  # Запуск с OpenAPI-спекой
  python fuzzer.py --spec petstore.json --base-url https://api.example.com

  # Запуск с простым списком эндпоинтов
  python fuzzer.py --spec endpoints.json --base-url https://api.example.com

  # Только SQL-инъекции + сохранить отчёт
  python fuzzer.py --spec petstore.json --categories sqli --output report.json

  # Через прокси Burp Suite
  python fuzzer.py --spec petstore.json --proxy http://127.0.0.1:8080 --no-verify

  # С Bearer-токеном
  python fuzzer.py --spec petstore.json --auth "Bearer eyJ..."

  # Показывать каждый запрос
  python fuzzer.py --spec petstore.json --verbose
""",
    )

    p.add_argument("--spec", required=True,
                   help="Путь к файлу со спецификацией OpenAPI/Swagger "
                        "(JSON или YAML) или к простому JSON-списку эндпоинтов")
    p.add_argument("--base-url", default="",
                   help="Базовый URL, например https://api.example.com. "
                        "Если не указать, возьмётся из спеки.")
    p.add_argument("--auth", default="",
                   help="Значение заголовка Authorization, например 'Bearer token123'")
    p.add_argument("--headers", default="",
                   help="Доп. заголовки в виде JSON, "
                        "например '{\"X-Api-Key\": \"secret\"}'")
    p.add_argument("--categories", nargs="+",
                   choices=["sqli", "xss", "path_traversal", "generic"],
                   default=["sqli", "xss", "path_traversal", "generic"],
                   help="Какие категории payload'ов использовать "
                        "(по умолчанию все)")
    p.add_argument("--no-idor", action="store_true",
                   help="Не проверять IDOR")
    p.add_argument("--no-auth-bypass", action="store_true",
                   help="Не проверять обход авторизации")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="Таймаут на один запрос в секундах (по умолчанию 10)")
    p.add_argument("--delay", type=float, default=0.05,
                   help="Пауза между запросами в секундах (по умолчанию 0.05)")
    p.add_argument("--proxy", default=None,
                   help="URL HTTP-прокси (например http://127.0.0.1:8080 для Burp)")
    p.add_argument("--no-verify", action="store_true",
                   help="Не проверять TLS-сертификат сервера")
    p.add_argument("--output", default="",
                   help="Сохранить результат в этот JSON-файл")
    p.add_argument("--verbose", action="store_true",
                   help="Печатать каждый запрос")
    p.add_argument("--dry-run", action="store_true",
                   help="Только показать, какие запросы будут отправлены, "
                        "но реально их не отправлять")

    return p.parse_args()


def build_base_headers(args):
    """Собираем базовые заголовки (те, что будут во всех запросах)."""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "api-fuzzer/1.0",
    }

    # Добавляем авторизацию, если передали токен
    if args.auth:
        # Если юзер уже написал "Bearer ..." или "Basic ...", оставляем как есть
        if args.auth.lower().startswith("bearer ") or \
           args.auth.lower().startswith("basic "):
            headers["Authorization"] = args.auth
        else:
            # Иначе считаем, что это сам токен — оборачиваем в Bearer
            headers["Authorization"] = f"Bearer {args.auth}"

    # Добавляем доп. заголовки из --headers
    if args.headers:
        try:
            extra = json.loads(args.headers)
            headers.update(extra)
        except json.JSONDecodeError as e:
            print(f"[!] Параметр --headers не правильный JSON: {e}",
                  file=sys.stderr)
            sys.exit(1)

    return headers


def main():
    args = parse_args()

    # --- Шаг 1: читаем спеку ---
    print(f"\n[*] Читаю спеку: {args.spec}")
    try:
        endpoints = load_spec(args.spec, args.base_url)
    except (FileNotFoundError, ValueError) as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)

    if not endpoints:
        print("[!] В спеке не нашлось эндпоинтов.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Нашёл эндпоинтов: {len(endpoints)}")

    # --- Шаг 2: генерируем все варианты запросов ---
    base_headers = build_base_headers(args)
    all_cases = []
    for ep in endpoints:
        cases = generate(
            ep,
            base_headers=base_headers,
            categories=args.categories,
            include_idor=not args.no_idor,
            include_auth_bypass=not args.no_auth_bypass,
        )
        all_cases.extend(cases)

    # Определяем цель (для красивого вывода в начале)
    if args.base_url:
        target = args.base_url
    else:
        target = endpoints[0].url

    reporter.print_banner(target, len(endpoints), len(all_cases))

    # --- Шаг 3: режим dry-run (без запросов) ---
    if args.dry_run:
        print("[*] Режим dry-run — только показываю запросы:\n")
        for c in all_cases:
            print(f"  {c.method:6} {c.url}  "
                  f"[{c.category}/{c.payload_label}]  "
                  f"param={c.param_name}")
        print(f"\n  Всего: {len(all_cases)} запросов. "
              f"Не отправляю ничего (--dry-run).")
        return

    # --- Шаг 4: отправляем все запросы ---
    print("[*] Запускаю фаззинг...\n")
    t0 = time.perf_counter()
    responses = run(
        all_cases,
        timeout=args.timeout,
        delay=args.delay,
        verify_ssl=not args.no_verify,
        proxy=args.proxy,
        verbose=args.verbose,
        progress_cb=reporter.print_progress,
    )
    elapsed = time.perf_counter() - t0

    # --- Шаг 5: анализируем ответы ---
    findings = analyze(responses)

    # --- Шаг 6: выводим результат ---
    if findings:
        print(f"\n{'-' * 50}")
        print(f"  НАЙДЕННЫЕ УЯЗВИМОСТИ ({len(findings)})")
        print(f"{'-' * 50}")
        for f in findings:
            reporter.print_finding(f)

    reporter.print_summary(findings, responses, elapsed)

    # Сохраняем JSON-отчёт, если попросили
    if args.output:
        reporter.save_json(findings, responses, args.output, target, elapsed)

    # Код возврата: 1 если есть хотя бы одна ВЫСОКАЯ уязвимость, иначе 0
    highs = sum(1 for f in findings if f.severity == "HIGH")
    sys.exit(1 if highs else 0)


if __name__ == "__main__":
    main()
