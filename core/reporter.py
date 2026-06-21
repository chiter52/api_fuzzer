# -*- coding: utf-8 -*-
"""
reporter.py — печатает результат в консоль и сохраняет JSON-отчёт.
"""

import json
import os
from datetime import datetime, timezone

from core.analyzer import Finding
from core.runner import Response


# --- Вывод в консоль ---

def print_banner(target: str, n_endpoints: int, n_cases: int) -> None:
    """Печатает шапку в начале работы."""
    print(f"""
========================================
          REST API Фаззер  v1.0
========================================

  Цель      : {target}
  Эндпоинты : {n_endpoints}
  Запросов  : {n_cases}
  Время     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
""")


def print_finding(f: Finding) -> None:
    """Печатает одну найденную уязвимость."""
    print(f"\n  [{f.severity}] {f.title}")
    print(f"  Тип       : {f.vuln_type}")
    print(f"  Эндпоинт  : {f.endpoint_method} {f.endpoint_url}")
    print(f"  Параметр  : {f.param_name}  ->  {repr(f.payload[:80])}")
    print(f"  Статус    : {f.status_code}   ({f.elapsed_ms:.0f} мс)")
    if f.evidence:
        print(f"  Признаки  : {f.evidence}")
    print(f"  Кусок     : {f.response_snippet[:120]!r}")


def print_summary(findings: list[Finding], responses: list[Response],
                  elapsed: float) -> None:
    """Печатает итоговый сводный блок."""
    errors = [r for r in responses if r.error]
    highs   = [f for f in findings if f.severity == "HIGH"]
    mediums = [f for f in findings if f.severity == "MEDIUM"]
    lows    = [f for f in findings if f.severity == "LOW"]

    print(f"""
==================  ИТОГ  ==================

  Запросов  : {len(responses)}
  Ошибок    : {len(errors)}
  Время     : {elapsed:.1f} с

  HIGH  : {len(highs)}
  MEDIUM: {len(mediums)}
  LOW   : {len(lows)}
""")

    if not findings:
        print("  Уязвимости не найдены.\n")


def print_progress(done: int, total: int) -> None:
    """Рисует полоску прогресса в одной строке."""
    pct = int(done / total * 40) if total else 0
    bar = "#" * pct + "-" * (40 - pct)
    print(f"\r  [{bar}] {done}/{total}", end="", flush=True)
    if done == total:
        print()


# --- Сохранение JSON-отчёта ---

def save_json(
    findings: list[Finding],
    responses: list[Response],
    output_path: str,
    target: str,
    elapsed: float,
) -> None:
    """Сохраняет результат в JSON-файл."""
    report = {
        "meta": {
            "tool": "REST API Фаззер v1.0",
            "target": target,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(elapsed, 2),
            "total_requests": len(responses),
            "total_findings": len(findings),
        },
        "statistics": {
            "HIGH":   sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW":    sum(1 for f in findings if f.severity == "LOW"),
        },
        "findings": [_finding_to_dict(f) for f in findings],
    }

    # Если в пути есть папки, их надо создать
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"\n  Отчёт сохранён -> {output_path}")


def _finding_to_dict(f: Finding) -> dict:
    """Превращает Finding в словарь для JSON."""
    return {
        "severity":         f.severity,
        "vuln_type":        f.vuln_type,
        "title":            f.title,
        "description":      f.description,
        "endpoint": {
            "method": f.endpoint_method,
            "url":    f.endpoint_url,
        },
        "param_name":       f.param_name,
        "payload":          f.payload,
        "payload_label":    f.payload_label,
        "status_code":      f.status_code,
        "elapsed_ms":       f.elapsed_ms,
        "evidence":         f.evidence,
        "response_snippet": f.response_snippet,
    }
