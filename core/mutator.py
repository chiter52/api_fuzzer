# -*- coding: utf-8 -*-
"""
mutator.py — мутирует параметры эндпоинта и делает из них список запросов.

Каждый FuzzCase — это один конкретный запрос: эндпоинт + значения всех
параметров (нормальные или с подставленным payload'ом).
"""

import copy
import re
from dataclasses import dataclass
from typing import Any, Optional

from core.parser import Endpoint, Parameter, schema_to_example
from payloads import ALL_PAYLOADS, IDOR_IDS, AUTH_BYPASS_HEADERS


@dataclass
class FuzzCase:
    """Один вариант запроса, который мы отправим на сервер."""
    endpoint: Endpoint
    method: str
    url: str                       # URL с подставленными path-параметрами
    query_params: dict[str, Any]
    headers: dict[str, str]
    body: Optional[Any]
    payload: str                   # какое "плохое" значение подставили
    payload_label: str             # короткое имя payload'а (для отчёта)
    param_name: str                # какой параметр мутировали
    category: str                  # категория: sqli / xss / idor / auth_bypass ...


# Регулярка ловит имена параметров, похожие на ID
# (id, user_id, account_id, order_id, uuid и т.д.)
_ID_PATTERN = re.compile(
    r"\b(id|user_?id|account_?id|order_?id|item_?id|uuid|pk)\b", re.I
)


def _looks_like_id(name: str) -> bool:
    """Проверяет, похоже ли имя параметра на идентификатор (для IDOR)."""
    return bool(_ID_PATTERN.search(name))


def _baseline_value(param: Parameter) -> Any:
    """Подбирает нормальное значение параметра (без payload'а)."""
    if param.example is not None:
        return param.example
    t = param.schema_type
    if t == "integer":
        return 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return "true"
    return "test"


def generate(
    endpoint: Endpoint,
    base_headers: dict[str, str],
    categories: list[str] = None,
    include_idor: bool = True,
    include_auth_bypass: bool = True,
) -> list[FuzzCase]:
    """
    Делает список всех запросов для одного эндпоинта:
      * нормальный (базовый) запрос
      * по запросу на каждый payload × каждый параметр
      * IDOR-запросы (если включено)
      * запросы для проверки обхода авторизации (если включено)
    """
    if categories is None:
        categories = list(ALL_PAYLOADS.keys())

    cases: list[FuzzCase] = []

    # --- Нормальные значения параметров ---
    baseline_query: dict[str, Any] = {}
    baseline_body: Optional[dict] = None

    for p in endpoint.parameters:
        if p.location == "query":
            baseline_query[p.name] = _baseline_value(p)

    if endpoint.body_schema:
        baseline_body = schema_to_example(endpoint.body_schema)

    # Ищем path-параметры по {имя} в URL
    path_params = re.findall(r"\{(\w+)\}", endpoint.path)

    def resolve_url(path_values: dict[str, Any]) -> str:
        """Подставляет значения в URL вместо {фигурных_скобок}."""
        url = endpoint.url
        for k, v in path_values.items():
            url = url.replace("{" + k + "}", str(v))
        # Если что-то осталось незаполненным — ставим туда "1"
        url = re.sub(r"\{[^}]+\}", "1", url)
        return url

    baseline_path_vals = {k: 1 for k in path_params}
    baseline_url = resolve_url(baseline_path_vals)

    # --- 1) Базовый (нормальный) запрос — всегда первый ---
    cases.append(FuzzCase(
        endpoint=endpoint,
        method=endpoint.method,
        url=baseline_url,
        query_params=dict(baseline_query),
        headers=dict(base_headers),
        body=copy.deepcopy(baseline_body),
        payload="<baseline>",
        payload_label="baseline",
        param_name="<all>",
        category="baseline",
    ))

    # --- 2) Мутируем параметры: для каждого payload × каждого параметра ---
    # Собираем общий список параметров (query + path + поля тела)
    all_params: list[tuple[str, str]] = []  # (имя, место)
    for p in endpoint.parameters:
        all_params.append((p.name, p.location))
    for pp in path_params:
        if pp not in [x[0] for x in all_params]:
            all_params.append((pp, "path"))
    if baseline_body:
        for k in baseline_body:
            all_params.append((k, "body"))

    for cat in categories:
        for payload, label in ALL_PAYLOADS[cat]:
            for param_name, location in all_params:
                q = dict(baseline_query)
                body = copy.deepcopy(baseline_body)
                path_vals = dict(baseline_path_vals)

                # Подставляем payload в нужное место
                if location == "query":
                    q[param_name] = payload
                elif location == "path":
                    path_vals[param_name] = payload
                elif location == "body" and body is not None:
                    body[param_name] = payload

                cases.append(FuzzCase(
                    endpoint=endpoint,
                    method=endpoint.method,
                    url=resolve_url(path_vals),
                    query_params=q,
                    headers=dict(base_headers),
                    body=body,
                    payload=payload,
                    payload_label=label,
                    param_name=param_name,
                    category=cat,
                ))

    # --- 3) IDOR: подставляем разные ID вместо нормального ---
    if include_idor:
        # ID в path-параметрах
        id_path_params = [p for p in path_params if _looks_like_id(p)]
        # ID в query-параметрах
        id_query_params = [
            (p.name, p.location) for p in endpoint.parameters
            if _looks_like_id(p.name)
        ]

        for target_param in id_path_params:
            for id_val in IDOR_IDS:
                path_vals = {**baseline_path_vals, target_param: id_val}
                cases.append(FuzzCase(
                    endpoint=endpoint,
                    method=endpoint.method,
                    url=resolve_url(path_vals),
                    query_params=dict(baseline_query),
                    headers=dict(base_headers),
                    body=copy.deepcopy(baseline_body),
                    payload=str(id_val),
                    payload_label=f"idor_{id_val}",
                    param_name=target_param,
                    category="idor",
                ))

        for param_name, location in id_query_params:
            for id_val in IDOR_IDS:
                q = {**baseline_query, param_name: id_val}
                cases.append(FuzzCase(
                    endpoint=endpoint,
                    method=endpoint.method,
                    url=baseline_url,
                    query_params=q,
                    headers=dict(base_headers),
                    body=copy.deepcopy(baseline_body),
                    payload=str(id_val),
                    payload_label=f"idor_{id_val}",
                    param_name=param_name,
                    category="idor",
                ))

    # --- 4) Обход авторизации: меняем заголовки ---
    if include_auth_bypass:
        for bypass_headers in AUTH_BYPASS_HEADERS:
            # Берём базовые заголовки, но убираем Authorization и Cookie
            merged = {k: v for k, v in base_headers.items()
                      if k.lower() not in ("authorization", "cookie")}
            merged.update(bypass_headers)
            cases.append(FuzzCase(
                endpoint=endpoint,
                method=endpoint.method,
                url=baseline_url,
                query_params=dict(baseline_query),
                headers=merged,
                body=copy.deepcopy(baseline_body),
                payload=str(bypass_headers),
                payload_label="auth_bypass_headers",
                param_name="<headers>",
                category="auth_bypass",
            ))

    return cases
