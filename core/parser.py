# -*- coding: utf-8 -*-
"""
parser.py — читает файл со спецификацией API и делает из него список эндпоинтов.

Понимает три формата:
  * OpenAPI 3.x (с ключом "openapi")
  * Swagger 2.x (с ключом "swagger")
  * Простой JSON-список эндпоинтов
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class Parameter:
    """Один параметр запроса (query, path, header или body)."""
    name: str
    location: str          # "query", "path", "header" или "body"
    required: bool = False
    schema_type: str = "string"
    example: Any = None


@dataclass
class Endpoint:
    """Один эндпоинт API."""
    method: str            # GET, POST и т.д.
    url: str               # полный URL (с базой)
    path: str              # путь как в спеке, например /users/{id}
    parameters: list[Parameter] = field(default_factory=list)
    body_schema: Optional[dict] = None
    auth_required: bool = False
    description: str = ""


def load_spec(source: str, base_url: str = "") -> list[Endpoint]:
    """
    Читает файл спеки и возвращает список эндпоинтов.

    Аргументы:
        source:   путь к файлу (JSON или YAML)
        base_url: если указать, заменит базовый URL из спеки
    """
    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"Файл спеки не найден: {source}")

    raw = path.read_text(encoding="utf-8")

    # Сначала пробуем распарсить как JSON, если не выйдет — как YAML
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        try:
            import yaml  # необязательная зависимость
            data = yaml.safe_load(raw)
        except ImportError:
            raise ValueError(
                "Для YAML-спеки нужен PyYAML: pip install pyyaml"
            )

    # Простой формат — это список
    if isinstance(data, list):
        return _parse_simple_list(data, base_url)

    # OpenAPI 3.x
    if "openapi" in data:
        return _parse_openapi3(data, base_url)

    # Swagger 2.x
    if "swagger" in data:
        return _parse_swagger2(data, base_url)

    raise ValueError(
        "Не понял формат спеки (нет ключа openapi/swagger и это не список)"
    )


def _parse_simple_list(data: list, base_url: str) -> list[Endpoint]:
    """Парсит простой формат: список словарей с ключами method/url/params."""
    endpoints = []
    for item in data:
        url = item.get("url", "")
        # Если url без http, добавляем базу
        if base_url and not url.startswith("http"):
            url = base_url.rstrip("/") + "/" + url.lstrip("/")

        # Собираем параметры
        params = []
        for p in item.get("params", []):
            params.append(Parameter(
                name=p["name"],
                location=p.get("in", "query"),
                required=p.get("required", False),
                example=p.get("example"),
            ))

        endpoints.append(Endpoint(
            method=item.get("method", "GET").upper(),
            url=url,
            path=item.get("url", ""),
            parameters=params,
            auth_required=item.get("auth", False),
            description=item.get("description", ""),
        ))
    return endpoints


def _parse_openapi3(data: dict, base_url: str) -> list[Endpoint]:
    """Парсит спеку OpenAPI 3.x."""
    # Базовый URL берём из секции servers, если не передан явно
    if not base_url:
        servers = data.get("servers", [{}])
        base_url = servers[0].get("url", "") if servers else ""

    # Если на верхнем уровне описана security — значит эндпоинт защищён
    global_security = bool(data.get("security"))

    endpoints = []
    for path, path_item in data.get("paths", {}).items():
        # Параметры могут быть заданы сразу для всего пути
        shared_params = _extract_params_oas3(path_item.get("parameters", []))

        for method in ["get", "post", "put", "patch", "delete", "head", "options"]:
            op = path_item.get(method)
            if op is None:
                continue

            params = shared_params + _extract_params_oas3(op.get("parameters", []))
            body_schema = _extract_body_oas3(op.get("requestBody"))
            auth = bool(op.get("security", global_security))

            full_url = base_url.rstrip("/") + path
            endpoints.append(Endpoint(
                method=method.upper(),
                url=full_url,
                path=path,
                parameters=params,
                body_schema=body_schema,
                auth_required=auth,
                description=op.get("summary", op.get("operationId", "")),
            ))
    return endpoints


def _extract_params_oas3(raw: list) -> list[Parameter]:
    """Достаёт параметры из одной секции OpenAPI 3.x."""
    params = []
    for p in raw:
        if "$ref" in p:
            continue  # ссылки на схемы пока пропускаем
        schema = p.get("schema", {})
        params.append(Parameter(
            name=p["name"],
            location=p.get("in", "query"),
            required=p.get("required", False),
            schema_type=schema.get("type", "string"),
            example=p.get("example", schema.get("example")),
        ))
    return params


def _extract_body_oas3(request_body: Optional[dict]) -> Optional[dict]:
    """Достаёт JSON-схему тела запроса из OpenAPI 3.x."""
    if not request_body:
        return None
    content = request_body.get("content", {})
    for ct in ["application/json", "application/x-www-form-urlencoded"]:
        if ct in content:
            return content[ct].get("schema")
    return None


def _parse_swagger2(data: dict, base_url: str) -> list[Endpoint]:
    """Парсит спеку Swagger 2.x."""
    if not base_url:
        host = data.get("host", "localhost")
        schemes = data.get("schemes", ["https"])
        base_path = data.get("basePath", "")
        base_url = f"{schemes[0]}://{host}{base_path}"

    global_security = bool(data.get("security"))
    endpoints = []

    for path, path_item in data.get("paths", {}).items():
        for method in ["get", "post", "put", "patch", "delete", "head"]:
            op = path_item.get(method)
            if op is None:
                continue

            # Параметры (кроме тела)
            params = []
            for p in op.get("parameters", []):
                if p.get("in") == "body":
                    continue
                params.append(Parameter(
                    name=p["name"],
                    location=p.get("in", "query"),
                    required=p.get("required", False),
                    schema_type=p.get("type", "string"),
                    example=p.get("default"),
                ))

            # Тело запроса в Swagger 2.x — это параметр с in: body
            body_params = [p for p in op.get("parameters", [])
                           if p.get("in") == "body"]
            body_schema = body_params[0].get("schema") if body_params else None

            auth = bool(op.get("security", global_security))
            full_url = base_url.rstrip("/") + path
            endpoints.append(Endpoint(
                method=method.upper(),
                url=full_url,
                path=path,
                parameters=params,
                body_schema=body_schema,
                auth_required=auth,
                description=op.get("summary", op.get("operationId", "")),
            ))

    return endpoints


def schema_to_example(schema: Optional[dict]) -> dict:
    """
    Делает из JSON-схемы простое тело запроса с примерами значений.
    Нужно, чтобы отправлять запросы с реальным телом, а не пустым.
    """
    if not schema:
        return {}
    # Если в схеме уже есть example — берём его
    if schema.get("example"):
        return schema["example"]

    result = {}
    for prop, prop_schema in schema.get("properties", {}).items():
        t = prop_schema.get("type", "string")
        ex = prop_schema.get("example")
        if ex is not None:
            result[prop] = ex
        elif t == "string":
            result[prop] = "test"
        elif t == "integer":
            result[prop] = 1
        elif t == "number":
            result[prop] = 1.0
        elif t == "boolean":
            result[prop] = True
        elif t == "array":
            result[prop] = []
        elif t == "object":
            result[prop] = {}
        else:
            result[prop] = "test"
    return result
