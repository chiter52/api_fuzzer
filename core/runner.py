# -*- coding: utf-8 -*-
"""
runner.py — отправляет HTTP-запросы для каждого FuzzCase и собирает ответы.

Умеет:
  * повторять запрос при сетевой ошибке
  * делать паузу между запросами (чтобы не завалить сервер)
  * работать через прокси
  * не падать, если сервер ответил ошибкой или таймаутом
"""

import time
from dataclasses import dataclass
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from core.mutator import FuzzCase


@dataclass
class Response:
    """Один ответ сервера на наш запрос."""
    case: FuzzCase
    status_code: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    error: Optional[str] = None      # заполнится, если была сетевая ошибка
    timed_out: bool = False


def _make_session(verify_ssl: bool = True) -> requests.Session:
    """Создаёт requests.Session с настройками повторов."""
    session = requests.Session()
    # Эти коды заставят requests повторить запрос автоматически
    retry = Retry(
        total=2,
        backoff_factor=0.3,
        status_forcelist=[429, 502, 503, 504],
        allowed_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.verify = verify_ssl
    return session


def run(
    cases: list[FuzzCase],
    timeout: float = 10.0,
    delay: float = 0.05,
    verify_ssl: bool = True,
    proxy: Optional[str] = None,
    verbose: bool = False,
    progress_cb=None,
) -> list[Response]:
    """
    Отправляет все запросы из cases и возвращает список ответов.

    Аргументы:
        cases:       список запросов
        timeout:     таймаут на один запрос (секунды)
        delay:       пауза между запросами (секунды)
        verify_ssl:  проверять ли TLS-сертификат
        proxy:       URL прокси, например "http://127.0.0.1:8080"
        verbose:     печатать ли каждый запрос
        progress_cb: функция (done, total) для отображения прогресса
    """
    session = _make_session(verify_ssl)
    proxies = {"http": proxy, "https": proxy} if proxy else None
    results: list[Response] = []
    total = len(cases)

    for i, case in enumerate(cases):
        if progress_cb:
            progress_cb(i, total)

        # Собираем параметры запроса
        kwargs: dict = {
            "method":  case.method,
            "url":     case.url,
            "headers": case.headers,
            "params":  case.query_params if case.query_params else None,
            "timeout": timeout,
        }
        if proxies:
            kwargs["proxies"] = proxies

        # Добавляем тело для методов, у которых оно бывает
        if case.body is not None and case.method in ("POST", "PUT", "PATCH"):
            content_type = case.headers.get("Content-Type", "application/json")
            if "json" in content_type:
                kwargs["json"] = case.body
            else:
                kwargs["data"] = case.body

        if verbose:
            print(f"  [{case.method}] {case.url} "
                  f"| {case.category}/{case.payload_label} "
                  f"| param={case.param_name}")

        # Отправляем и сохраняем ответ.
        # Если что-то пошло не так — всё равно сохраняем ответ, но с ошибкой.
        try:
            t0 = time.perf_counter()
            resp = session.request(**kwargs)
            elapsed = (time.perf_counter() - t0) * 1000

            # Тело читаем как текст, очень длинные ответы обрезаем
            try:
                body = resp.text[:32_768]
            except Exception:
                body = ""

            results.append(Response(
                case=case,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=body,
                elapsed_ms=round(elapsed, 1),
            ))

        except requests.exceptions.Timeout:
            results.append(Response(
                case=case,
                status_code=0,
                headers={},
                body="",
                elapsed_ms=timeout * 1000,
                error="timeout",
                timed_out=True,
            ))

        except requests.exceptions.SSLError as e:
            results.append(Response(
                case=case,
                status_code=0,
                headers={},
                body="",
                elapsed_ms=0,
                error=f"ssl_error: {e}",
            ))

        except requests.exceptions.ConnectionError as e:
            results.append(Response(
                case=case,
                status_code=0,
                headers={},
                body="",
                elapsed_ms=0,
                error=f"connection_error: {e}",
            ))

        except Exception as e:
            results.append(Response(
                case=case,
                status_code=0,
                headers={},
                body="",
                elapsed_ms=0,
                error=f"unexpected: {e}",
            ))

        # Небольшая пауза, чтобы не делать DDoS
        if delay > 0:
            time.sleep(delay)

    if progress_cb:
        progress_cb(total, total)

    return results
