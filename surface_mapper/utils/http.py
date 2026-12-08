"""Shared HTTP helpers with a polite user-agent."""

from __future__ import annotations

import time

import requests

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


def make_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def get(session: requests.Session, url: str, *, timeout: float = 10.0, **kwargs) -> requests.Response:
    return session.get(url, timeout=timeout, **kwargs)


def sleep(seconds: float) -> None:
    if seconds and seconds > 0:
        time.sleep(seconds)
