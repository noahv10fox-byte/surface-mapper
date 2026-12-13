"""Username checks on platforms that hide missing profiles."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

from ..utils.http import get, make_session

# Only platforms where a missing name gives a clear signal are listed. Sites
# that return the same page for every name are left out on purpose.
PLATFORMS: list[dict] = [
    {"name": "GitHub", "url": "https://github.com/{u}"},
    {"name": "GitLab", "url": "https://gitlab.com/{u}"},
    {"name": "Dev.to", "url": "https://dev.to/{u}"},
    {"name": "Keybase", "url": "https://keybase.io/{u}"},
    {"name": "HackerNews", "url": "https://news.ycombinator.com/user?id={u}"},
    {"name": "Steam", "url": "https://steamcommunity.com/id/{u}"},
    {"name": "Bitbucket", "url": "https://bitbucket.org/{u}/"},
    {"name": "Docker Hub", "url": "https://hub.docker.com/u/{u}"},
]

# Some sites answer 200 with a "not found" page.
_VOID_MARKERS = ("no such user", "could not be found", "page not found", "user not found")


def _check_one(platform: dict, username: str, timeout: float) -> dict:
    url = platform["url"].format(u=username)
    found = False
    try:
        r = get(make_session(), url, timeout=timeout, allow_redirects=True)
        if r.status_code == 200:
            body = (r.text or "").lower()
            found = not any(m in body for m in _VOID_MARKERS)
    except Exception:  # noqa: BLE001  # nosec
        pass
    return {"platform": platform["name"], "url": url, "found": found}


def check_username(
    username: str, platforms: Iterable[dict] | None = None, timeout: float = 8.0
) -> list[dict]:
    username = username.strip().lstrip("@")
    if not username:
        return []
    selected = list(platforms or PLATFORMS)
    found: dict[str, bool] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(_check_one, p, username, timeout): p["name"] for p in selected}
        for fut in as_completed(futures):
            item = fut.result()
            found[item["platform"]] = item["found"]
    return [
        {"platform": p["name"], "url": p["url"].format(u=username), "found": found.get(p["name"], False)}
        for p in selected
    ]
