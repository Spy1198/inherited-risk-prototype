# SPDX-License-Identifier: Apache-2.0
"""A small HTTP client for public APIs: one request at a time, a delay
between live requests, and an on-disk cache.

Only final answers are cached: 2xx and 404. A 429, a 5xx or a network error
is returned but not stored, so a later run retries it instead of replaying an
outage.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

USER_AGENT = "inherited-risk-prototype/0.1 (research; one request at a time)"
CACHEABLE = {200, 404}


@dataclass
class Response:
    status: int  # HTTP status, or 0 for a network error
    body: object | None  # parsed JSON, or None
    cached: bool = False


class Client:
    def __init__(self, cache_dir: Path, delay: float = 1.0, timeout: float = 30.0, offline: bool = False):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.delay = delay
        self.timeout = timeout
        self.offline = offline
        self._last = 0.0
        self.live_requests = 0
        self.failures = 0  # live answers that were not final, so a rerun will retry them

    def _key(self, method: str, url: str, payload: object | None) -> Path:
        raw = json.dumps([method, url, payload], sort_keys=True).encode()
        return self.cache_dir / (hashlib.sha256(raw).hexdigest() + ".json")

    def get(self, url: str) -> Response:
        return self._request("GET", url, None)

    def final_url(self, url: str) -> str | None:
        """Where the URL ends up after redirects, or None if it can't be opened."""
        r = self._request("HEAD", url, None)
        return r.body if r.status == 200 else None

    def post(self, url: str, payload: object) -> Response:
        return self._request("POST", url, payload)

    def _request(self, method: str, url: str, payload: object | None) -> Response:
        path = self._key(method, url, payload)
        if path.exists():
            entry = json.loads(path.read_text())
            return Response(entry["status"], entry["body"], cached=True)
        if self.offline:
            return Response(0, None)

        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", USER_AGENT)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = resp.status
                # A HEAD answer has no body, so keep the address it ended at.
                text = json.dumps(resp.geturl()) if method == "HEAD" else resp.read().decode()
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode(errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError):
            status, text = 0, ""
        finally:
            self._last = time.monotonic()
            self.live_requests += 1

        try:
            body = json.loads(text) if text else None
        except json.JSONDecodeError:
            body = None
        if status in CACHEABLE:
            # Write then rename, so an interrupted run never leaves half a cache file.
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"url": url, "method": method, "status": status, "body": body}))
            tmp.replace(path)
        else:
            self.failures += 1
        return Response(status, body)
