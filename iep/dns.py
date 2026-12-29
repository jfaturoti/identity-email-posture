"""DNS lookups for the email checks.

FixtureResolver reads a JSON file of records, so tests and the demo give the same answer
everywhere. DohResolver asks a public DNS-over-HTTPS resolver over HTTPS with the
standard library, so live checks need no extra packages.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from pathlib import Path

TYPES = {"TXT": 16, "MX": 15, "A": 1, "AAAA": 28, "CNAME": 5}


class Resolver:
    def txt(self, name: str) -> list[str]:
        raise NotImplementedError

    def mx(self, name: str) -> list[tuple[int, str]]:
        raise NotImplementedError

    def exists(self, name: str) -> bool:
        raise NotImplementedError

    def https_text(self, url: str) -> str | None:
        raise NotImplementedError


class FixtureResolver(Resolver):
    """{"txt": {"name": ["record", ...]}, "mx": {"name": [[10, "host"]]}, "a": ["name"], "https": {url: text}}"""

    def __init__(self, data: dict) -> None:
        self.d = {k: v for k, v in data.items()}
        self.queries = 0

    @classmethod
    def load(cls, path: Path) -> FixtureResolver:
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def txt(self, name: str) -> list[str]:
        self.queries += 1
        return list(self.d.get("txt", {}).get(name.lower().rstrip("."), []))

    def mx(self, name: str) -> list[tuple[int, str]]:
        self.queries += 1
        return [(int(p), h) for p, h in self.d.get("mx", {}).get(name.lower().rstrip("."), [])]

    def exists(self, name: str) -> bool:
        self.queries += 1
        n = name.lower().rstrip(".")
        return n in self.d.get("a", []) or n in self.d.get("mx", {}) or n in self.d.get("txt", {})

    def https_text(self, url: str) -> str | None:
        return self.d.get("https", {}).get(url)


class DohResolver(Resolver):
    def __init__(self, endpoint: str = "https://cloudflare-dns.com/dns-query", timeout: float = 8.0) -> None:
        if not endpoint.startswith("https://"):
            raise ValueError("the DNS-over-HTTPS endpoint must use https")
        self.endpoint, self.timeout = endpoint, timeout

    def _query(self, name: str, rtype: str) -> list[dict]:
        url = f"{self.endpoint}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.load(resp)
        return [a for a in body.get("Answer", []) if a.get("type") == TYPES[rtype]]

    def txt(self, name: str) -> list[str]:
        out = []
        for a in self._query(name, "TXT"):
            data = a["data"]
            parts = [p for p in data.split('"') if p.strip()] if data.startswith('"') else [data]
            out.append("".join(parts))
        return out

    def mx(self, name: str) -> list[tuple[int, str]]:
        out = []
        for a in self._query(name, "MX"):
            pref, host = a["data"].split(None, 1)
            out.append((int(pref), host.rstrip(".")))
        return out

    def exists(self, name: str) -> bool:
        return any(self._query(name, t) for t in ("A", "AAAA", "MX"))

    def https_text(self, url: str) -> str | None:
        if not url.startswith("https://"):
            return None
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as resp:
                return resp.read(64_000).decode("utf-8", "replace")
        except OSError:
            return None
