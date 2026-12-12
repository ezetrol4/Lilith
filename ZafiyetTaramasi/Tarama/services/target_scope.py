"""Hedef kapsamı (V1.1 N4): yol yoklamaları hedefin şemasını, host'unu ve AÇIK portunu korur.

- `origin_base(target)`: `şema://host[:port]` — IPv6 köşeli parantezle, userinfo YOK; açık port
  korunur (varsayılan port eklenmez/çıkarılmaz). Port / şema / host asla sessizce değişmez.
- `ScopedSession`: SafeSession'ın `redirect_guard`'ı ile her yönlendirme adımı TAKİP EDİLMEDEN
  ÖNCE hedefin origin'ine (şema, host, etkin port) karşı doğrulanır; dışarı çıkan yönlendirme
  takip edilmez (`OutOfScopeRedirect`, RequestException → yoklama "yanıt yok" sayılır, bulgu
  üretmez). SSRF korumasının yerine geçmez, ona EKTİR.
"""
from urllib.parse import urlsplit

import requests

from .auth_validation import url_origin


def origin_base(target: str) -> str:
    parts = urlsplit(target)
    host = (parts.hostname or "").lower()
    if ":" in host:                                  # IPv6 literal → köşeli parantez
        host = f"[{host}]"
    port = parts.port                                # açık port (yoksa None)
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


class OutOfScopeRedirect(requests.RequestException):
    """Yönlendirme hedef origin'in dışına çıkıyor — takip EDİLMEDİ."""


class ScopedSession:
    """Yalnızca `get` için yönlendirme kapsam denetimi ekleyen ince sarmalayıcı (durumsuz değil:
    reddedilen yönlendirme sayısını tutar; tarama başına bir örnek)."""

    def __init__(self, session, target: str):
        self._session = session
        self._origin = url_origin(target)
        self.blocked_redirects = 0

    def _guard(self, status, current_url, next_url):
        if url_origin(next_url) != self._origin:
            self.blocked_redirects += 1
            raise OutOfScopeRedirect(f"HTTP {status} hedef origin dışına yönlendirdi")

    def get(self, url, **kwargs):
        kwargs.setdefault("redirect_guard", self._guard)
        return self._session.get(url, **kwargs)

    def __getattr__(self, name):
        return getattr(self._session, name)
