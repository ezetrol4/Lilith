"""Access to the Lilith modules the lab scope wraps (no other Lilith code is touched)."""
import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
_DJANGO_PROJECT_DIR = REPO_ROOT / "ZafiyetTaramasi"


def lilith_network_modules() -> SimpleNamespace:
    if str(_DJANGO_PROJECT_DIR) not in sys.path:
        sys.path.insert(0, str(_DJANGO_PROJECT_DIR))
    from Tarama.services import safe_http, safe_socket, ssrf_guard
    return SimpleNamespace(ssrf_guard=ssrf_guard, safe_http=safe_http, safe_socket=safe_socket)
