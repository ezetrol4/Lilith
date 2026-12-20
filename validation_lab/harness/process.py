"""Dedicated lab process guard.

The lab scope may only be entered:
- from a process started as `python -m validation_lab` (the `__main__` module is
  `validation_lab.__main__`), so the Django development server, a WSGI/ASGI server, a Django
  management command or the Django test runner can never host it;
- when no web server or Django test-runner module is loaded;
- from the main thread, while no other thread is alive, so no pre-existing thread can see
  the network policy change under it.
"""
import sys
import threading

from .errors import LabProcessError

LAB_ENTRY_MODULE = "validation_lab.__main__"

FORBIDDEN_MODULES = (
    "django.core.management.commands.runserver",
    "django.core.management.commands.test",
    "django.test.runner",
    "django.core.wsgi",
    "django.core.asgi",
    "gunicorn",
    "uvicorn",
    "daphne",
    "hypercorn",
    "waitress",
)


def _main_module_name() -> str | None:
    main = sys.modules.get("__main__")
    spec = getattr(main, "__spec__", None)
    return getattr(spec, "name", None)


def assert_dedicated_lab_process() -> None:
    if _main_module_name() != LAB_ENTRY_MODULE:
        raise LabProcessError("the lab scope can only run in a process started as `python -m validation_lab`")
    loaded = [name for name in FORBIDDEN_MODULES if name in sys.modules]
    if loaded:
        raise LabProcessError(f"a server or test-runner module is loaded in this process: {loaded[0]}")
    if threading.current_thread() is not threading.main_thread():
        raise LabProcessError("the lab scope must be entered from the main thread")
    others = [t for t in threading.enumerate() if t is not threading.main_thread() and t.is_alive()]
    if others:
        raise LabProcessError(f"{len(others)} other thread(s) alive; the lab scope needs a quiescent process")
