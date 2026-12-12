"""Validation Lab harness safety tests (mocked transport only). Run from the repository root:

    venv-py315/Scripts/python.exe -m unittest discover -s validation_lab/tests -t .

Not collected by `manage.py test` (outside the Django project).

Importing this package installs the test network blockers for the rest of the process (audit
hook + tripwires, never removed; see `_support`). That happens before any test module is
imported, so no test code can run without them. The harness itself (`validation_lab.harness`,
`validation_lab.__main__`) never imports this package.
"""
from . import _support

_support.install_tripwires()
