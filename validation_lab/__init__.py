"""Lilith Validation Lab — TEST-ONLY harness (LAB-2).

This package is NOT part of the Lilith application. Production modules under
`ZafiyetTaramasi/` never import it (enforced by `ValidationLabSeparationTest`), and no Django
setting, environment variable, API field or scanner entry point can activate it.

Importing this package has no side effects. The lab network scope can only be entered from
a dedicated lab process (`python -m validation_lab`) after isolation has been verified
inside the isolated lab container. See `docs/validation-lab/architecture.md`.
"""
