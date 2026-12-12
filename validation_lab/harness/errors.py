"""Harness error types.

`LabEgressDenied` and `LabAbort` derive from BaseException on purpose: scanners contain
deliberate `except Exception` blocks, and a transport-level denial or an aborted lab run
must never be swallowed and turned into an ordinary scan result.
"""


class LabError(Exception):
    """Base class for refusals raised before or outside a lab scope."""


class LabConfigurationError(LabError):
    """The manifest is missing, unreadable or violates the lab network rules."""


class IsolationNotVerified(LabError):
    """Isolation has not been verified (missing, forged, stale or failed attestation)."""

    def __init__(self, message: str, failures: tuple[str, ...] = ()):
        super().__init__(message if not failures else f"{message}: {'; '.join(failures)}")
        self.failures = failures


class LabProcessError(LabError):
    """The current process is not a dedicated lab process, or the scope state forbids activation."""


class LabEgressDenied(BaseException):
    """The in-process transport guard refused a socket operation outside the authorized endpoints.

    This only happens if a connection got past Lilith's own SSRF layer and the lab URL scope,
    so it is always recorded as a violation and aborts the lab run."""


class LabAbort(BaseException):
    """The lab scope ended unsafely (violation, tampering, lingering worker threads or a failed
    self-test). The run is INVALID and must stop."""
