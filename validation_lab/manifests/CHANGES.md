# Expected-results manifest changes

Every manifest version is frozen (`python -m validation_lab.controller freeze <dir>` →
`manifest.lock`) **before** any run that uses it. A change after a freeze needs a new version and
an entry here with its justification (architecture.md §7.5, threat T10). The runner and the
controller refuse a manifest that is not frozen or that differs from its lock.

## 0.4.0

- LAB-4: network section and target inventory for the LVT fixtures, lab DNS, NS fixtures and the
  honeypot (`targets.toml`). No scenarios yet (LAB-6 writes them, then freezes before the first run).
  Not frozen: a scenario-less directory cannot be frozen or run.
