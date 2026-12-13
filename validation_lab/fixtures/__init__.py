"""Lab fixtures (LAB-4; architecture.md §4.2, §5).

Run only inside the isolated lab, one container per fixture. Stdlib only, plus the pinned
`dnspython` from requirements.txt for the DNS servers. Fixtures never import Lilith and never
execute input: every response is declared in a spec file. A request can select a declared
response (path, method, a literal substring); it can never become a command, query or path.
"""
