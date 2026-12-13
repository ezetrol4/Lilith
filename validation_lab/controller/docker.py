"""Docker CLI wrapper: argument lists only, an allowlist of subcommands, bounded output."""
import subprocess

COMPOSE_FILE = "validation_lab/compose/docker-compose.lab.yml"
PROJECT = "lilith-validation-lab"

# (subcommand, second word) pairs the controller may run. Anything else is refused.
_ALLOWED = {
    ("version", None), ("info", None), ("image", "inspect"), ("pull", None), ("build", None), ("tag", None),
    ("compose", "config"), ("compose", "up"), ("compose", "down"), ("compose", "ps"), ("compose", "exec"),
    ("compose", "version"), ("exec", None), ("cp", None), ("inspect", None), ("network", "inspect"),
}
_FORBIDDEN_TOKENS = ("--privileged", "/var/run/docker.sock", "--network=host", "--pid=host", "--cap-add=ALL")


class DockerError(Exception):
    pass


class DockerCLI:
    def __init__(self, runner=subprocess.run, binary="docker", timeout=600):
        self.runner, self.binary, self.timeout = runner, binary, timeout

    def run(self, *args, stdin: str | None = None, check=True, timeout: float | None = None) -> str:
        args = [str(a) for a in args]
        if not args:
            raise DockerError("empty docker command")
        if args[0] == "compose":
            rest = args[1:]
            while rest[:1] and rest[0] in ("-p", "-f"):
                rest = rest[2:]
            key = ("compose", rest[0] if rest else None)
        elif args[0] in ("image", "network"):
            key = (args[0], args[1] if len(args) > 1 else None)
        else:
            key = (args[0], None)
        if key not in _ALLOWED:
            raise DockerError(f"docker {' '.join(args[:2])} is not an allowed controller command")
        if any(tok in args for tok in _FORBIDDEN_TOKENS) or any("docker.sock" in a for a in args):
            raise DockerError("forbidden docker option")
        limit = self.timeout if timeout is None else timeout
        try:
            result = self.runner([self.binary, *args], input=stdin, capture_output=True, text=True,
                                 timeout=limit, check=False, shell=False)
        except subprocess.TimeoutExpired as exc:
            raise DockerError(f"docker {' '.join(args[:2])} timed out after {limit:g}s") from exc
        if check and result.returncode != 0:
            tail = (result.stderr or "").strip().splitlines()[-2:]
            raise DockerError(f"docker {' '.join(args[:2])} failed (exit {result.returncode}): {' | '.join(tail)}")
        return result.stdout

    def compose(self, *args, stdin=None, check=True, timeout=None) -> str:
        return self.run("compose", "-p", PROJECT, "-f", COMPOSE_FILE, *args, stdin=stdin, check=check, timeout=timeout)

    def exec(self, service: str, *command, stdin=None, check=True, timeout=None) -> str:
        return self.compose("exec", "-T", *(["-i"] if stdin is not None else []), service, *command, stdin=stdin,
                            check=check, timeout=timeout)
