"""`compose/images.lock`: upstream images by digest (architecture.md §4.2, T6).

Only upstream images are locked here; locally built lab images are identified by the image IDs
recorded at `prepare` time (`prepared.json`, host-local, never committed). A digest is either a
real `sha256:<64 hex>` taken from the registry by the operator, or the literal `UNPINNED`. The
controller never invents one: every execution step refuses while anything is UNPINNED.
"""
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

UNPINNED = "UNPINNED"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$")


class LockError(Exception):
    pass


@dataclass(frozen=True)
class LockedImage:
    name: str
    ref: str
    digest: str
    purpose: str

    @property
    def pinned(self) -> bool:
        return self.digest != UNPINNED

    @property
    def pinned_ref(self) -> str:
        if not self.pinned:
            raise LockError(f"{self.name} is not pinned")
        return f"{self.ref.split(':', 1)[0]}@{self.digest}"


def load_lock(path) -> tuple[LockedImage, ...]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if set(data) != {"lock_version", "image"} or data["lock_version"] != 1:
        raise LockError("images.lock needs lock_version = 1 and [[image]] entries")
    images, names = [], set()
    for i, raw in enumerate(data["image"]):
        if set(raw) != {"name", "ref", "digest", "purpose"}:
            raise LockError(f"image[{i}] needs exactly name, ref, digest, purpose")
        if raw["name"] in names or not _REF.fullmatch(raw["ref"]) or "@" in raw["ref"]:
            raise LockError(f"image[{i}]: unique name and a tag reference (no digest in ref)")
        if raw["digest"] != UNPINNED and not _DIGEST.fullmatch(raw["digest"]):
            raise LockError(f"image[{i}].digest must be sha256:<64 hex> or {UNPINNED}")
        names.add(raw["name"])
        images.append(LockedImage(raw["name"], raw["ref"], raw["digest"], raw["purpose"]))
    return tuple(images)


def unpinned(images) -> list[str]:
    return [i.name for i in images if not i.pinned]


def require_pinned(images) -> None:
    missing = unpinned(images)
    if missing:
        raise LockError(f"images.lock has unpinned images: {missing}. Acquire them and record the registry "
                        "digest (see validation_lab/README.md, 'Image acquisition'); digests are never guessed")


def verify_local(images, docker) -> dict:
    """{name: True/False}: the locally present image carries the locked registry digest."""
    import json
    results = {}
    for image in images:
        if not image.pinned:
            results[image.name] = False
            continue
        out = docker.run("image", "inspect", "--format", "{{json .RepoDigests}}", image.pinned_ref, check=False)
        try:
            digests = json.loads(out or "null") or []
        except ValueError:
            digests = []
        results[image.name] = any(d.endswith("@" + image.digest) for d in digests)
    return results
