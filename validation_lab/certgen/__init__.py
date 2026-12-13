"""Per-run lab CA and scenario certificates (architecture.md §4.2 `certgen`, §5.3).

    python -m validation_lab.certgen --spec certs.toml --out /certs

Runs once per run in the digest-pinned certgen container, before the lab starts. It calls the
OpenSSL CLI with argument lists (never a shell). Serials and validity dates are fixed inputs;
only the RSA keys are new per run. Outputs per leaf: `<name>.key.pem`, `<name>.crt.pem` (leaf
only) and `<name>.fullchain.pem` (leaf + issuing intermediate); plus `ca.crt.pem` for the harness
trust store. Private keys never leave the certs volume and are never archived.
"""
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

_DATE = re.compile(r"^\d{14}Z$")
_NAME = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
_HOST = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)*\.lab\.test$")


class CertgenError(Exception):
    pass


@dataclass(frozen=True)
class Step:
    kind: str                 # "write" | "run"
    path: str = ""
    text: str = ""
    argv: tuple = ()


def load_spec(path) -> dict:
    return validate_spec(tomllib.loads(Path(path).read_text(encoding="utf-8")))


def _window(item, where):
    for key in ("not_before", "not_after"):
        if not isinstance(item.get(key), str) or not _DATE.fullmatch(item[key]):
            raise CertgenError(f"{where}.{key} must be YYYYMMDDHHMMSSZ")
    if item["not_before"] >= item["not_after"]:
        raise CertgenError(f"{where}: not_before must precede not_after")
    if not isinstance(item.get("serial"), int) or not 1 <= item["serial"] < 2 ** 63:
        raise CertgenError(f"{where}.serial must be a positive integer")


def validate_spec(data) -> dict:
    if set(data) != {"ca", "intermediate", "leaf"}:
        raise CertgenError("spec needs exactly [ca], [[intermediate]] and [[leaf]]")
    _window(data["ca"], "ca")
    serials = [data["ca"]["serial"]]
    names = set()
    for i, inter in enumerate(data["intermediate"]):
        _window(inter, f"intermediate[{i}]")
        if not _NAME.fullmatch(inter.get("name", "")) or not isinstance(inter.get("basic_constraints_critical"), bool):
            raise CertgenError(f"intermediate[{i}] needs name and basic_constraints_critical")
        names.add(inter["name"])
        serials.append(inter["serial"])
    leaves = set()
    for i, leaf in enumerate(data["leaf"]):
        _window(leaf, f"leaf[{i}]")
        if not _NAME.fullmatch(leaf.get("name", "")) or leaf["name"] in leaves:
            raise CertgenError(f"leaf[{i}].name must be a unique lower-case name")
        hosts = leaf.get("hosts")
        if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and _HOST.fullmatch(h) for h in hosts):
            raise CertgenError(f"leaf[{i}].hosts must be *.lab.test names")
        if leaf.get("issuer") != "self" and leaf.get("issuer") not in names:
            raise CertgenError(f"leaf[{i}].issuer must be an intermediate or 'self'")
        leaves.add(leaf["name"])
        serials.append(leaf["serial"])
    if len(set(serials)) != len(serials):
        raise CertgenError("serials must be unique")
    return data


_CA_CONFIG = """[ca]
default_ca = lab
[lab]
dir = {dir}
database = {dir}/{name}.index
serial = {dir}/{name}.serial
new_certs_dir = {dir}/newcerts
certificate = {cert}
private_key = {key}
default_md = sha256
policy = anything
unique_subject = no
copy_extensions = none
[anything]
commonName = supplied
[req]
distinguished_name = dn
prompt = no
[dn]
CN = placeholder
"""

_EXT_ROOT = """[ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
"""
_EXT_INTERMEDIATE = """[ext]
basicConstraints = {critical}CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""
_EXT_LEAF = """[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
{aki}subjectAltName = {san}
"""


def _serial_hex(serial: int) -> str:
    text = f"{serial:X}"
    return text if len(text) % 2 == 0 else "0" + text


def asn1_time(value: str) -> str:
    """RFC 5280 §4.1.2.5: UTCTime (YYMMDDHHMMSSZ) through 2049, GeneralizedTime from 2050."""
    return value[2:] if int(value[:4]) < 2050 else value


def _issue(work, out, name, ca_name, ca_cert, ca_key, csr, cert, serial, window, ext_text, selfsign=False):
    steps = [Step("write", f"{work}/{ca_name}.cnf", _CA_CONFIG.format(dir=work, name=ca_name, cert=ca_cert, key=ca_key)),
             Step("write", f"{work}/{ca_name}.index", ""),
             Step("write", f"{work}/{ca_name}.serial", _serial_hex(serial) + "\n"),
             Step("write", f"{work}/{name}.ext", ext_text)]
    argv = ["openssl", "ca", "-batch", "-notext", "-config", f"{work}/{ca_name}.cnf", "-extfile", f"{work}/{name}.ext",
            "-extensions", "ext", "-startdate", asn1_time(window["not_before"]), "-enddate", asn1_time(window["not_after"]),
            "-in", csr, "-out", cert, "-md", "sha256"]
    if selfsign:
        argv.append("-selfsign")
    steps.append(Step("run", argv=tuple(argv)))
    return steps


def build_plan(spec, out: str, work: str) -> list[Step]:
    """Every action, in order. No shell; only `openssl` is executed."""
    out, work = Path(out).as_posix(), Path(work).as_posix()     # OpenSSL config files need '/' paths
    steps = [Step("run", argv=("openssl", "version")), Step("mkdir", path=f"{work}/newcerts"), Step("mkdir", path=out)]

    def key_and_csr(name, cn):
        return [Step("run", argv=("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                                  "-out", f"{out}/{name}.key.pem")),
                Step("run", argv=("openssl", "req", "-new", "-key", f"{out}/{name}.key.pem", "-subj", f"/CN={cn}",
                                  "-out", f"{work}/{name}.csr"))]

    ca = spec["ca"]
    steps += key_and_csr("ca", ca["common_name"])
    steps += _issue(work, out, "ca", "root", f"{work}/ca.csr.unused", f"{out}/ca.key.pem", f"{work}/ca.csr",
                    f"{out}/ca.crt.pem", ca["serial"], ca, _EXT_ROOT, selfsign=True)
    for inter in spec["intermediate"]:
        name = inter["name"]
        steps += key_and_csr(name, f"Lilith Validation Lab {name}")
        ext = _EXT_INTERMEDIATE.format(critical="critical," if inter["basic_constraints_critical"] else "")
        steps += _issue(work, out, name, "root", f"{out}/ca.crt.pem", f"{out}/ca.key.pem", f"{work}/{name}.csr",
                        f"{out}/{name}.crt.pem", inter["serial"], inter, ext)
    for leaf in spec["leaf"]:
        name = leaf["name"]
        steps += key_and_csr(name, leaf["hosts"][0])
        san = ",".join(f"DNS:{h}" for h in leaf["hosts"])
        if leaf["issuer"] == "self":
            ext = _EXT_LEAF.format(aki="", san=san)
            steps += _issue(work, out, name, f"self-{name}", f"{work}/unused", f"{out}/{name}.key.pem",
                            f"{work}/{name}.csr", f"{out}/{name}.crt.pem", leaf["serial"], leaf, ext, selfsign=True)
            steps.append(Step("concat", path=f"{out}/{name}.fullchain.pem", argv=(f"{out}/{name}.crt.pem",)))
        else:
            issuer = leaf["issuer"]
            ext = _EXT_LEAF.format(aki="authorityKeyIdentifier = keyid:always\n", san=san)
            steps += _issue(work, out, name, issuer, f"{out}/{issuer}.crt.pem", f"{out}/{issuer}.key.pem",
                            f"{work}/{name}.csr", f"{out}/{name}.crt.pem", leaf["serial"], leaf, ext)
            steps.append(Step("concat", path=f"{out}/{name}.fullchain.pem",
                              argv=(f"{out}/{name}.crt.pem", f"{out}/{issuer}.crt.pem")))
    return steps


def execute(steps, runner=subprocess.run) -> None:
    for step in steps:
        if step.kind == "write":
            Path(step.path).parent.mkdir(parents=True, exist_ok=True)
            Path(step.path).write_text(step.text, encoding="ascii")
        elif step.kind == "mkdir":
            Path(step.path).mkdir(parents=True, exist_ok=True)
        elif step.kind == "concat":
            Path(step.path).write_bytes(b"".join(Path(p).read_bytes() for p in step.argv))
        elif step.kind == "run":
            if step.argv[0] != "openssl":
                raise CertgenError("certgen runs only the openssl CLI")
            result = runner(list(step.argv), capture_output=True, text=True, check=False, shell=False)
            if result.returncode != 0:
                tail = (result.stderr or "").strip().splitlines()[-3:]
                raise CertgenError(f"openssl {step.argv[1]} failed (exit {result.returncode}): {' | '.join(tail)}")
        else:
            raise CertgenError(f"unknown step {step.kind}")
