"""Create a CycloneDX source SBOM for an exported release commit.

Use --syft-archive with the pinned upstream tar.gz to run fully offline.
The caller verifies the commit and exports it into an isolated directory.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile


VERSION = "1.58.0"
# https://github.com/anchore/syft/releases/tag/v1.58.0
SHA256 = {
    "darwin_amd64": "2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4",
    "darwin_arm64": "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053",
    "linux_amd64": "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
    "linux_arm64": "3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2",
}

# No package managers, remote enrichment, repository config or host caches.
CONFIG = """check-for-app-update: false
package:
  search-indexed-archives: false
cpp:
  vcpkg-allow-git-clone: false
golang:
  search-local-mod-cache-licenses: false
  search-local-vendor-licenses: false
  search-remote-licenses: false
  use-packages-lib: false
java:
  use-network: false
  use-maven-local-repository: false
javascript:
  search-remote-licenses: false
  include-dev-dependencies: true
python:
  search-remote-licenses: false
"""


class PolicyError(ValueError):
    """A safe diagnostic containing no user-provided values."""


def files(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise PolicyError("expected a directory without symlinks")
    for entry in sorted(directory.iterdir()):
        if entry.is_symlink():
            raise PolicyError("symlinks are not allowed")
        if entry.is_dir():
            yield from files(entry)
        elif entry.is_file():
            yield entry
        else:
            raise PolicyError("special files are not allowed")


def install(work, archive, env):
    cpu = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(cpu, cpu)
    target = f"{platform.system().lower()}_{arch}"
    if target not in SHA256:
        raise PolicyError("unsupported Syft platform")
    if archive is None:
        archive = work / "syft.tar.gz"
        url = f"https://github.com/anchore/syft/releases/download/v{VERSION}/syft_{VERSION}_{target}.tar.gz"
        subprocess.run(
            ["/usr/bin/curl", "--disable", "--fail", "--silent", "--location",
             "--proto", "=https", "--proto-redir", "=https", "--retry", "4", "--connect-timeout", "10",
             "--max-time", "180", "--max-filesize", "67108864", "-o", str(archive), url],
            cwd=work, env=env, check=True,
        )
    if archive.is_symlink() or not archive.is_file():
        raise PolicyError("expected a regular archive file")
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256[target]:
        raise PolicyError("Syft archive SHA-256 mismatch")
    binary = work / "syft"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        member = tar.getmember("syft")
        if not member.isfile():
            raise PolicyError("missing Syft binary")
        with tar.extractfile(member) as src, binary.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    binary.chmod(0o700)
    return binary


def scan(args):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        env = {"HOME": str(work), "TMPDIR": str(work)}
        binary = install(work, args.syft_archive, env)
        config = work / "config.yml"
        config.write_text(CONFIG, encoding="utf-8")
        result = subprocess.run(
            [str(binary), "scan", "--config", str(config), f"dir:{args.source.resolve()}",
             "--source-name", args.name, "--source-version", args.version,
             "--output", "cyclonedx-json@1.6"],
            cwd=work, env=env, capture_output=True, check=True, timeout=600,
        )
        if result.stderr:
            raise PolicyError("Syft emitted diagnostics, inspect source manifests before publishing")
        bom = json.loads(result.stdout)
        encoded = json.dumps(bom, ensure_ascii=False)
        if any(str(p) in encoded for p in (work, args.source.resolve(), args.source.absolute())):
            raise PolicyError("local path in SBOM")
        if re.search(r'://[^/\s"]+@|file://', encoded, re.IGNORECASE):
            raise PolicyError("potential URL credentials or local file in SBOM")
        return bom


def asset(path, directory):
    name = path.relative_to(directory).as_posix()
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {
        "type": "file", "name": name, "bom-ref": f"asset:{name}",
        "hashes": [{"alg": "SHA-256", "content": digest.hexdigest()}],
    }


def check_manifests(source, manifests, components):
    # Syft can silently skip an unreadable manifest. A populated lockfile
    # must have an associated file component, even in a mixed-language repo.
    recorded = {c["name"] for c in components if c["type"] == "file"}
    for path in manifests:
        if "/" + path.relative_to(source).as_posix() in recorded:
            continue
        text = path.read_text(encoding="utf-8")
        if path.name == "package-lock.json":
            lock = json.loads(text)
            if "lockfileVersion" in lock and not (set(lock.get("packages", {})) - {""}
                                                   or lock.get("dependencies")):
                continue
        if path.name == "go.mod" and re.search(r"(?m)^module\s+\S", text) and not re.search(r"(?m)^\s*require\b", text):
            continue
        raise PolicyError("Syft skipped a dependency manifest")


def generate(args):
    if not (re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", args.name)
            and args.name.split("/")[1] not in (".", "..")
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+/-]*", args.version)
            and re.fullmatch(r"[0-9a-f]{40}", args.commit)):
        raise PolicyError("invalid repository, tag or commit")
    # An exported commit is read-only for the duration of the scan.
    manifests = [p for p in files(args.source) if p.name in {"uv.lock", "go.mod", "package-lock.json"}]
    bom = scan(args)
    root = bom["metadata"]["component"]
    if (bom["bomFormat"] != "CycloneDX" or bom["specVersion"] != "1.6"
            or root["name"] != args.name or root["version"] != args.version):
        raise PolicyError("unexpected Syft output or source identity")
    root.update(
        type="application",
        properties=[{"name": "git:commit", "value": args.commit}],
        externalReferences=[{"type": "vcs", "url": f"https://github.com/{args.name}/commit/{args.commit}"}],
    )
    components = bom.setdefault("components", [])
    if not isinstance(components, list):
        raise PolicyError("invalid CycloneDX component list")
    check_manifests(args.source, manifests, components)
    if args.assets:
        components.extend(asset(path, args.assets) for path in files(args.assets))
    refs = set()
    for item in [root, *components]:
        if not all(isinstance(item[k], str) and item[k] for k in ("type", "name", "bom-ref")):
            raise PolicyError("invalid CycloneDX component")
        if item["bom-ref"] in refs:
            raise PolicyError("duplicate CycloneDX reference")
        refs.add(item["bom-ref"])
    for dep in bom.get("dependencies", []):
        if dep["ref"] not in refs or not refs.issuperset(dep.get("dependsOn", [])):
            raise PolicyError("unresolved CycloneDX reference")
    return bom


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--name", required=True, metavar="OWNER/REPO")
    parser.add_argument("--version", required=True, metavar="TAG")
    parser.add_argument("--commit", required=True, metavar="SHA")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--syft-archive", type=Path)
    args = parser.parse_args()
    try:
        data = json.dumps(generate(args), indent=2, allow_nan=False)
        with args.output.open("x", encoding="utf-8") as output:
            output.write(data + "\n")
    except PolicyError as exc:
        parser.exit(1, f"SBOM generation failed ({exc})\n")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        # Scanner diagnostics and invalid manifest values can contain secrets.
        parser.exit(1, f"SBOM generation failed ({type(exc).__name__})\n")


if __name__ == "__main__":
    main()
