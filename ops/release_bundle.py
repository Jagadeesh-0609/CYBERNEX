"""Build and verify local CYBERNEX source deployment bundles without runtime data."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import zipfile

FORMAT = "cybernex-source-deployment-v1"
MANIFEST = "DEPLOYMENT-MANIFEST.json"
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_FILES = 2000
MAX_MANIFEST = 1024 * 1024
ROOT_FILES = {"README.md", "LICENSE", "LICENSE.md", "NOTICE", "CHANGELOG.md",
              "SECURITY.md", ".gitignore"}
BACKEND_FILES = {"backend/requirements.txt", "backend/requirements.lock.txt",
                 "backend/alembic.ini", "backend/smoke_server.py"}
PREFIXES = ("backend/app/", "backend/migrations/", "backend/tests/",
            "collectors/", "frontend/", "ops/", "docs/")
TEXT_EXT = {".py", ".ps1", ".mjs", ".cjs", ".js", ".html", ".css", ".md",
            ".txt", ".ini", ".mako", ".json", ".yaml", ".yml", ".toml"}
ASSETS = {".ttf", ".woff", ".woff2", ".webp", ".png", ".svg", ".jpg", ".jpeg",
          ".gz"}
REQUIRED = {
    "backend/requirements.txt", "backend/requirements.lock.txt",
    "backend/alembic.ini", "backend/start-dev.ps1", "backend/run-detection.ps1",
    "backend/app/main.py", "backend/app/core/request_guard.py",
    "backend/migrations/env.py", "frontend/server.mjs",
    "frontend/public/index.html", "frontend/data/ip4.gz", "frontend/data/ip6.gz",
    "collectors/windows/collector.ps1", "collectors/linux/collector.py",
    "ops/run-local-stack.ps1", "ops/release_bundle.py",
}
LOCAL_DEFAULTS = {
    "CYBERNEX_DB_HOST": "localhost",
    "CYBERNEX_DB_PORT": "3306",
    "CYBERNEX_DB_USER": "cybernex_app",
    "CYBERNEX_DB_NAME": "cybernex_db",
}


class BundleError(ValueError):
    pass


def safe_name(name):
    """Reject ambiguous/unsafe names under both Windows and POSIX semantics."""
    if not isinstance(name, str) or not name or len(name) > 240:
        raise BundleError("Invalid archive path.")
    parts = name.split("/")
    for part in parts:
        if (not part or part in (".", "..") or part.endswith((".", " "))
                or not re.fullmatch(r"[A-Za-z0-9_. -]+", part)
                or re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",
                                part, re.IGNORECASE)):
            raise BundleError("Invalid archive path.")
    return name


def allowed(name):
    safe_name(name)
    parts = PurePosixPath(name).parts
    lowered = [p.lower() for p in parts]
    if name in ROOT_FILES or name == "frontend/licenses/DBIP-LICENSE":
        return True
    if any(p.startswith(".") or p in {"__pycache__", "node_modules", "venv", "logs",
                                     "backups", "runtime", "checkpoints", "secrets",
                                     "credentials", "certificates", "archives"}
           for p in lowered):
        return False
    if any(re.search(r"(?:^|[-_.])(?:passwords?|secrets?|credentials?|tokens?|"
                     r"private[-_]?key|checkpoint|dump|log)(?:[-_.]|$)", p)
           for p in lowered):
        return False
    if name in BACKEND_FILES:
        return True
    ext = PurePosixPath(name).suffix.lower()
    if len(parts) == 2 and parts[0] == "backend" and ext == ".ps1":
        return True
    if not name.startswith(PREFIXES):
        return False
    if name.startswith("frontend/") and ext in ASSETS:
        # Only known compressed offline lookup databases, not arbitrary gzip data.
        return ext != ".gz" or name in {
            "frontend/data/ip4.gz", "frontend/data/ip6.gz", "frontend/data/cities.gz"}
    return ext in TEXT_EXT


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    if result.returncode:
        raise BundleError("Git command failed. Check repository and committed source.")
    return result.stdout


def inventory(root):
    root = Path(root).resolve()
    actual_root = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())).resolve()
    if root != actual_root:
        raise BundleError("Supply exact repository root.")
    if git(root, "status", "--porcelain", "--untracked-files=all").strip():
        raise BundleError("Commit or remove outstanding changes before building.")
    commit = git(root, "rev-parse", "HEAD").decode("ascii").strip()
    entries = []
    omitted = 0
    seen = set()
    total = 0
    for raw in git(root, "ls-tree", "-r", "-z", "-l", commit).split(b"\0"):
        if not raw:
            continue
        meta, raw_name = raw.split(b"\t", 1)
        mode, kind, obj, size = meta.decode("ascii").split()
        try:
            name = raw_name.decode("utf-8")
            permitted = allowed(name)
        except (UnicodeError, BundleError):
            omitted += 1
            continue
        if not permitted:
            omitted += 1
            continue
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise BundleError("Non-regular committed source entry.")
        if name.casefold() in seen:
            raise BundleError("Case-insensitive source path collision.")
        seen.add(name.casefold())
        length = int(size)
        total += length
        if length > MAX_FILE or total > MAX_TOTAL or len(entries) >= MAX_FILES:
            raise BundleError("Source bundle exceeds configured size or count limit.")
        entries.append((name, obj, length))
    missing = REQUIRED - {n for n, _, _ in entries}
    if missing:
        raise BundleError("Missing required source files: " + ", ".join(sorted(missing)))
    return commit, sorted(entries), omitted


def zip_info(name):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    return info


def build(root, output):
    root = Path(root).resolve()
    output = Path(output).resolve()
    if output.is_relative_to(root) or output.suffix.lower() != ".zip":
        raise BundleError("Use a new ZIP path outside the source repository.")
    commit, entries, omitted = inventory(root)
    if not output.parent.is_dir():
        raise BundleError("Output parent directory must already exist.")
    manifest = {"format": FORMAT, "commit": commit, "files": []}
    # Exclusive file creation protects existing artifacts. No live file is packaged.
    with output.open("xb") as stream:
        try:
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, obj, length in entries:
                    data = git(root, "cat-file", "blob", obj)
                    if len(data) != length:
                        raise BundleError("Committed object size mismatch.")
                    archive.writestr(zip_info(name), data)
                    manifest["files"].append({"path": name, "size": length,
                                              "sha256": digest(data)})
                archive.writestr(zip_info(MANIFEST), json.dumps(
                    manifest, sort_keys=True, indent=2).encode("utf-8"))
        except BaseException:
            stream.close()
            output.unlink(missing_ok=True)
            raise
    try:
        result = verify(output)
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return dict(result, omitted_tracked_entries=omitted)


def verify(path):
    path = Path(path)
    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > MAX_FILES + 1:
            raise BundleError("Too many archive entries.")
        names = set()
        folded = set()
        total = 0
        for info in infos:
            name = safe_name(info.filename)
            if name != MANIFEST and not allowed(name):
                raise BundleError("Unexpected deployment file.")
            if name in names or name.casefold() in folded:
                raise BundleError("Duplicate archive path.")
            kind = (info.external_attr >> 16) & 0o170000
            if info.is_dir() or kind not in (0, 0o100000) or info.flag_bits & 1:
                raise BundleError("Non-regular or encrypted archive entry.")
            names.add(name)
            folded.add(name.casefold())
            total += info.file_size
            if info.file_size > (MAX_MANIFEST if name == MANIFEST else MAX_FILE):
                raise BundleError("Archive entry too large.")
        if total > MAX_TOTAL + MAX_MANIFEST or MANIFEST not in names:
            raise BundleError("Archive size or manifest invalid.")
        manifest = json.loads(archive.read(MANIFEST))
        if (not isinstance(manifest, dict) or set(manifest) != {"format", "commit", "files"}
                or manifest["format"] != FORMAT
                or not isinstance(manifest["commit"], str)
                or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", manifest["commit"])
                or not isinstance(manifest["files"], list)
                or len(manifest["files"]) > MAX_FILES):
            raise BundleError("Invalid deployment manifest.")
        expected = set()
        for entry in manifest["files"]:
            if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
                raise BundleError("Invalid manifest entry.")
            name = safe_name(entry["path"])
            if (name not in names or name == MANIFEST or name in expected
                    or type(entry["size"]) is not int
                    or not isinstance(entry["sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
                raise BundleError("Invalid manifest entry.")
            info = archive.getinfo(name)
            if entry["size"] != info.file_size:
                raise BundleError("Deployment file size mismatch.")
            if digest(archive.read(info)) != entry["sha256"]:
                raise BundleError("Deployment file digest mismatch.")
            expected.add(name)
        if expected | {MANIFEST} != names or not REQUIRED <= expected:
            raise BundleError("Deployment file inventory mismatch.")
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)
    return {"format": FORMAT, "commit": manifest["commit"], "files": len(expected),
            "archive_sha256": sha.hexdigest(), "integrity": "PASS"}


def local_configuration(env):
    for name, default in LOCAL_DEFAULTS.items():
        value = env.get(name, default)
        if name == "CYBERNEX_DB_HOST":
            if value.lower() not in {"localhost", "127.0.0.1"}:
                raise BundleError("Expected local database host.")
        elif value != default:
            raise BundleError("Expected local application database configuration: " + name)
    return "PASS"


def preflight(root, env=None):
    root = Path(root).resolve()
    local_configuration(os.environ if env is None else env)
    missing = sorted(name for name in REQUIRED if not (root / name).is_file())
    if missing:
        raise BundleError("Missing deployment source files: " + ", ".join(missing))
    for name in ("backend/requirements.txt", "backend/requirements.lock.txt"):
        if "setuptools==84.1.0" not in (root / name).read_text(encoding="utf-8").splitlines():
            raise BundleError("Expected assessed setuptools pin in " + name)
    python = root / "backend/.venv/Scripts/python.exe"
    if not python.is_file():
        raise BundleError("Configured Windows backend virtual environment is missing.")
    if not shutil.which("node") or not shutil.which("powershell.exe"):
        raise BundleError("Node.js or Windows PowerShell not found.")
    return {"source_layout": "PASS", "local_database_selectors": "PASS",
            "dependency_pin": "PASS", "required_executables": "present",
            "note": "No credential, database connectivity, or installed version validation performed."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("build")
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p = sub.add_parser("verify")
    p.add_argument("--archive", required=True, type=Path)
    p = sub.add_parser("preflight")
    p.add_argument("--root", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "build":
            value = build(args.root, args.output)
        elif args.mode == "verify":
            value = verify(args.archive)
        else:
            value = preflight(args.root)
        print(json.dumps(value, indent=2))
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, TypeError,
            KeyError, OverflowError) as exc:
        # No environment values, command line credentials or raw file content.
        if isinstance(exc, BundleError):
            print("Deployment check failed: " + str(exc), file=sys.stderr)
        else:
            print("Deployment check failed: " + type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
