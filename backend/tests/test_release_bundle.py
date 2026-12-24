import importlib.util
import json
from pathlib import Path
import subprocess
import zipfile

import pytest

MODULE = Path(__file__).resolve().parents[2] / "ops" / "release_bundle.py"
spec = importlib.util.spec_from_file_location("release_bundle", MODULE)
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init")
    git(root, "config", "user.name", "Fixture")
    git(root, "config", "user.email", "fixture@example.invalid")
    for name in bundle.REQUIRED | {"README.md", "backend/.env", "database/export.sql",
                                  "frontend/data/private.gz", "frontend/licenses/DBIP-LICENSE",
                                  "backend/app/credentials/password.txt", "backend/app/debug.log",
                                  "backend/app/test.pem", "collectors/windows/runtime/events.json"}:
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("setuptools==84.1.0\n" if name.endswith(("requirements.txt",
                      "requirements.lock.txt")) else "fixture content\n")
    git(root, "add", ".")
    git(root, "commit", "-m", "Fixture")
    return root


def test_source_bundle_integrity_and_exclusions(repo, tmp_path):
    output = tmp_path / "package.zip"
    result = bundle.build(repo, output)
    assert result["integrity"] == "PASS"
    assert result["omitted_tracked_entries"] == 7
    with zipfile.ZipFile(output) as z:
        assert set(z.namelist()) == bundle.REQUIRED | {
            "README.md", "frontend/licenses/DBIP-LICENSE", bundle.MANIFEST}
    assert bundle.verify(output)["archive_sha256"] == result["archive_sha256"]
    # Deterministic for the same committed source.
    other = tmp_path / "other.zip"
    assert bundle.build(repo, other)["archive_sha256"] == result["archive_sha256"]


def test_build_refuses_dirty_repo(repo, tmp_path):
    (repo / "README.md").write_text("edited")
    with pytest.raises(bundle.BundleError, match="Commit"):
        bundle.build(repo, tmp_path / "package.zip")


def test_build_refuses_inside_and_existing_output(repo, tmp_path):
    with pytest.raises(bundle.BundleError, match="outside"):
        bundle.build(repo, repo / "package.zip")
    output = tmp_path / "existing.zip"
    output.write_bytes(b"preserve")
    with pytest.raises(FileExistsError):
        bundle.build(repo, output)
    assert output.read_bytes() == b"preserve"


def test_missing_required_file(repo, tmp_path):
    git(repo, "rm", "backend/requirements.txt")
    git(repo, "commit", "-m", "Missing requirements")
    with pytest.raises(bundle.BundleError, match="Missing required"):
        bundle.build(repo, tmp_path / "package.zip")


@pytest.mark.parametrize("name", ["../escape.py", "/absolute", "C:/x",
                                  "docs/CON.txt", "docs/a\\b.py", "docs/a. ",
                                  "docs//file.md", "docs/..", "docs/a:stream.py"])
def test_unsafe_paths(name):
    with pytest.raises(bundle.BundleError):
        bundle.safe_name(name)


@pytest.mark.parametrize("name", ["backend/.env", "backend/.venv/pyvenv.cfg",
                                 "backend/app/__pycache__/cache.pyc",
                                 "frontend/data/unreviewed.gz", "database/export.sql",
                                 "backend/app/private-key.pem", "docs/secret.txt",
                                 "frontend/node_modules/module.js"])
def test_non_source_excluded(name):
    assert not bundle.allowed(name)


@pytest.mark.parametrize("change", ["tamper", "extra", "missing", "duplicate", "manifest"])
def test_verify_rejects_bad_bundle(repo, tmp_path, change):
    original = tmp_path / "good.zip"
    bundle.build(repo, original)
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(original) as src, zipfile.ZipFile(bad, "w") as dest:
        for name in src.namelist():
            data = src.read(name)
            if name == "README.md":
                if change == "tamper":
                    data = b"bad"
                elif change == "missing":
                    continue
            if name == bundle.MANIFEST and change == "manifest":
                data = json.dumps({"format": "fake"}).encode()
            dest.writestr(name, data)
        if change == "extra":
            dest.writestr("docs/extra.md", "Unexpected")
        if change == "duplicate":
            with pytest.warns(UserWarning):
                dest.writestr("README.md", "Duplicate")
    with pytest.raises(bundle.BundleError):
        bundle.verify(bad)


@pytest.mark.parametrize("env", [{}, {"CYBERNEX_DB_HOST": "127.0.0.1"},
                                 {"CYBERNEX_DB_PASSWORD": "not-read"}])
def test_local_configuration(env):
    assert bundle.local_configuration(env) == "PASS"


@pytest.mark.parametrize("env", [{"CYBERNEX_DB_HOST": "192.168.1.1"},
                                 {"CYBERNEX_DB_USER": "root"},
                                 {"CYBERNEX_DB_NAME": "restore"},
                                 {"CYBERNEX_DB_PORT": "3307"}])
def test_no_remote_or_privileged_db_config(env):
    with pytest.raises(bundle.BundleError):
        bundle.local_configuration(env)


def test_preflight_read_only(repo, monkeypatch):
    interpreter = repo / "backend/.venv/Scripts/python.exe"
    interpreter.parent.mkdir(parents=True)
    interpreter.touch()
    monkeypatch.setattr(bundle.shutil, "which", lambda _: "present")
    assert bundle.preflight(repo, {})["dependency_pin"] == "PASS"
    (repo / "backend/requirements.txt").write_text("setuptools==65.5.0\n")
    with pytest.raises(bundle.BundleError, match="setuptools pin"):
        bundle.preflight(repo, {})
