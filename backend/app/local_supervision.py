"""Local stack/collector lifecycle; no remote control or database writes."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import urllib.request
import uuid

from app.windows_job import WindowsJob, JobError, regular_file, BoundedLog

PROFILES = {"stack": ("backend", "frontend", "detector"), "collector": ("collector",)}
PORTS = {"backend": 8001, "frontend": 5173}
STARTUP_TIMEOUT = 60
MAX_RESTARTS = 3
POLL_INTERVAL = 2
STOP_GRACE = 8
RUN_ID = re.compile(r"[0-9a-f]{32}\Z")


class SupervisionError(RuntimeError):
    pass


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def require_windows():
    if os.name != "nt":
        raise SupervisionError("Live supervision is supported on Windows only.")


def is_elevated():
    require_windows()
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def check_identity(profile, elevated):
    if profile == "stack" and elevated:
        raise SupervisionError("Start the application stack from a normal, non-elevated terminal.")
    if profile == "collector" and not elevated:
        raise SupervisionError("Use an elevated terminal of the same Windows account for Security logs.")


def check_collector_id(value):
    if type(value) is not int or not 1 <= value <= 2147483647:
        raise SupervisionError("Supply an existing positive collector ID.")
    return value


def sanitized_env(original):
    env = dict(original)
    secret_names = ("CYBERNEX_DB_PASSWORD", "CYBERNEX_MIGRATION_PASSWORD",
                    "CYBERNEX_JWT_SECRET", "CYBERNEX_JWT_KEY",
                    "CYBERNEX_VIRUSTOTAL_API_KEY", "CYBERNEX_ABUSEIPDB_API_KEY")
    for key in tuple(env):
        if key.upper() in secret_names:
            del env[key]
    return env


def check_source_env(env):
    if (env.get("CYBERNEX_DB_NAME", "cybernex_db") != "cybernex_db"
            or env.get("CYBERNEX_DB_USER", "cybernex_app") != "cybernex_app"
            or env.get("CYBERNEX_DB_HOST", "localhost").lower() not in ("localhost", "127.0.0.1")
            or env.get("CYBERNEX_DB_PORT", "3306") != "3306"):
        raise SupervisionError("Expected original local application database settings. No recovery or root database account.")


def path_for(root, profile, localappdata):
    if profile not in PROFILES or not localappdata:
        raise SupervisionError("Expected a profile and a private LOCALAPPDATA directory.")
    root_key = hashlib.sha256(str(Path(root).resolve()).casefold().encode()).hexdigest()[:16]
    return Path(localappdata).resolve() / "CYBERNEX" / "supervision" / root_key / profile


def safe_dir(path):
    path.mkdir(parents=True, exist_ok=True)
    # Reject links/reparse points in the actual state path ancestry. The
    # account owns its LocalAppData; no global or repository runtime state.
    import stat
    for p in (path, *path.parents):
        attrs = getattr(p.lstat(), "st_file_attributes", 0)
        if p.is_symlink() or attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise SupervisionError("Linked runtime directory is not supported.")


class RunLock:
    def __init__(self, path):
        self.path = Path(path)
        self.file = None

    def acquire(self):
        require_windows()
        import msvcrt
        regular_file(self.path)
        self.file = self.path.open("a+b")
        if os.fstat(self.file.fileno()).st_nlink != 1:
            self.file.close()
            self.file = None
            raise SupervisionError("Linked supervisor lock file.")
        if not self.file.seek(0, os.SEEK_END):
            self.file.write(b"0")
            self.file.flush()
        self.file.seek(0)
        try:
            msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            self.file.close()
            self.file = None
            return False

    def release(self):
        if self.file is not None:
            import msvcrt
            self.file.seek(0)
            try:
                msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                self.file.close()
                self.file = None


def atomic_json(path, value):
    regular_file(path)
    tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with tmp.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
        # Short-lived reader handles can block replacement on Windows.
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(.05)
    finally:
        tmp.unlink(missing_ok=True)


class StateStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        safe_dir(self.directory)
        self.lock = RunLock(self.directory / "owner.lock")
        self.state = self.directory / "state.json"

    def publish(self, value):
        atomic_json(self.state, value)

    def read(self):
        try:
            regular_file(self.state)
            with self.state.open(encoding="utf-8") as stream:
                value = json.load(stream)
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def request_path(self, run_id):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise SupervisionError("Invalid supervisor run identifier.")
        return self.directory / ("stop-" + run_id + ".json")

    def status(self):
        if self.lock.acquire():
            self.lock.release()
            return {"active": False, "last_state": self.read(), "runtime_directory": str(self.directory)}
        return {"active": True, "state": self.read(), "runtime_directory": str(self.directory)}

    def stop(self):
        info = self.status()
        if not info["active"]:
            return {"stop_requested": False, "reason": "No active supervisor."}
        state = info["state"]
        run_id = state.get("run_id")
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise SupervisionError("Supervisor is starting; wait and retry status.")
        atomic_json(self.request_path(run_id), {"run_id": run_id})
        return {"stop_requested": True, "run_id": run_id, "note": "Poll status until inactive."}

    def stopping(self, run_id):
        return regular_file(self.request_path(run_id))


def loopback_free(port):
    # Windows SO_EXCLUSIVEADDRUSE prevents accepting an already bound port,
    # including another listener that uses a wildcard address.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def http_probe(component):
    url = ("http://127.0.0.1:8001/api/v1/health/ready" if component == "backend"
           else "http://127.0.0.1:5173/")
    try:
        # No environment proxy and no redirects to an external or other service.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(url, timeout=1) as response:
            if response.status != 200:
                return False
            if component == "backend":
                data = json.loads(response.read(4096))
                return (data.get("service") == "cybernex-api" and data.get("status") == "ready"
                        and data.get("database") == "connected")
            return b"CYBERNEX" in response.read(32768)
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def commands(root, profile, collector_id=None, network_monitoring=False):
    root = Path(root).resolve()
    backend = root / "backend"
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    prefix = [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File"]
    if not powershell.is_file():
        raise SupervisionError("Windows PowerShell executable not found.")
    if profile == "collector":
        cid = check_collector_id(collector_id)
        script = root / "collectors/windows/collector.ps1"
        key = backend / ".secrets" / f"windows-collector-{cid}.dpapi"
        if not script.is_file() or not key.is_file():
            raise SupervisionError("Collector script or existing DPAPI credential missing.")
        args = prefix + [str(script), "-CollectorId", str(cid)]
        if network_monitoring:
            args.append("-NetworkMonitoring")
        return {"collector": (args, root)}
    if profile != "stack" or collector_id is not None or network_monitoring:
        raise SupervisionError("Collector options apply only to the collector profile.")
    check_source_env(os.environ)
    startup = backend / "start-dev.ps1"
    detector = backend / "run-detection.ps1"
    frontend = root / "frontend/server.mjs"
    mysql_secret = backend / ".secrets/mysql.dpapi"
    node = shutil.which("node.exe")
    if not node or not all(p.is_file() for p in (startup, detector, frontend, mysql_secret)):
        raise SupervisionError("Existing runtime scripts, Node executable or DPAPI credential missing.")
    return {"backend": (prefix + [str(startup)], backend),
            "frontend": ([str(Path(node).resolve()), str(frontend)], root),
            "detector": (prefix + [str(detector), "-Watch"], backend)}


def check_manual_processes(profile):
    """Best-effort visible-process check, never an adoption or kill operation."""
    # Interactive commands typed into a long-running shell are not always
    # visible in its process command line, so manual stop is still mandatory.
    require_windows()
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    pattern = (r'(?i)(collector\.ps1)(?:\s|\x22|$)' if profile == "collector"
               else r'(?i)(run-detection\.ps1|app\.scripts\.detect)(?:\s|\x22|$)')
    # Pattern is fixed by profile; never interpolate operator-provided paths.
    code = ("$ErrorActionPreference='Stop'; "
            "$found=@(Get-CimInstance Win32_Process | Where-Object { "
            "$_.ProcessId -ne $PID -and $_.CommandLine -and "
            f"$_.CommandLine -match '{pattern}' }}); "
            "[Console]::WriteLine($found.Count)")
    try:
        answer = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", code],
                                capture_output=True, text=True, timeout=15, check=True,
                                env=sanitized_env(os.environ)).stdout.strip()
        if not answer.isdecimal():
            raise ValueError()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SupervisionError("Unable to check visible manual worker processes; stop and review.") from exc
    if int(answer):
        raise SupervisionError("A matching manual worker is already visible. Stop it normally before supervising.")


@dataclass
class Component:
    name: str
    process: object = None
    attempts: int = 0
    due: float = 0
    since: float = 0
    unhealthy_since: float | None = None
    phase: str = "waiting"
    last_exit: int | None = None


class Supervisor:
    def __init__(self, profile, commands_map, store, *, spawn=None,
                 probe=http_probe, port_free=loopback_free, clock=time.monotonic,
                 sleep=time.sleep, uid=None, collector_id=None, network_monitoring=False):
        self.profile = profile
        self.commands_map = commands_map
        self.store = store
        self.probe, self.port_free = probe, port_free
        self.clock, self.sleep = clock, sleep
        self.run_id = uid or uuid.uuid4().hex
        self.components = {n: Component(n) for n in PROFILES[profile]}
        self.spawn = spawn or self.default_spawn
        self.begin = self.clock()
        self.message = ""
        self.phase = "starting"
        self.api_ready = False
        self.collector_id = collector_id
        self.network_monitoring = network_monitoring

    def default_spawn(self, name):
        args, cwd = self.commands_map[name]
        env = sanitized_env(os.environ)
        # Existing backend launch script owns JWT configuration. Preserve a
        # deliberately configured process-scoped JWT secret only for backend,
        # never for dashboard or collectors. Do not forward migration secrets.
        if name == "backend" and os.environ.get("CYBERNEX_JWT_SECRET"):
            env["CYBERNEX_JWT_SECRET"] = os.environ["CYBERNEX_JWT_SECRET"]
        env["PYTHONUNBUFFERED"] = "1"
        log_path = self.store.directory / (name + ".log")
        BoundedLog(log_path).write(("\n--- CYBERNEX launch " + now_utc() + " run " +
                                   self.run_id + " ---\n").encode("ascii"))
        return WindowsJob(args, cwd, env, log_path)

    def state(self):
        return {"run_id": self.run_id, "profile": self.profile, "phase": self.phase,
                "message": self.message, "updated_utc": now_utc(), "supervisor_pid": os.getpid(),
                "api_ready": self.api_ready,
                "collector_id": self.collector_id,
                "network_monitoring": self.network_monitoring if self.profile == "collector" else None,
                "components": {
                    name: {"phase": c.phase, "owned_pid": c.process.pid if c.process else None,
                           "launch_attempts": c.attempts, "last_exit": c.last_exit,
                           "log": str(self.store.directory / (name + ".log"))}
                    for name, c in self.components.items()}}

    def preflight(self):
        for name in self.components:
            if name in PORTS and not self.port_free(PORTS[name]):
                raise SupervisionError(f"Port {PORTS[name]} already occupied. Stop the existing service; not adopted or terminated.")

    def retire(self, c, reason, *, code=None):
        if c.process is not None:
            c.process.close()
            c.process = None
        c.last_exit = code
        if c.attempts >= MAX_RESTARTS + 1:
            c.phase = "failed"
            raise SupervisionError(f"{c.name}: restart budget exhausted ({reason}).")
        c.due = self.clock() + min(2 ** c.attempts, 30)
        c.unhealthy_since = None
        c.phase = "backoff"
        self.message = f"{c.name}: {reason}; bounded restart pending."

    def launch(self, c):
        if c.name in PORTS and not self.port_free(PORTS[c.name]):
            raise SupervisionError(f"Port {PORTS[c.name]} became occupied; no unrelated process stopped.")
        c.attempts += 1
        try:
            c.process = self.spawn(c.name)
        except (OSError, JobError) as exc:
            # OS launch errors can indicate an unsafe job or privileges.
            c.phase = "failed"
            detail = str(exc) if isinstance(exc, JobError) else type(exc).__name__
            raise SupervisionError(f"{c.name}: safe owned-process launch failed. {detail}") from exc
        c.since = self.clock()
        c.unhealthy_since = None
        c.phase = "starting" if c.name in PORTS else "running_unverified"

    def step(self):
        for c in self.components.values():
            if c.process is None:
                continue
            if c.process.logging_error:
                raise SupervisionError(f"{c.name}: local log writing failed; stopping owned services.")
            code = c.process.poll()
            if code is not None:
                self.retire(c, "process exited", code=code)
        # Readiness is not inferred from a successful Popen or a TCP listener.
        backend = self.components.get("backend")
        self.api_ready = (self.probe("backend") if self.profile == "collector"
                          else bool(backend.process and self.probe("backend")))
        for c in self.components.values():
            if c.process is not None and c.name in PORTS:
                ready = self.api_ready if c.name == "backend" else self.probe(c.name)
                if ready:
                    c.phase, c.unhealthy_since = "ready", None
                else:
                    if c.unhealthy_since is None:
                        c.unhealthy_since = self.clock()
                    c.phase = "unready"
                    if self.clock() - c.unhealthy_since >= STARTUP_TIMEOUT:
                        self.retire(c, "readiness timeout")
                        if c.name == "backend":
                            self.api_ready = False
        for c in self.components.values():
            if c.process is not None or self.clock() < c.due:
                continue
            if c.name != "backend" and not self.api_ready:
                c.phase = "waiting_api"
                if (self.profile == "collector" and c.attempts == 0
                        and self.clock() - self.begin >= STARTUP_TIMEOUT):
                    raise SupervisionError("Collector startup timed out waiting for API readiness.")
                continue
            self.launch(c)
        ready = (all(c.phase in ("ready", "running_unverified") for c in self.components.values())
                 and self.api_ready)
        self.phase = "running" if ready else "starting_or_degraded"
        self.store.publish(self.state())

    def shutdown(self):
        self.phase = "stopping"
        try:
            self.store.publish(self.state())
        except OSError:
            pass
        # Ask all owned roots to stop, in reverse dependency order. Windows
        # job close terminates only the supervisor's own process trees.
        for c in reversed(tuple(self.components.values())):
            if c.process is not None:
                try:
                    c.process.request_stop()
                except (OSError, JobError):
                    pass
        deadline = self.clock() + STOP_GRACE
        try:
            while self.clock() < deadline and any(
                    c.process is not None and c.process.poll() is None for c in self.components.values()):
                self.sleep(.2)
        except (OSError, JobError, KeyboardInterrupt):
            pass
        finally:
            for c in reversed(tuple(self.components.values())):
                if c.process is not None:
                    c.process.close()
                    c.process = None
                c.phase = "stopped"
            self.api_ready = False

    def run(self):
        failed = False
        try:
            self.preflight()
            self.store.publish(self.state())
            while not self.store.stopping(self.run_id):
                self.step()
                self.sleep(POLL_INTERVAL)
            self.message = "Requested stop."
        except KeyboardInterrupt:
            self.message = "Operator interrupted."
        except (OSError, SupervisionError, JobError) as exc:
            failed = True
            self.message = str(exc) if isinstance(exc, SupervisionError) else type(exc).__name__
        finally:
            self.shutdown()
            self.phase = "failed" if failed else "stopped"
            self.store.publish(self.state())
            self.store.request_path(self.run_id).unlink(missing_ok=True)
        return 1 if failed else 0
