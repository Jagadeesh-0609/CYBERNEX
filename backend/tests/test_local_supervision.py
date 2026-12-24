"""Pure supervisor tests plus actual owned-process tests on Windows."""
from pathlib import Path
import json
import os
import subprocess
import sys
import time
from unittest.mock import MagicMock
import pytest

from app import local_supervision as s
from app.windows_job import BoundedLog, WindowsJob, JobError


class Clock:
    def __init__(self):
        self.value = 0
    def __call__(self):
        return self.value
    def advance(self, seconds):
        self.value += seconds


class FakeProcess:
    def __init__(self, name, pid):
        self.name = name
        self.pid = pid
        self.code = None
        self.closed = False
        self.requested = False
        self.logging_error = False
    def poll(self):
        return self.code
    def request_stop(self):
        self.requested = True
        self.code = 0
    def close(self):
        self.closed = True


class Store:
    def __init__(self, directory):
        self.directory = directory
        self.states = []
        self.stop_requested = False
    def publish(self, state):
        self.states.append(state)
    def stopping(self, run_id):
        return self.stop_requested
    def request_path(self, run_id):
        return self.directory / ("stop-" + run_id + ".json")


def fixture(tmp_path, profile="stack"):
    clock = Clock()
    store = Store(tmp_path)
    processes = []
    ready = {"backend": False, "frontend": False}
    free = {8001: True, 5173: True}
    def spawn(name):
        p = FakeProcess(name, 100 + len(processes))
        processes.append(p)
        return p
    sup = s.Supervisor(profile, {}, store, spawn=spawn, probe=lambda n: ready[n],
                       port_free=lambda n: free[n], clock=clock, sleep=clock.advance)
    return sup, clock, store, processes, ready, free


def test_startup_waits_for_database_ready(tmp_path):
    sup, clock, store, processes, ready, free = fixture(tmp_path)
    sup.step()
    assert [p.name for p in processes] == ["backend"]
    clock.advance(2)
    sup.step()
    assert [p.name for p in processes] == ["backend"]
    ready["backend"] = True
    sup.step()
    assert [p.name for p in processes] == ["backend", "frontend", "detector"]
    ready["frontend"] = True
    sup.step()
    assert sup.phase == "running"
    assert store.states[-1]["components"]["detector"]["phase"] == "running_unverified"


def test_preflight_refuses_existing_listener_without_spawning(tmp_path):
    sup, _, _, processes, _, free = fixture(tmp_path)
    free[5173] = False
    with pytest.raises(s.SupervisionError, match="occupied"):
        sup.preflight()
    assert not processes


def test_port_race_after_preflight_refuses_adoption(tmp_path):
    sup, _, _, processes, _, free = fixture(tmp_path)
    sup.preflight()
    free[8001] = False
    with pytest.raises(s.SupervisionError, match="occupied"):
        sup.step()
    assert not processes


def test_collector_waits_until_api_ready_and_reports_unverified(tmp_path):
    sup, clock, store, processes, ready, _ = fixture(tmp_path, "collector")
    sup.step()
    assert not processes
    clock.advance(10)
    ready["backend"] = True
    sup.step()
    assert len(processes) == 1 and processes[0].name == "collector"
    assert sup.phase == "running"
    assert store.states[-1]["components"]["collector"]["phase"] == "running_unverified"
    ready["backend"] = False
    sup.step()
    assert not processes[0].closed and sup.phase == "starting_or_degraded"


def test_collector_startup_times_out_without_api(tmp_path):
    sup, clock, _, processes, _, _ = fixture(tmp_path, "collector")
    clock.advance(s.STARTUP_TIMEOUT)
    with pytest.raises(s.SupervisionError, match="timed out"):
        sup.step()
    assert not processes


def test_failed_worker_restarts_only_after_backoff(tmp_path):
    sup, clock, _, processes, ready, _ = fixture(tmp_path)
    sup.step()
    ready["backend"] = ready["frontend"] = True
    sup.step()
    sup.step()
    detector = processes[-1]
    detector.code = 1
    sup.step()
    assert detector.closed
    count = len(processes)
    sup.step()
    assert len(processes) == count
    clock.advance(2)
    sup.step()
    assert processes[-1].name == "detector"
    assert len(processes) == count + 1
    assert not processes[0].closed and not processes[1].closed


def test_restart_budget_is_finite_even_on_clean_exit(tmp_path):
    sup, clock, _, processes, ready, _ = fixture(tmp_path, "collector")
    ready["backend"] = True
    sup.step()
    for _ in range(s.MAX_RESTARTS):
        processes[-1].code = 0
        sup.step()
        clock.advance(30)
        sup.step()
    processes[-1].code = 0
    with pytest.raises(s.SupervisionError, match="budget exhausted"):
        sup.step()
    assert len(processes) == 1 + s.MAX_RESTARTS


def test_readiness_timeout_closes_owned_backend(tmp_path):
    sup, clock, _, processes, _, _ = fixture(tmp_path)
    sup.step()
    sup.step()
    clock.advance(s.STARTUP_TIMEOUT)
    sup.step()
    assert processes[0].closed
    assert sup.components["backend"].phase == "backoff"


def test_no_restart_when_backend_readiness_recovers(tmp_path):
    sup, clock, _, processes, ready, _ = fixture(tmp_path)
    sup.step()
    sup.step()
    clock.advance(15)
    ready["backend"] = True
    sup.step()
    assert not processes[0].closed


def test_failed_backend_blocks_relaunch_of_dependent_worker(tmp_path):
    sup, clock, _, processes, ready, _ = fixture(tmp_path)
    sup.step()
    ready["backend"] = ready["frontend"] = True
    sup.step()
    processes[0].code = 3
    processes[2].code = 3
    ready["backend"] = False
    sup.step()
    clock.advance(30)
    sup.step()
    assert processes[-1].name == "backend"
    assert sup.components["detector"].phase == "waiting_api"


def test_shutdown_requests_and_closes_only_owned_processes(tmp_path):
    sup, _, store, processes, ready, _ = fixture(tmp_path)
    sup.step()
    ready["backend"] = True
    sup.step()
    unrelated = FakeProcess("unrelated", 999)
    sup.shutdown()
    assert all(p.closed and p.requested for p in processes)
    assert not unrelated.closed and not unrelated.requested
    assert all(c.process is None for c in sup.components.values())


def test_shutdown_does_not_wait_forever_for_unresponsive_worker(tmp_path):
    sup, clock, _, processes, _, _ = fixture(tmp_path)
    sup.step()
    processes[0].request_stop = lambda: None
    sup.shutdown()
    assert processes[0].closed and clock() >= s.STOP_GRACE
    assert clock() < s.STOP_GRACE + 1


def test_log_failure_stops_instead_of_silent_running(tmp_path):
    sup, _, _, processes, _, _ = fixture(tmp_path)
    sup.step()
    processes[0].logging_error = True
    with pytest.raises(s.SupervisionError, match="log writing failed"):
        sup.step()


def test_run_handles_requested_stop(tmp_path):
    sup, _, store, processes, _, _ = fixture(tmp_path)
    store.stop_requested = True
    assert sup.run() == 0
    assert store.states[-1]["phase"] == "stopped" and not processes


def test_run_fails_closed_on_conflicting_port(tmp_path):
    sup, _, store, processes, _, free = fixture(tmp_path)
    free[8001] = False
    assert sup.run() == 1
    assert store.states[-1]["phase"] == "failed" and not processes


@pytest.mark.parametrize("collector_id", [None, True, 0, -1, 2147483648, "7"])
def test_invalid_collector_id(collector_id):
    with pytest.raises(s.SupervisionError):
        s.check_collector_id(collector_id)


def test_privilege_boundaries():
    s.check_identity("stack", False)
    s.check_identity("collector", True)
    with pytest.raises(s.SupervisionError):
        s.check_identity("stack", True)
    with pytest.raises(s.SupervisionError):
        s.check_identity("collector", False)


@pytest.mark.parametrize("env", [{"CYBERNEX_DB_NAME":"cybernexrestore123"},
                                  {"CYBERNEX_DB_USER":"root"},
                                  {"CYBERNEX_DB_HOST":"192.0.2.1"},
                                  {"CYBERNEX_DB_PORT":"3307"}])
def test_source_env_cannot_target_restore_or_remote_database(env):
    with pytest.raises(s.SupervisionError):
        s.check_source_env(env)


def test_child_env_does_not_forward_privileged_credentials():
    source = {"CYBERNEX_DB_PASSWORD":"secret", "CYBERNEX_MIGRATION_PASSWORD":"password",
              "CYBERNEX_JWT_SECRET":"key", "CYBERNEX_VIRUSTOTAL_API_KEY":"secret",
              "CYBERNEX_DB_NAME":"cybernex_db", "PATH":"original"}
    assert s.sanitized_env(source) == {"CYBERNEX_DB_NAME":"cybernex_db","PATH":"original"}
    assert "CYBERNEX_DB_PASSWORD" in source


def test_state_scoped_to_root_and_profile(tmp_path):
    local = tmp_path / "private"
    a = s.path_for(tmp_path / "checkout", "stack", str(local))
    b = s.path_for(tmp_path / "checkout", "collector", str(local))
    c = s.path_for(tmp_path / "other", "stack", str(local))
    assert len({a,b,c}) == 3 and all(p.is_relative_to(local) for p in (a,b,c))


def test_request_id_cannot_escape_directory(tmp_path):
    store = s.StateStore(tmp_path / "private")
    with pytest.raises(s.SupervisionError):
        store.request_path("../stop")
    assert store.request_path("a"*32).parent == store.directory


def test_stop_requests_only_active_run_id(tmp_path, monkeypatch):
    store = s.StateStore(tmp_path / "private")
    monkeypatch.setattr(store, "status", lambda: {"active":True, "state":{"run_id":"a"*32}})
    assert store.stop()["stop_requested"]
    assert store.stopping("a"*32)
    assert not store.stopping("b"*32)


def test_stop_inactive_does_not_create_request(tmp_path, monkeypatch):
    store = s.StateStore(tmp_path / "private")
    monkeypatch.setattr(store, "status", lambda: {"active": False})
    assert not store.stop()["stop_requested"]
    assert not list(store.directory.glob("stop-*"))


def test_state_write_and_read(tmp_path):
    store = s.StateStore(tmp_path / "private")
    store.publish({"phase":"running", "run_id":"a"*32})
    assert store.read()["phase"] == "running"
    store.publish({"phase":"stopped"})
    assert store.read() == {"phase":"stopped"}


def test_bounded_logs_keep_only_current_and_previous(tmp_path):
    path = tmp_path / "test.log"
    log = BoundedLog(path, limit=4)
    log.write(b"abcdefghijk")
    assert path.read_bytes() == b"ijk"
    assert (tmp_path/"test.log.1").read_bytes() == b"efgh"
    assert len(list(tmp_path.iterdir())) == 2


def test_log_hardlink_is_not_appended(tmp_path):
    original = tmp_path / "original"
    original.write_bytes(b"untouched")
    linked = tmp_path / "test.log"
    try:
        os.link(original, linked)
    except OSError:
        pytest.skip("Local filesystem does not support hardlinks")
    with pytest.raises(OSError):
        BoundedLog(linked).write(b"change")
    assert original.read_bytes() == b"untouched"


def test_manual_worker_detection_only_reports_count(monkeypatch):
    monkeypatch.setattr(s, "require_windows", lambda: None)
    run = MagicMock(return_value=subprocess.CompletedProcess([],0,"1\n",""))
    monkeypatch.setattr(s.subprocess, "run", run)
    with pytest.raises(s.SupervisionError, match="manual worker"):
        s.check_manual_processes("collector")
    assert "collector" in run.call_args.args[0][-1]
    assert "Stop-Process" not in run.call_args.args[0][-1]


@pytest.mark.skipif(os.name != "nt", reason="Windows native process API")
def test_windows_native_owned_process_and_log(tmp_path):
    log = tmp_path / "native.log"
    process = WindowsJob([sys.executable, "-c", "print('native-supervisor-test')"],
                         Path.cwd(), s.sanitized_env(os.environ), log)
    try:
        until = time.monotonic() + 15
        while process.poll() is None and time.monotonic() < until:
            time.sleep(.1)
        assert process.poll() == 0
    finally:
        process.close()
    assert b"native-supervisor-test" in log.read_bytes()


@pytest.mark.skipif(os.name != "nt", reason="Windows native process API")
def test_windows_job_closes_real_descendant(tmp_path):
    import ctypes
    from ctypes import wintypes
    child_file = tmp_path / "child.pid"
    code = ("import subprocess,sys,time,pathlib;"
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']);"
            "pathlib.Path(sys.argv[1]).write_text(str(p.pid));time.sleep(60)")
    process = WindowsJob([sys.executable, "-c", code, str(child_file)], Path.cwd(),
                         s.sanitized_env(os.environ), tmp_path / "tree.log")
    handle = None
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE,wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        until = time.monotonic() + 15
        while not child_file.exists() and time.monotonic() < until:
            time.sleep(.1)
        assert child_file.exists()
        # Wait briefly if the filename exists before its contents are flushed.
        child = child_file.read_text()
        if not child:
            time.sleep(.1)
            child = child_file.read_text()
        handle = k.OpenProcess(0x00100000, False, int(child))
        assert handle and k.WaitForSingleObject(handle, 0) == 0x102
        process.close()
        assert k.WaitForSingleObject(handle, 5000) == 0
    finally:
        process.close()
        if handle:
            k.CloseHandle(handle)


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-process lock")
def test_windows_lock_refuses_second_process(tmp_path):
    path = tmp_path / "test.lock"
    lock = s.RunLock(path)
    assert lock.acquire()
    try:
        code = ("from app.local_supervision import RunLock;from pathlib import Path;import sys;"
                "lock=RunLock(Path(sys.argv[1]));sys.exit(9 if lock.acquire() else 0)")
        result = subprocess.run([sys.executable,"-c",code,str(path)], timeout=15)
        assert result.returncode == 0
    finally:
        lock.release()
