"""Windows-only owned process trees, with no process-name/PID-based killing."""
import ctypes
import os
from pathlib import Path
import subprocess
import stat
import threading
from ctypes import wintypes


class JobError(RuntimeError):
    pass


def regular_file(path):
    """Fail closed on existing linked/special runtime files."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return False
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
        raise OSError("Linked or non-regular runtime file.")
    return True


class BoundedLog:
    """Append bytes to a local log, keeping at most one previous segment."""
    def __init__(self, path, limit=2 * 1024 * 1024):
        self.path = Path(path)
        self.previous = self.path.with_suffix(self.path.suffix + ".1")
        self.limit = limit
        if limit < 1:
            raise ValueError("Invalid log limit")

    def write(self, data):
        data = memoryview(data)
        while data:
            exists = regular_file(self.path)
            size = self.path.stat().st_size if exists else 0
            if size >= self.limit:
                regular_file(self.previous)
                os.replace(self.path, self.previous)
                size = 0
                exists = False
            end = min(len(data), self.limit - size)
            with self.path.open("ab" if exists else "xb") as stream:
                if os.fstat(stream.fileno()).st_nlink != 1:
                    raise OSError("Linked log file.")
                stream.write(data[:end])
            data = data[end:]


class WindowsJob:
    """Create a suspended root already assigned to its job, then resume it.

    Each job has a non-inheritable handle held only by the supervisor. Closing
    the handle kills descendants, including those of shell/venv launchers.
    """

    def __init__(self, args, cwd, env, log_path):
        if os.name != "nt":
            raise JobError("Owned process supervision requires Windows.")
        import msvcrt

        DWORD, HANDLE, BOOL = wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL
        SIZE = ctypes.c_size_t
        ULONG_PTR = ctypes.c_size_t
        LPVOID = ctypes.c_void_p

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", DWORD), ("MinimumWorkingSetSize", SIZE),
                ("MaximumWorkingSetSize", SIZE), ("ActiveProcessLimit", DWORD),
                ("Affinity", ULONG_PTR), ("PriorityClass", DWORD),
                ("SchedulingClass", DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(x, ctypes.c_ulonglong) for x in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BasicLimits),
                        ("IoInfo", IoCounters), ("ProcessMemoryLimit", SIZE),
                        ("JobMemoryLimit", SIZE), ("PeakProcessMemoryUsed", SIZE),
                        ("PeakJobMemoryUsed", SIZE)]

        class StartupInfo(ctypes.Structure):
            _fields_ = [
                ("cb", DWORD), ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD),
                ("dwYSize", DWORD), ("dwXCountChars", DWORD),
                ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
                ("dwFlags", DWORD), ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD), ("lpReserved2", LPVOID),
                ("hStdInput", HANDLE), ("hStdOutput", HANDLE), ("hStdError", HANDLE),
            ]

        class StartupInfoEx(ctypes.Structure):
            _fields_ = [("StartupInfo", StartupInfo), ("lpAttributeList", LPVOID)]

        class ProcessInfo(ctypes.Structure):
            _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                        ("dwProcessId", DWORD), ("dwThreadId", DWORD)]

        self.kernel = k = ctypes.WinDLL("kernel32", use_last_error=True)
        signatures = {
            "CreateJobObjectW": ([LPVOID, wintypes.LPCWSTR], HANDLE),
            "SetInformationJobObject": ([HANDLE, ctypes.c_int, LPVOID, DWORD], BOOL),
            "TerminateJobObject": ([HANDLE, wintypes.UINT], BOOL),
            "CloseHandle": ([HANDLE], BOOL),
            "WaitForSingleObject": ([HANDLE, DWORD], DWORD),
            "GetExitCodeProcess": ([HANDLE, ctypes.POINTER(DWORD)], BOOL),
            "ResumeThread": ([HANDLE], DWORD),
            "GenerateConsoleCtrlEvent": ([DWORD, DWORD], BOOL),
            "InitializeProcThreadAttributeList": ([LPVOID, DWORD, DWORD, ctypes.POINTER(SIZE)], BOOL),
            "UpdateProcThreadAttribute": ([LPVOID, DWORD, ULONG_PTR, LPVOID, SIZE, LPVOID, LPVOID], BOOL),
            "DeleteProcThreadAttributeList": ([LPVOID], None),
            "CreateProcessW": ([wintypes.LPCWSTR, wintypes.LPWSTR, LPVOID, LPVOID, BOOL,
                                DWORD, LPVOID, wintypes.LPCWSTR, LPVOID,
                                ctypes.POINTER(ProcessInfo)], BOOL),
        }
        for name, (argtypes, restype) in signatures.items():
            f = getattr(k, name)
            f.argtypes, f.restype = argtypes, restype

        def checked(ok, operation):
            if not ok:
                raise JobError(f"{operation} failed (Windows error {ctypes.get_last_error()}).")

        self.job = self.process = None
        self.pid = None
        self.logging_error = False
        self._reader = None
        self._closed = False
        read_fd = write_fd = None
        attributes_initialized = False
        attr_buffer = None
        pi = ProcessInfo()
        try:
            self.job = k.CreateJobObjectW(None, None)
            checked(self.job, "CreateJobObject")
            limits = ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
            checked(k.SetInformationJobObject(self.job, 9, ctypes.byref(limits),
                                              ctypes.sizeof(limits)), "SetInformationJobObject")
            read_fd, write_fd = os.pipe()
            with open(os.devnull, "rb") as null:
                stdin_handle = msvcrt.get_osfhandle(null.fileno())
                out_handle = msvcrt.get_osfhandle(write_fd)
                os.set_handle_inheritable(stdin_handle, True)
                os.set_handle_inheritable(out_handle, True)
                try:
                    # Explicit inheritance list prevents unrelated handles leaking.
                    handle_list = (HANDLE * 2)(stdin_handle, out_handle)
                    size = SIZE()
                    k.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
                    checked(size.value, "Size process attributes")
                    attr_buffer = ctypes.create_string_buffer(size.value)
                    checked(k.InitializeProcThreadAttributeList(attr_buffer, 2, 0, ctypes.byref(size)),
                            "Initialize process attributes")
                    attributes_initialized = True
                    checked(k.UpdateProcThreadAttribute(attr_buffer, 0, 0x20002,
                                                        ctypes.byref(handle_list), ctypes.sizeof(handle_list),
                                                        None, None), "Set inherited handles")
                    # Windows 10+ assigns this job before the child can execute.
                    job_list = (HANDLE * 1)(self.job)
                    checked(k.UpdateProcThreadAttribute(attr_buffer, 0, 0x2000D,
                                                        ctypes.byref(job_list), ctypes.sizeof(job_list),
                                                        None, None), "Set process job list")
                    startup = StartupInfoEx()
                    startup.StartupInfo.cb = ctypes.sizeof(startup)
                    startup.StartupInfo.dwFlags = 0x100  # STARTF_USESTDHANDLES
                    startup.StartupInfo.hStdInput = stdin_handle
                    startup.StartupInfo.hStdOutput = out_handle
                    startup.StartupInfo.hStdError = out_handle
                    startup.lpAttributeList = ctypes.cast(attr_buffer, LPVOID)
                    command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
                    block = ctypes.create_unicode_buffer(
                        "\0".join(f"{key}={env[key]}" for key in sorted(env, key=str.upper)) + "\0\0")
                    flags = 0x00000004 | 0x00000200 | 0x00000400 | 0x00080000
                    checked(k.CreateProcessW(args[0], command_line, None, None, True, flags,
                                             ctypes.cast(block, LPVOID), str(cwd),
                                             ctypes.byref(startup), ctypes.byref(pi)), "CreateProcess")
                    self.process, self.pid = pi.hProcess, int(pi.dwProcessId)
                finally:
                    os.set_handle_inheritable(stdin_handle, False)
                    os.set_handle_inheritable(out_handle, False)
            if k.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                raise JobError(f"ResumeThread failed (Windows error {ctypes.get_last_error()}).")
            os.close(write_fd)
            write_fd = None
            log = BoundedLog(log_path)

            def drain(fd):
                with os.fdopen(fd, "rb", buffering=0) as stream:
                    try:
                        while True:
                            data = stream.read(16384)
                            if not data:
                                break
                            if not self.logging_error:
                                try:
                                    log.write(data)
                                except OSError:
                                    self.logging_error = True
                    except OSError:
                        self.logging_error = True

            self._reader = threading.Thread(target=drain, args=(read_fd,), daemon=True)
            self._reader.start()
            read_fd = None
        except BaseException:
            # A created root belongs to the non-inheritable owned job.
            self.close()
            raise
        finally:
            if pi.hThread:
                k.CloseHandle(pi.hThread)
            if attributes_initialized:
                k.DeleteProcThreadAttributeList(attr_buffer)
            for fd in (read_fd, write_fd):
                if fd is not None:
                    os.close(fd)

    def poll(self):
        result = self.kernel.WaitForSingleObject(self.process, 0)
        if result == 0x102:
            return None
        if result != 0:
            raise JobError("Could not check owned process state.")
        code = wintypes.DWORD()
        if not self.kernel.GetExitCodeProcess(self.process, ctypes.byref(code)):
            raise JobError("Could not read owned process exit code.")
        return int(code.value)

    def request_stop(self):
        if self.poll() is None:
            # This can fail without a shared console (e.g. scheduled logon).
            # The supervisor then closes the owned job after its grace period.
            self.kernel.GenerateConsoleCtrlEvent(1, self.pid)

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self.job:
            self.kernel.TerminateJobObject(self.job, 1)
            self.kernel.CloseHandle(self.job)
            self.job = None
        if self.process:
            self.kernel.WaitForSingleObject(self.process, 5000)
            self.kernel.CloseHandle(self.process)
            self.process = None
        if self._reader is not None:
            self._reader.join(timeout=5)
