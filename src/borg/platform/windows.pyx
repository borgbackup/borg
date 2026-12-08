import ctypes
import ctypes.wintypes
import errno as errno_mod
import msvcrt
import os

from .base import SyncFile as BaseSyncFile
from .base import MountEntry


# Win32 API constants for CreateFileW
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_WRITE_DATA = 0x00000002
FILE_WRITE_ATTRIBUTES = 0x00000100
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
CREATE_NEW = 1
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_FLAG_WRITE_THROUGH = 0x80000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
ERROR_INVALID_FUNCTION = 1
ERROR_ACCESS_DENIED = 5
ERROR_NOT_SUPPORTED = 50
ERROR_FILE_EXISTS = 80
ERROR_INVALID_PARAMETER = 87


PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259

# a FILETIME counts 100ns intervals since 1601-01-01, our timestamps count ns since 1970-01-01.
FILETIME_EPOCH_OFFSET_NS = 11644473600 * 1000000000
# SetFileTime gives a special meaning to 0 ("do not change") and to all bits set
# ("do not update this timestamp for this handle any more"), so avoid these values.
FILETIME_MIN, FILETIME_MAX = 1, 0xFFFFFFFFFFFFFFFE


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_CreateFileW = _kernel32.CreateFileW
_CreateFileW.restype = ctypes.wintypes.HANDLE
_CreateFileW.argtypes = [
    ctypes.wintypes.LPCWSTR,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.HANDLE,
]
_CloseHandle = _kernel32.CloseHandle
_CloseHandle.restype = ctypes.wintypes.BOOL
_CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
_SetFileTime = _kernel32.SetFileTime
_SetFileTime.restype = ctypes.wintypes.BOOL
_SetFileTime.argtypes = [
    ctypes.wintypes.HANDLE,
    ctypes.POINTER(ctypes.wintypes.FILETIME),
    ctypes.POINTER(ctypes.wintypes.FILETIME),
    ctypes.POINTER(ctypes.wintypes.FILETIME),
]
_OpenProcess = _kernel32.OpenProcess
_OpenProcess.restype = ctypes.wintypes.HANDLE
_OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
_GetExitCodeProcess = _kernel32.GetExitCodeProcess
_GetExitCodeProcess.restype = ctypes.wintypes.BOOL
_GetExitCodeProcess.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
_FlushFileBuffers = _kernel32.FlushFileBuffers
_FlushFileBuffers.restype = ctypes.wintypes.BOOL
_FlushFileBuffers.argtypes = [ctypes.wintypes.HANDLE]

INVALID_HANDLE_VALUE = ctypes.wintypes.HANDLE(-1).value


class SyncFile(BaseSyncFile):
    """
    Windows SyncFile using FILE_FLAG_WRITE_THROUGH for data durability.

    FILE_FLAG_WRITE_THROUGH instructs Windows to write through any intermediate
    cache and go directly to disk, providing data durability guarantees similar
    to fdatasync/F_FULLFSYNC on POSIX/macOS systems.

    When an already-open fd is provided, falls back to base implementation.
    """

    def __init__(self, path, *, fd=None, binary=False):
        if fd is not None:
            # An already-opened fd was provided (e.g., from SaveFile via mkstemp).
            # We cannot change its flags, so fall back to the base implementation.
            super().__init__(path, fd=fd, binary=binary)
            return

        self.path = path
        handle = _CreateFileW(
            str(path),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            None,
            CREATE_NEW,  # fail if file exists, matching Python's 'x' mode
            FILE_FLAG_WRITE_THROUGH | FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            if error == ERROR_FILE_EXISTS:
                raise FileExistsError(errno_mod.EEXIST, os.strerror(errno_mod.EEXIST), str(path))
            raise ctypes.WinError(error)

        try:
            oflags = os.O_BINARY if binary else os.O_TEXT
            c_fd = msvcrt.open_osfhandle(handle, oflags)
        except Exception:
            _CloseHandle(handle)
            raise

        try:
            mode = "r+b" if binary else "r+"
            self.f = os.fdopen(c_fd, mode=mode)
        except Exception:
            os.close(c_fd)  # Also closes the underlying Windows handle
            raise
        self.fd = self.f.fileno()

    def sync(self):
        """Flush and sync to persistent storage.

        With FILE_FLAG_WRITE_THROUGH, writes already go to stable storage.
        We still call os.fsync (FlushFileBuffers) for belt-and-suspenders safety.
        """
        self.f.flush()
        os.fsync(self.fd)


def _ns_to_filetime(ns):
    """Convert a timestamp in ns since 1970-01-01 to a Win32 FILETIME."""
    ft = (ns + FILETIME_EPOCH_OFFSET_NS) // 100
    # clamp to what a FILETIME can express (borg timestamps have a much wider range).
    ft = min(max(ft, FILETIME_MIN), FILETIME_MAX)
    return ctypes.wintypes.FILETIME(ft & 0xFFFFFFFF, ft >> 32)


def set_times(path, *, atime_ns, mtime_ns, birthtime_ns=None, fd=None, follow_symlinks=True):
    """
    Set the timestamps of *path* (or of the open file descriptor *fd*, if given).

    Uses SetFileTime rather than os.utime, because os.utime on Windows can neither work on
    a file descriptor nor on a symlink itself, nor can it set the birthtime (creation time).

    Raises OSError if the timestamps could not be set.
    """
    if fd is not None:
        handle, close_handle = msvcrt.get_osfhandle(fd), False
    else:
        # FILE_FLAG_BACKUP_SEMANTICS is required to get a handle for a directory.
        flags = FILE_FLAG_BACKUP_SEMANTICS
        if not follow_symlinks:
            flags |= FILE_FLAG_OPEN_REPARSE_POINT
        handle = _CreateFileW(
            str(path),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
        if handle == INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
        close_handle = True
    try:
        atime = _ns_to_filetime(atime_ns)
        mtime = _ns_to_filetime(mtime_ns)
        birthtime = _ns_to_filetime(birthtime_ns) if birthtime_ns is not None else None
        if not _SetFileTime(
            handle, ctypes.byref(birthtime) if birthtime is not None else None, ctypes.byref(atime), ctypes.byref(mtime)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if close_handle:
            _CloseHandle(handle)


def getosusername():
    """Return the OS username."""
    return os.getlogin()


def process_alive(host, pid, thread):
    """
    Check whether the (host, pid, thread_id) combination corresponds to a process potentially alive.

    If the process is local, then this will be accurate. If the process is not local, then this
    always returns True, since there is no real way to check.
    """
    from . import get_hostid

    hostid = get_hostid()
    assert isinstance(host, str)
    assert isinstance(hostid, str)
    assert isinstance(pid, int)
    assert isinstance(thread, int)

    if host != hostid:
        return True

    if thread != 0:
        # Currently, thread is always 0; if we ever decide to set this to a non-zero value,
        # this code needs to be revisited to do a sensible thing.
        return True

    return local_pid_alive(pid)


def local_pid_alive(pid):
    """Return whether *pid* is alive."""
    # If the process can be opened (or access is denied because it belongs to
    # another/elevated user), the process is alive.
    handle = _OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if handle:
        try:
            exit_code = ctypes.wintypes.DWORD()
            # Note: an exit code of 259 is indistinguishable from STILL_ACTIVE, so a process
            # that exited with 259 is treated as alive (safe side; borg never exits with 259)
            if _GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return True
        finally:
            _CloseHandle(handle)
    if ctypes.get_last_error() == ERROR_ACCESS_DENIED:
        return True
    return False


def list_mounts():
    """See platform.base.list_mounts, Windows implementation: the volumes mounted on drive letters.

    A file system mounted on a directory (a WinFsp directory mountpoint is a junction pointing to the
    volume) is not found this way, there is no API to enumerate these mountpoints.
    """
    buf = ctypes.create_unicode_buffer(1024)
    length = _kernel32.GetLogicalDriveStringsW(len(buf) - 1, buf)
    if not length:
        raise ctypes.WinError(ctypes.get_last_error())
    entries = []
    for root in buf[:length].split("\0"):  # e.g. "C:\\", "X:\\" - GetVolumeInformationW needs the backslash
        if not root:
            continue
        label = ctypes.create_unicode_buffer(ctypes.wintypes.MAX_PATH + 1)
        fsname = ctypes.create_unicode_buffer(ctypes.wintypes.MAX_PATH + 1)
        if not _kernel32.GetVolumeInformationW(root, label, len(label), None, None, None, fsname, len(fsname)):
            continue  # e.g. a drive without media or a disconnected network drive
        entries.append(MountEntry(label.value, fsname.value, root.rstrip("\\")))
    return entries


def sync_dir(path):
    """Sync a directory to persistent storage on Windows using FlushFileBuffers.

    Ignores ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER,
    and ERROR_ACCESS_DENIED from FlushFileBuffers (e.g., as may be returned by
    FAT/exFAT, SMB/Samba shares, or volume roots).
    """
    handle = _CreateFileW(
        str(path),
        FILE_WRITE_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not _FlushFileBuffers(handle):
            err = ctypes.get_last_error()
            # Some filesystems (FAT/exFAT, SMB/Samba shares, volume roots) reject directory
            # buffer flushes with these codes; ERROR_ACCESS_DENIED is also ignored defensively.
            if err not in (
                ERROR_INVALID_FUNCTION,
                ERROR_ACCESS_DENIED,
                ERROR_NOT_SUPPORTED,
                ERROR_INVALID_PARAMETER,
            ):
                raise ctypes.WinError(err)
    finally:
        _CloseHandle(handle)
