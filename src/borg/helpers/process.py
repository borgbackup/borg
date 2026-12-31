import contextlib
import os
import shlex
import signal
import subprocess
import sys
import time
import threading
import traceback

from .. import __version__

from ..platformflags import is_win32
from ..logger import create_logger

logger = create_logger()

from ..helpers import EXIT_SUCCESS, EXIT_WARNING, EXIT_SIGNAL_BASE, Error


# Signals the background (grandchild) process uses to notify the foreground process that
# it has started up (or failed to start up), see daemonizing(). These are blocked across
# the fork in _daemonize() so that an early notification can not be delivered to the
# foreground before it is ready to wait for it - otherwise the globally installed signal
# handlers (see archiver.run) would raise at an unexpected, uncaught place.
DAEMONIZE_NOTIFY_SIGNALS = [
    sig for sig in (getattr(signal, name, None) for name in ("SIGTERM", "SIGHUP", "SIGINT")) if sig is not None
]
# The foreground process waits for the notify signals with signal.sigwait() (which, unlike
# signal.sigtimedwait(), is also available on macOS). To still honor the timeout, we arm a
# SIGALRM timer and wait for it as well, so it must be blocked and waited for, too.
# SIGALRM is not available on Windows (where daemonizing is not supported anyway).
DAEMONIZE_WAIT_SIGNALS = DAEMONIZE_NOTIFY_SIGNALS + ([signal.SIGALRM] if hasattr(signal, "SIGALRM") else [])


@contextlib.contextmanager
def _daemonize():
    from ..platform import get_process_id

    old_id = get_process_id()
    # Block the notify (and timeout) signals before forking, see DAEMONIZE_WAIT_SIGNALS.
    old_sigmask = signal.pthread_sigmask(signal.SIG_BLOCK, DAEMONIZE_WAIT_SIGNALS)
    pid = os.fork()
    if pid:
        # The foreground process keeps the notify signals blocked - daemonizing() waits
        # for them explicitly via signal.sigwait(), so it can not miss an early one.
        exit_code = EXIT_SUCCESS
        try:
            yield old_id, None
        except _ExitCodeException as e:
            exit_code = e.exit_code
        finally:
            logger.debug("Daemonizing: Foreground process (%s, %s, %s) is now dying." % old_id)
            os._exit(exit_code)
    # Background process: restore the original signal mask, we want normal handling here.
    signal.pthread_sigmask(signal.SIG_SETMASK, old_sigmask)
    os.setsid()
    pid = os.fork()
    if pid:
        os._exit(0)
    os.chdir("/")
    os.close(0)
    os.close(1)
    fd = os.open(os.devnull, os.O_RDWR)
    os.dup2(fd, 0)
    os.dup2(fd, 1)
    new_id = get_process_id()
    try:
        yield old_id, new_id
    finally:
        # Close / redirect stderr to /dev/null only now
        # for the case that we want to log something before yield returns.
        os.close(2)
        os.dup2(fd, 2)


def daemonize():
    """Detach the process from the controlling terminal and run in the background.

    Returns: old and new get_process_id tuples.
    """
    with _daemonize() as (old_id, new_id):
        return old_id, new_id


@contextlib.contextmanager
def daemonizing(*, timeout=5, show_rc=False):
    """Like daemonize(), but as a context manager.

    The with-body is executed in the background process,
    while the foreground process survives until the body is left
    or the given timeout is exceeded. In the latter case a warning is
    reported by the foreground.
    Context variable is (old_id, new_id) get_process_id tuples.
    An exception raised in the body is reported by the foreground
    as a warning as well as propagated outside the body in the background.
    In case of a warning, the foreground exits with exit code EXIT_WARNING
    instead of EXIT_SUCCESS.
    """
    with _daemonize() as (old_id, new_id):
        if new_id is None:
            # The original / parent process, waiting for a signal to die.
            logger.debug("Daemonizing: Foreground process (%s, %s, %s) is waiting for background process..." % old_id)
            exit_code = EXIT_SUCCESS
            # The notify signals are blocked since before the fork in _daemonize(), so we can
            # wait for them atomically here and will not miss an early signal from the background
            # process (which could otherwise be delivered before we are ready to wait for it and
            # then escape uncaught). See DAEMONIZE_WAIT_SIGNALS.
            sighup = getattr(signal, "SIGHUP", None)
            if timeout > 0:
                # Arm a timer so we don't wait forever if the background never signals us.
                # SIGALRM is blocked, too, so it does not run a handler but ends the sigwait().
                signal.setitimer(signal.ITIMER_REAL, timeout)
                try:
                    sig = signal.sigwait(DAEMONIZE_WAIT_SIGNALS)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)  # disarm
            else:
                sig = signal.SIGALRM  # no waiting: behave as if the timeout had elapsed
            if sig == signal.SIGALRM:
                # Timeout: the background process did not signal us in time.
                logger.warning("Daemonizing: Background process did not respond (timeout). Is it alive?")
                exit_code = EXIT_WARNING
            elif sig == signal.SIGTERM:
                # Normal termination; expected from grandchild, see 'os.kill()' below.
                pass
            elif sighup is not None and sig == sighup:
                # Background wants to indicate a problem; see 'os.kill()' below,
                # log message will come from grandchild.
                exit_code = EXIT_WARNING
            elif sig == signal.SIGINT:
                # Manual termination.
                logger.debug("Daemonizing: Foreground process (%s, %s, %s) received SIGINT." % old_id)
                exit_code = EXIT_SIGNAL_BASE + 2
            # Before terminating the foreground process, honor --show-rc by logging the rc here as well.
            # This is mostly a consistency fix and not very useful considering that the main action
            # happens in the daemon process.
            if show_rc:
                from ..helpers import do_show_rc

                do_show_rc(exit_code)
            # Don't call with-body, but die immediately!
            # return would be sufficient, but we want to pass the exit code.
            raise _ExitCodeException(exit_code)

        # The background / grandchild process.
        sig_to_foreground = signal.SIGTERM
        logger.debug("Daemonizing: Background process (%s, %s, %s) is starting..." % new_id)
        try:
            yield old_id, new_id
        except BaseException as e:
            sig_to_foreground = signal.SIGHUP
            logger.warning(
                "Daemonizing: Background process raised an exception while starting:\n"
                + "".join(traceback.format_exception(e.__class__, e, e.__traceback__))
            )
            raise e
        else:
            logger.debug("Daemonizing: Background process (%s, %s, %s) has started." % new_id)
        finally:
            try:
                os.kill(old_id[1], sig_to_foreground)
            except BaseException as e:
                logger.error(
                    "Daemonizing: Trying to kill the foreground process raised an exception:\n"
                    + "".join(traceback.format_exception(e.__class__, e, e.__traceback__))
                )


class _ExitCodeException(BaseException):
    def __init__(self, exit_code):
        self.exit_code = exit_code


class SignalException(BaseException):
    """Base class for all signal-based exceptions."""


class SigHup(SignalException):
    """Raised on SIGHUP signal."""


class SigTerm(SignalException):
    """Raised on SIGTERM signal."""


@contextlib.contextmanager
def signal_handler(sig, handler):
    """
    When entering the context, set up signal handler <handler> for signal <sig>.
    When leaving the context, restore the original signal handler.

    <sig> can be either a str (the name of a signal.SIGXXX attribute; it
    will not crash if the attribute name does not exist, as some names are platform
    specific) or an int (a signal number).

    <handler> is any handler value accepted by signal.signal(sig, handler).
    """
    if isinstance(sig, str):
        sig = getattr(signal, sig, None)
    if sig is not None:
        orig_handler = signal.signal(sig, handler)
    try:
        yield
    finally:
        if sig is not None:
            signal.signal(sig, orig_handler)


def raising_signal_handler(exc_cls):
    def handler(sig_no, frame):
        # setting SIG_IGN avoids that an incoming second signal of this
        # kind would raise a 2nd exception while we still process the
        # exception handler for exc_cls for the 1st signal.
        signal.signal(sig_no, signal.SIG_IGN)
        raise exc_cls

    return handler


class SigIntManager:
    def __init__(self):
        self._sig_int_triggered = False
        self.ctx = signal_handler("SIGINT", self.handler)
        self.debounce_interval = 20000000  # ns
        self.last = None  # monotonic time when we last processed SIGINT

    def __bool__(self):
        # this will be True (and stay True) after the first Ctrl-C/SIGINT
        return self._sig_int_triggered

    def handler(self, sig_no, stack):
        # Ignore a SIGINT if it comes too quickly after the last one, e.g. because it
        # was caused by the same Ctrl-C key press and a parent process forwarded it to us.
        # This can easily happen for the pyinstaller-made binaries because the bootloader
        # process and the borg process are in same process group (see #8155), but maybe also
        # under other circumstances.
        now = time.monotonic_ns()
        if self.last is None:  # first SIGINT
            self.last = now
            self._sig_int_triggered = True
        elif now - self.last >= self.debounce_interval:  # second SIGINT
            # restore the original signal handler for the 3rd+ SIGINT -
            # this implies that this handler here loses control!
            self.__exit__(None, None, None)
            # handle 2nd SIGINT like the default handler would do it:
            raise KeyboardInterrupt  # python docs say this might show up at an arbitrary place.

    def __enter__(self):
        self.ctx.__enter__()

    def __exit__(self, exception_type, exception_value, traceback):
        # restore the original ctrl-c handler, so the next ctrl-c / SIGINT does the normal thing:
        if self.ctx:
            self.ctx.__exit__(exception_type, exception_value, traceback)
            self.ctx = None


# global flag which might trigger some special behaviour on first ctrl-c / SIGINT.
sig_int = SigIntManager()


def ignore_sigint():
    """
    Ignore SIGINT (see also issue #6912).

    Ctrl-C will send a SIGINT to both the main process (borg) and subprocesses
    (e.g., ssh for remote ssh:// repositories), but often we do not want the subprocess
    to be killed (e.g., because it is still needed to shut down borg cleanly).

    To avoid this, use: Popen(..., preexec_fn=ignore_sigint)
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def popen_with_error_handling(cmd_line: str, log_prefix="", **kwargs):
    """
    Handle typical errors raised by subprocess.Popen. Return None if an error occurred,
    otherwise return the Popen object.

    *cmd_line* is split using shlex (e.g. 'gzip -9' => ['gzip', '-9']).

    Log messages will be prefixed with *log_prefix*; if set, it should end with a space
    (e.g. log_prefix='--some-option: ').

    Does not change the exit code.
    """
    assert not kwargs.get("shell"), "Sorry pal, shell mode is a no-no"
    try:
        command = shlex.split(cmd_line)
        if not command:
            raise ValueError("an empty command line is not permitted")
    except ValueError as ve:
        logger.error("%s%s", log_prefix, ve)
        return
    logger.debug("%scommand line: %s", log_prefix, command)
    try:
        return subprocess.Popen(command, **kwargs)  # nosec B603
    except FileNotFoundError:
        logger.error("%sexecutable not found: %s", log_prefix, command[0])
        return
    except PermissionError:
        logger.error("%spermission denied: %s", log_prefix, command[0])
        return


def is_terminal(fd=sys.stdout):
    return hasattr(fd, "isatty") and fd.isatty() and (not is_win32 or "ANSICON" in os.environ)


# Environment variables that prepare_subprocess_env() removes from the environment of subprocesses.
# The passphrases and the borgstore REST password are secrets, the commands given in the
# *_PASSCOMMAND variables often embed secrets or paths to them. The *_FD variables refer to file
# descriptors that the subprocess does not inherit (Popen closes them), so they would be dangling and
# misleading there.
SUBPROCESS_ENV_REMOVE = (
    "BORG_PASSPHRASE",
    "BORG_NEW_PASSPHRASE",
    "BORG_OTHER_PASSPHRASE",
    "BORG_PASSCOMMAND",
    "BORG_NEW_PASSCOMMAND",
    "BORG_OTHER_PASSCOMMAND",
    "BORG_PASSPHRASE_FD",
    "BORG_NEW_PASSPHRASE_FD",
    "BORG_OTHER_PASSPHRASE_FD",
    "BORGSTORE_REST_PASSWORD",
)

# Secrets read from the process environment at startup. scrub_environment() removes them from
# os.environ and wipes their bytes from the process environment block, so they cannot be read via
# /proc/PID/environ or ps and are not inherited by child processes.
SCRUB_ENV_NAMES = (
    "BORG_PASSPHRASE",
    "BORG_NEW_PASSPHRASE",
    "BORG_OTHER_PASSPHRASE",
    "BORG_PASSCOMMAND",
    "BORG_NEW_PASSCOMMAND",
    "BORG_OTHER_PASSCOMMAND",
)

# Values scrubbed from os.environ, kept in process memory for get_env_var() and restored at exit.
_scrubbed_env: dict[str, str] = {}


def get_env_var(name, default=None):
    """Read an environment variable, including a value scrubbed from os.environ at startup."""
    if name in _scrubbed_env:
        return _scrubbed_env[name]
    return os.environ.get(name, default)


def _wipe_environ_pointers(names):
    """Wipe scrubbed variables through the process environ pointer array (macOS, BSD)."""
    import ctypes

    libc = ctypes.CDLL(None)
    if sys.platform == "darwin":
        _NSGetEnviron = libc._NSGetEnviron
        _NSGetEnviron.restype = ctypes.POINTER(ctypes.c_void_p)
        env_ptr = _NSGetEnviron().contents
        env_arr = ctypes.cast(env_ptr, ctypes.POINTER(ctypes.c_void_p))
    else:
        env_ptr = ctypes.c_void_p.in_dll(libc, "environ")
        env_arr = ctypes.cast(env_ptr.value, ctypes.POINTER(ctypes.c_void_p))
    prefixes = tuple(name.encode() + b"=" for name in names)
    matched = set()
    i = 0
    while env_arr[i]:
        ptr = env_arr[i]
        raw = ctypes.string_at(ptr)
        if raw.startswith(prefixes):
            # Wipe the string, then unlink its slot below. Unlinking ourselves means unsetenv()
            # never has to match an already wiped name (which would leave an empty entry in the
            # environ array on freebsd).
            ctypes.memset(ptr, 0, len(raw))
            matched.add(i)
        i += 1
    if matched:
        # Remove the matched pointers from the NULL-terminated environ array, shifting the rest.
        read = write = 0
        while env_arr[read]:
            if read not in matched:
                env_arr[write] = env_arr[read]
                write += 1
            read += 1
        env_arr[write] = None


def _environ_linux_to_wipe(names):
    """Find scrubbed variables inside the kernel-provided environment block (Linux)."""
    import ctypes

    with open("/proc/self/stat", "rb") as fd:
        stat = fd.read()
    # fields[0] is field 3 (state); env_start and env_end are fields 50 and 51.
    fields = stat.rsplit(b")", 1)[1].split()
    env_start = int(fields[50 - 3])
    env_end = int(fields[51 - 3])
    if env_end <= env_start:
        return []
    size = env_end - env_start
    region = ctypes.string_at(env_start, size)
    with open("/proc/self/environ", "rb") as fd:
        proc_environ = fd.read()
    # Only write when the computed region is exactly what /proc/self/environ reports, so a wrong
    # address can never be touched.
    if region != proc_environ:
        return []
    prefixes = tuple(name.encode() + b"=" for name in names)
    targets = []
    pos = 0
    while pos < size:
        end = region.find(b"\0", pos)
        if end < 0:
            end = size
        if region[pos:end].startswith(prefixes):
            targets.append((env_start + pos, end - pos))
        pos = end + 1
    return targets


def scrub_environment(names=SCRUB_ENV_NAMES):
    """Remove secret variables from os.environ and wipe them from the process environment block.

    Returns a dict of the captured values. get_env_var() reads them while they are scrubbed;
    restore_environment() puts them back into os.environ (as heap copies, leaving the wiped
    process environment block clean).
    """
    captured = {name: os.environ[name] for name in names if name in os.environ}
    if not captured:
        return captured
    targets = []
    try:
        if sys.platform.startswith("linux"):
            targets = _environ_linux_to_wipe(captured)
        elif sys.platform == "darwin" or sys.platform.startswith(("freebsd", "netbsd", "openbsd")):
            # macOS and BSD can free a setenv()-allocated string on unsetenv(), so wipe and unlink
            # the entries before os.environ.pop() runs; the pop's unsetenv() then finds no matching
            # entry and only removes the keys from the Python mapping.
            _wipe_environ_pointers(captured)
    except Exception:
        # Wiping is best effort (defense in depth); removing the variables from os.environ below
        # still keeps child processes from inheriting them.
        logger.debug("Could not wipe process environment block", exc_info=True)
    for name, value in captured.items():
        _scrubbed_env[name] = value
        os.environ.pop(name, None)
    if targets:
        # Linux: pop() unsetenv() already unlinked the entries; overwrite the kernel environment
        # block to erase the secret bytes still visible through /proc/PID/environ.
        try:
            import ctypes

            for address, size in targets:
                ctypes.memset(address, 0, size)
        except Exception:
            logger.debug("Could not wipe process environment block", exc_info=True)
    return captured


def restore_environment(captured):
    """Restore values captured by scrub_environment() into os.environ."""
    for name in captured:
        _scrubbed_env.pop(name, None)
    os.environ.update(captured)


def prepare_subprocess_env(system, env=None):
    """
    Prepare the environment for a subprocess we are going to create.

    :param system: True for preparing to invoke system-installed binaries,
                   False for stuff inside the PyInstaller environment (like borg, python).
    :param env: optionally provide an environment dict here. If not given, defaults to os.environ.
    :return: a modified copy of the environment.
    """
    env = dict(env if env is not None else os.environ)
    if system:
        # a pyinstaller binary's bootloader modifies LD_LIBRARY_PATH=/tmp/_MEIXXXXXX,
        # but we do not want that system binaries (like ssh or other) pick up
        # (non-matching) libraries from there.
        # thus we install the original LDLP, before pyinstaller has modified it:
        lp_key = "LD_LIBRARY_PATH"
        lp_orig = env.get(lp_key + "_ORIG")  # pyinstaller >= 20160820 / v3.2.1 has this
        if lp_orig is not None:
            env[lp_key] = lp_orig
        else:
            # We get here in 2 cases:
            # 1. when not running a pyinstaller-made binary.
            #    in this case, we must not kill LDLP.
            # 2. when running a pyinstaller-made binary and there was no LDLP
            #    in the original env (in this case, the pyinstaller bootloader
            #    does *not* put ..._ORIG into the env either).
            #    in this case, we must kill LDLP.
            #    We can recognize this via sys.frozen and sys._MEIPASS being set.
            lp = env.get(lp_key)
            if lp is not None and getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
                env.pop(lp_key)
    # security: do not give secrets (and things only meaningful in this process) to the subprocess
    for name in SUBPROCESS_ENV_REMOVE:
        env.pop(name, None)
    # for information, give borg version to the subprocess
    env["BORG_VERSION"] = __version__
    return env


@contextlib.contextmanager
def create_filter_process(cmd, stream, stream_close, inbound=True):
    if cmd:
        # put a filter process between stream and us (e.g. a [de]compression command)
        # inbound: <stream> --> filter --> us
        # outbound: us --> filter --> <stream>
        filter_stream = stream
        filter_stream_close = stream_close
        env = prepare_subprocess_env(system=True)
        # There is no deadlock potential here (the subprocess docs warn about this), because
        # communication with the process is a one-way road, i.e. the process can never block
        # for us to do something while we block on the process for something different.
        if inbound:
            proc = popen_with_error_handling(
                cmd,
                stdout=subprocess.PIPE,
                stdin=filter_stream,
                log_prefix="filter-process: ",
                env=env,
                preexec_fn=None if is_win32 else ignore_sigint,
            )
        else:
            proc = popen_with_error_handling(
                cmd,
                stdin=subprocess.PIPE,
                stdout=filter_stream,
                log_prefix="filter-process: ",
                env=env,
                preexec_fn=None if is_win32 else ignore_sigint,
            )
        if not proc:
            raise Error(f"filter {cmd}: process creation failed")
        stream = proc.stdout if inbound else proc.stdin
        # inbound: do not close the pipe (this is the task of the filter process [== writer])
        # outbound: close the pipe, otherwise the filter process would not notice when we are done.
        stream_close = not inbound

    try:
        yield stream

    except Exception:
        # something went wrong with processing the stream by borg
        logger.debug("Exception, killing the filter...")
        if cmd:
            proc.kill()
        borg_succeeded = False
        raise
    else:
        borg_succeeded = True
    finally:
        if stream_close:
            stream.close()

        if cmd:
            logger.debug("Done, waiting for filter to die...")
            rc = proc.wait()
            logger.debug("filter cmd exited with code %d", rc)
            if filter_stream_close:
                filter_stream.close()
            if borg_succeeded and rc:
                # if borg did not succeed, we know that we killed the filter process
                raise Error("filter %s failed, rc=%d" % (cmd, rc))


class ThreadRunner:
    def __init__(self, sleep_interval, target, *args, **kwargs):
        """
        Initialize the ThreadRunner with a target function and its arguments.

        :param sleep_interval: The interval (in seconds) to sleep between executions of the target function.
        :param target: The target function to be run in the thread.
        :param args: The positional arguments to be passed to the target function.
        :param kwargs: The keyword arguments to be passed to the target function.
        """
        self._target = target
        self._args = args
        self._kwargs = kwargs
        self._sleep_interval = sleep_interval
        self._thread = None
        self._keep_running = threading.Event()
        self._keep_running.set()

    def _run_with_termination(self):
        """
        Wrapper function to check if the thread should keep running.
        """
        while self._keep_running.is_set():
            self._target(*self._args, **self._kwargs)
            # sleep up to self._sleep_interval, but end the sleep early if we shall not keep running:
            count = 1000
            micro_sleep = float(self._sleep_interval) / count
            while self._keep_running.is_set() and count > 0:
                time.sleep(micro_sleep)
                count -= 1

    def start(self):
        """
        Start the thread.
        """
        self._thread = threading.Thread(target=self._run_with_termination)
        self._thread.start()

    def terminate(self):
        """
        Signal the thread to stop and wait for it to finish.
        """
        if self._thread is not None:
            self._keep_running.clear()
            self._thread.join()
