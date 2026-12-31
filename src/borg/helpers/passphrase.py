import getpass
import os
import shlex
import subprocess
import sys
import textwrap

from . import bin_to_hex
from . import Error
from . import yes
from . import prepare_subprocess_env
from . import get_env_var
from . import signal_handler, raising_signal_handler

from ..logger import create_logger

logger = create_logger()


class NoPassphraseFailure(Error):
    """Cannot acquire a passphrase: {}."""

    exit_mcode = 50


class PasscommandFailure(Error):
    """Passcommand supplied in BORG_PASSCOMMAND failed: {}."""

    exit_mcode = 51


class PassphraseWrong(Error):
    """Passphrase supplied in BORG_PASSPHRASE, by BORG_PASSCOMMAND, or via BORG_PASSPHRASE_FD is incorrect."""

    exit_mcode = 52


class PasswordRetriesExceeded(Error):
    """Exceeded the maximum password retries."""

    exit_mcode = 53


class Passphrase(str):
    @classmethod
    def _check_ambiguity(cls, vars):
        set_vars = [v for v in vars if get_env_var(v) is not None]
        if len(set_vars) > 1:
            raise Error("More than one passphrase environment variable is set: " + ", ".join(set_vars))

    @staticmethod
    def _env_var_name(name, other=False, new=False):
        # There are three independent groups of passphrase environment variables:
        # BORG_* (the repository's passphrase), BORG_OTHER_* (the --other-repo passphrase) and
        # BORG_NEW_* (a new passphrase to be set, e.g. by "borg key change-passphrase").
        if other and new:
            raise ValueError("Only one of 'other' and 'new' may be true.")
        prefix = "BORG_OTHER_" if other else "BORG_NEW_" if new else "BORG_"
        return prefix + name

    @classmethod
    def _env_passphrase(cls, env_var, default=None):
        passphrase = get_env_var(env_var, default)
        if passphrase is not None:
            return cls(passphrase)

    @classmethod
    def env_passphrase(cls, default=None, other=False, new=False):
        # the group's variables are mutually exclusive (but independent of the other groups).
        cls._check_ambiguity(
            [cls._env_var_name(name, other=other, new=new) for name in ("PASSPHRASE", "PASSCOMMAND", "PASSPHRASE_FD")]
        )
        passphrase = cls._env_passphrase(cls._env_var_name("PASSPHRASE", other=other, new=new), default)
        if passphrase is not None:
            return passphrase
        passphrase = cls.env_passcommand(other=other, new=new)
        if passphrase is not None:
            return passphrase
        passphrase = cls.fd_passphrase(other=other, new=new)
        if passphrase is not None:
            return passphrase

    @classmethod
    def env_passcommand(cls, default=None, other=False, new=False):
        env_var = cls._env_var_name("PASSCOMMAND", other=other, new=new)
        passcommand = get_env_var(env_var, None)
        if passcommand is not None:
            # passcommand is a system command (not inside pyinstaller env)
            env = prepare_subprocess_env(system=True)
            try:
                passphrase = subprocess.check_output(shlex.split(passcommand), text=True, env=env)  # nosec B603
            except (subprocess.CalledProcessError, FileNotFoundError) as e:
                raise PasscommandFailure(e)
            return cls(passphrase.rstrip("\n"))

    @classmethod
    def fd_passphrase(cls, other=False, new=False):
        env_var = cls._env_var_name("PASSPHRASE_FD", other=other, new=new)
        try:
            fd = int(get_env_var(env_var))
        except (ValueError, TypeError):
            return None
        with os.fdopen(fd, mode="r") as f:
            passphrase = f.read()
        return cls(passphrase.rstrip("\n"))

    @classmethod
    def getpass(cls, prompt):
        try:
            # While a command runs, borg installs a SIGINT handler that only remembers that Ctrl-C
            # was pressed. While we wait for a passphrase here, there is nothing to finish in an
            # orderly way, so let Ctrl-C / SIGINT abort right away, same as for yes(), see #8521.
            with signal_handler("SIGINT", raising_signal_handler(KeyboardInterrupt)):
                pw = getpass.getpass(prompt)
        except EOFError:
            if prompt:
                print()  # avoid err msg appearing right of prompt
            msg = []
            for env_var in "BORG_PASSPHRASE", "BORG_PASSCOMMAND":
                env_var_set = get_env_var(env_var) is not None
                msg.append("{} is {}.".format(env_var, "set" if env_var_set else "not set"))
            msg.append("Interactive password query failed.")
            raise NoPassphraseFailure(" ".join(msg)) from None
        else:
            return cls(pw)

    @classmethod
    def verification(cls, passphrase):
        msg = "Do you want your passphrase to be displayed for verification? [yN]: "
        if yes(
            msg,
            retry_msg=msg,
            invalid_msg="Invalid answer, try again.",
            retry=True,
            env_var_override="BORG_DISPLAY_PASSPHRASE",
        ):
            pw_msg = textwrap.dedent(
                f"""\
            Your passphrase (between double-quotes): "{passphrase}"
            Make sure the passphrase displayed above is exactly what you wanted.
            Your passphrase (UTF-8 encoding in hex): {bin_to_hex(passphrase.encode("utf-8"))}
            It is recommended to keep the UTF-8 encoding in hex together with the passphrase in a safe place.
            In case you should ever run into passphrase issues, it could sometimes help debug them.
            """
            )
            print(pw_msg, file=sys.stderr)

    @staticmethod
    def display_debug_info(passphrase):
        def fmt_var(env_var):
            env_var_value = get_env_var(env_var)
            if env_var_value is not None:
                return f'{env_var} = "{env_var_value}"'
            else:
                return f"# {env_var} is not set"

        if os.environ.get("BORG_DEBUG_PASSPHRASE") == "YES":
            passphrase_info = textwrap.dedent(
                f"""\
                Incorrect passphrase!
                Passphrase used (between double-quotes): "{passphrase}"
                Same, UTF-8 encoded, in hex: {bin_to_hex(passphrase.encode('utf-8'))}
                Relevant Environment Variables:
                {fmt_var("BORG_PASSPHRASE")}
                {fmt_var("BORG_PASSCOMMAND")}
                {fmt_var("BORG_PASSPHRASE_FD")}
                {fmt_var("BORG_NEW_PASSPHRASE")}
                {fmt_var("BORG_NEW_PASSCOMMAND")}
                {fmt_var("BORG_NEW_PASSPHRASE_FD")}
                {fmt_var("BORG_OTHER_PASSPHRASE")}
                {fmt_var("BORG_OTHER_PASSCOMMAND")}
                {fmt_var("BORG_OTHER_PASSPHRASE_FD")}
                """
            )
            print(passphrase_info, file=sys.stderr)

    @classmethod
    def new(cls, allow_empty=False):
        # the BORG_NEW_* group is checked first; if none of its variables is set, fall back to the
        # regular BORG_* group (documented behavior, see the environment variable docs).
        passphrase = cls.env_passphrase(new=True)
        if passphrase is not None:
            return passphrase
        passphrase = cls.env_passphrase()
        if passphrase is not None:
            return passphrase
        for retry in range(1, 11):
            passphrase = cls.getpass("Enter new passphrase: ")
            if allow_empty or passphrase:
                passphrase2 = cls.getpass("Enter same passphrase again: ")
                if passphrase == passphrase2:
                    cls.verification(passphrase)
                    logger.info("Remember your passphrase. Your data will be inaccessible without it.")
                    return passphrase
                else:
                    print("Passphrases do not match", file=sys.stderr)
            else:
                print("Passphrase must not be blank", file=sys.stderr)
        else:
            raise PasswordRetriesExceeded

    def __repr__(self):
        return '<Passphrase "***hidden***">'
