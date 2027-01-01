import os
import shutil
import subprocess
import sys

import pytest

from ... import __version__
from ...helpers.process import (
    popen_with_error_handling,
    prepare_subprocess_env,
    SUBPROCESS_ENV_REMOVE,
    SCRUB_ENV_NAMES,
    scrub_environment,
    restore_environment,
    get_env_var,
)


class TestPopenWithErrorHandling:
    @pytest.mark.skipif(not shutil.which("test"), reason='"test" binary is required')
    def test_simple(self):
        proc = popen_with_error_handling("test 1")
        assert proc.wait() == 0

    @pytest.mark.skipif(
        shutil.which("borg-foobar-test-notexist"), reason='"borg-foobar-test-notexist" binary exists (somehow?)'
    )
    def test_not_found(self):
        proc = popen_with_error_handling("borg-foobar-test-notexist 1234")
        assert proc is None

    @pytest.mark.parametrize("cmd", ('mismatched "quote', 'foo --bar="baz', ""))
    def test_bad_syntax(self, cmd):
        proc = popen_with_error_handling(cmd)
        assert proc is None

    def test_shell(self):
        with pytest.raises(AssertionError):
            popen_with_error_handling("", shell=True)


class TestPrepareSubprocessEnv:
    @pytest.mark.parametrize("name", SUBPROCESS_ENV_REMOVE)
    @pytest.mark.parametrize("system", (True, False))
    def test_removes_secrets_from_os_environ(self, monkeypatch, name, system):
        monkeypatch.setenv(name, "secret")
        assert name not in prepare_subprocess_env(system=system)

    def test_removes_secrets_from_given_env(self):
        env = {name: "secret" for name in SUBPROCESS_ENV_REMOVE}
        env["BORG_REPO"] = "/path/to/repo"
        result = prepare_subprocess_env(system=True, env=env)
        assert not set(result) & set(SUBPROCESS_ENV_REMOVE)
        assert result["BORG_REPO"] == "/path/to/repo"
        # the given env must not be modified
        assert env["BORG_PASSPHRASE"] == "secret"
        assert "BORG_VERSION" not in env

    def test_keeps_other_variables_and_sets_version(self, monkeypatch):
        monkeypatch.setenv("BORG_REPO", "/path/to/repo")
        monkeypatch.setenv("BORG_KEY_FILE", "/path/to/keyfile")
        monkeypatch.setenv("BORGSTORE_REST_USERNAME", "username")
        monkeypatch.setenv("HOME", "/home/user")
        env = prepare_subprocess_env(system=True)
        assert env["BORG_REPO"] == "/path/to/repo"
        assert env["BORG_KEY_FILE"] == "/path/to/keyfile"
        assert env["BORGSTORE_REST_USERNAME"] == "username"
        assert env["HOME"] == "/home/user"
        assert env["BORG_VERSION"] == __version__


class TestScrubEnvironment:
    def test_scrub_get_restore(self, monkeypatch):
        for name in SCRUB_ENV_NAMES:
            monkeypatch.setenv(name, f"secret-{name}")
        monkeypatch.setenv("BORG_REPO", "/path/to/repo")

        captured = scrub_environment()
        try:
            assert set(captured) == set(SCRUB_ENV_NAMES)
            for name in SCRUB_ENV_NAMES:
                assert name not in os.environ
                assert get_env_var(name) == f"secret-{name}"
            assert get_env_var("BORG_REPO") == "/path/to/repo"
            assert get_env_var("BORG_NOT_SET", "default") == "default"
        finally:
            restore_environment(captured)

        for name in SCRUB_ENV_NAMES:
            assert os.environ[name] == f"secret-{name}"
            assert get_env_var(name) == f"secret-{name}"

    def test_scrub_empty_environment(self, monkeypatch):
        for name in SCRUB_ENV_NAMES:
            monkeypatch.delenv(name, raising=False)
        captured = scrub_environment()
        assert captured == {}
        restore_environment(captured)
        for name in SCRUB_ENV_NAMES:
            assert name not in os.environ

    def test_passphrase_reads_scrubbed_value(self, monkeypatch):
        from ...helpers.passphrase import Passphrase

        monkeypatch.setenv("BORG_PASSPHRASE", "secret")
        captured = scrub_environment()
        try:
            assert Passphrase.env_passphrase() == "secret"
        finally:
            restore_environment(captured)

    @pytest.mark.skipif(
        not (sys.platform.startswith("linux") or sys.platform == "darwin"),
        reason="checks the process environment via /proc or ps",
    )
    def test_secret_not_visible_in_process_environment_or_inherited(self):
        script = r"""
import os
import subprocess
import sys

from borg.helpers.process import (
    SCRUB_ENV_NAMES,
    scrub_environment,
    restore_environment,
    get_env_var,
)

secret = os.environ["BORG_PASSPHRASE"]

def visible_in_process_environment():
    if sys.platform.startswith("linux"):
        with open("/proc/self/environ", "rb") as fd:
            return secret.encode() in fd.read()
    output = subprocess.check_output(["ps", "-E", "-p", str(os.getpid())])
    return secret.encode() in output

captured = scrub_environment()
assert set(captured) == set(SCRUB_ENV_NAMES)
assert get_env_var("BORG_PASSPHRASE") == secret
assert "BORG_PASSPHRASE" not in os.environ
assert not visible_in_process_environment()

child = subprocess.check_output(
    [sys.executable, "-c", "import os; print(os.environ.get('BORG_PASSPHRASE'))"]
)
assert child.strip() == b"None"

restore_environment(captured)
assert os.environ["BORG_PASSPHRASE"] == secret
assert get_env_var("BORG_PASSPHRASE") == secret
assert not visible_in_process_environment()
print("OK")
"""
        env = os.environ.copy()
        env["BORG_PASSPHRASE"] = "scrub-test-super-secret"
        env["BORG_NEW_PASSPHRASE"] = "scrub-test-super-secret"
        env["BORG_OTHER_PASSPHRASE"] = "scrub-test-super-secret"
        env["BORG_PASSCOMMAND"] = "echo scrub-test-super-secret"
        env["BORG_NEW_PASSCOMMAND"] = "echo scrub-test-super-secret"
        env["BORG_OTHER_PASSCOMMAND"] = "echo scrub-test-super-secret"
        result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "OK"

    def test_archiver_run_scrubs_and_restores(self, monkeypatch):
        from ...archiver import Archiver

        monkeypatch.setenv("BORG_PASSPHRASE", "secret")
        seen = {}

        def fake_do_version(self, args):
            seen["env"] = os.environ.get("BORG_PASSPHRASE")
            seen["captured"] = get_env_var("BORG_PASSPHRASE")

        monkeypatch.setattr(Archiver, "do_version", fake_do_version)
        archiver = Archiver()
        archiver.prerun_checks = lambda *args: None
        args = archiver.parse_args(["version"])
        archiver.run(args)

        assert seen == {"env": None, "captured": "secret"}
        assert os.environ["BORG_PASSPHRASE"] == "secret"
        assert get_env_var("BORG_PASSPHRASE") == "secret"
