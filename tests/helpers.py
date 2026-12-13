"""Shared helpers. Every sensitive sample is assembled at runtime so that the
test sources themselves stay clean under publish-guard's own rules."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin" / "publish-guard"
FIXTURES = ROOT / "tests" / "fixtures"
sys.path.insert(0, str(ROOT))

# ---- synthetic leaks -----------------------------------------------------------------------

AT = "@"
PRIVATE_EMAIL = "jane.doe" + AT + "corp-mail.io"
NOREPLY_EMAIL = "1234+someone" + AT + "users.noreply.github.com"
DOC_EMAIL = "someone" + AT + "example.com"
PRIVATE_IPV4 = ".".join(["10", "24", "35", "46"])
DOC_IPV4 = ".".join(["192", "0", "2", "10"])
LOOPBACK_IPV4 = ".".join(["127", "0", "0", "1"])
GLOBAL_IPV6 = ":".join(["2606", "4700", "4700", "", "1111"])
DOC_IPV6 = ":".join(["2001", "db8", "", "1"])
UUID = "-".join(["123e4567", "e89b", "12d3", "a456", "426614174000"])
KEY_HEADER = "-----BEGIN RSA " + "PRIVATE" + " KEY-----"
GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 4
AWS_KEY = "AK" + "IA" + "ZQ3X" + "7F2K9P4L1M8N"
SLACK_TOKEN = "xo" + "xb-" + "1234567890-abcdefghij"
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0" + "." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r"
SSH_PUBLIC = "ssh-" + "ed25519 " + "AAAA" + "C3NzaC1lZDI1NTE5AAAAIGb9kX7cQ2Lr8vYpWm3nTq0sDf4jHk"
ASSIGNMENT = "pass" + "word = " + "Tr0ub4dor-and-3"
PLACEHOLDER_ASSIGNMENT = "pass" + "word = " + "changeme"
BEARER_HEADER = "Authorization: " + "Bea" + "rer " + "abcDEF1234567890ghiJKL"

COMPANY = "byte" + "dance"
COMPANY_DOMAIN = "code." + "by" + "ted" + ".org"
TOOL = "fei" + "shu"
TOOL_WORD = "la" + "rk"
CJK_COMPANY = "字" + "节"
APP_ID = "cli" + "_" + "a1b2c3d4" * 2

PERSONAL_TERM = "zorblax" + "quinn"
PERSONAL_HOST = "build" + "box-" + "77"

ALL_GENERIC = [PRIVATE_EMAIL, PRIVATE_IPV4, GLOBAL_IPV6, UUID, KEY_HEADER, GITHUB_TOKEN,
               AWS_KEY, SLACK_TOKEN, JWT, SSH_PUBLIC, ASSIGNMENT, BEARER_HEADER]
ALL_ENTERPRISE = [COMPANY, COMPANY_DOMAIN, TOOL, TOOL_WORD, CJK_COMPANY, APP_ID]


def secret_values():
    """Raw values that must never appear in any output."""
    return [PRIVATE_EMAIL, PRIVATE_IPV4, GLOBAL_IPV6, UUID, GITHUB_TOKEN, AWS_KEY, SLACK_TOKEN,
            JWT, "Tr0ub4dor-and-3", "abcDEF1234567890ghiJKL", PERSONAL_TERM, PERSONAL_HOST, APP_ID]


# ---- environment ---------------------------------------------------------------------------


class TempRepoCase(unittest.TestCase):
    """Creates an isolated HOME and git repository per test."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pg-test-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.env = dict(os.environ)
        for key in list(self.env):
            if key.startswith(("GIT_", "PUBLISH_GUARD", "GITHUB_")) or key == "XDG_CONFIG_HOME":
                del self.env[key]
        self.env.update({
            "HOME": str(self.home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": NOREPLY_EMAIL,
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": NOREPLY_EMAIL,
            "LC_ALL": "C.UTF-8",
        })
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.git("config", "commit.gpgsign", "false")

    def tearDown(self):
        shutil.rmtree(str(self.tmp), ignore_errors=True)

    def git(self, *args, cwd=None, env=None):
        result = subprocess.run(["git"] + list(args), cwd=str(cwd or self.repo), env=env or self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode != 0:
            raise AssertionError("git {} failed: {}".format(args, result.stderr.decode()))
        return result.stdout.decode().strip()

    def write(self, relative, content, mode="w"):
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def commit(self, message="change", env=None):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message, env=env)
        return self.git("rev-parse", "HEAD")

    def run_cli(self, *args, cwd=None, env=None, stdin=None):
        result = subprocess.run([sys.executable, str(BIN)] + list(args), cwd=str(cwd or self.repo),
                                env=env or self.env, input=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        return result.returncode, result.stdout, result.stderr

    def assertNoSecrets(self, *outputs):
        joined = "\n".join(outputs)
        for value in secret_values():
            self.assertNotIn(value, joined)
