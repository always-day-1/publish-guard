"""End-to-end tests: run bin/publish-guard as a subprocess against real git repositories."""

import json
import os
import subprocess
import unittest

from tests import helpers as h


class CliTest(h.TempRepoCase):
    def leaky_repo(self):
        self.write("README.md", "clean\n")
        self.commit("init")
        self.write("notes/leak.md", "line one\ncontact " + h.PRIVATE_EMAIL + "\n")
        self.write("hosts/" + h.PRIVATE_IPV4 + ".txt", "")
        self.commit("add notes " + h.GITHUB_TOKEN)

    def test_exit_codes_redaction_and_scope_note(self):
        self.leaky_repo()
        code, out, err = self.run_cli("--initial")
        self.assertEqual(code, 1)
        self.assertIn("notes/leak.md:2: email address [generic.email]", err)
        self.assertIn("hosts/<redacted>.txt: IPv4 address [generic.ipv4] in path name", err)
        self.assertIn(":message:1: API token [generic.token]", err)
        self.assertIn("does NOT guarantee 100% coverage", out)
        self.assertIn("不保证 100% 覆盖个人信息", out)
        self.assertNoSecrets(out, err)

        code, out, _ = self.run_cli("--no-fail", "--initial")
        self.assertEqual(code, 0)

        clean = h.TempRepoCase("run")
        clean.setUp()
        try:
            clean.write("a.txt", "hello\n")
            clean.commit("clean")
            code, out, err = clean.run_cli("--initial")
            self.assertEqual(code, 0, err)
            self.assertIn("publish-guard: 0 hit(s)", out)
        finally:
            clean.tearDown()

    def test_configuration_errors_exit_2(self):
        self.write(".publish-guard.yaml", "bogus: 1\n")
        code, _, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("configuration error", err)
        code, _, err = self.run_cli("--rules", str(self.tmp / "missing.yaml"))
        self.assertEqual(code, 2)

    def test_github_annotations_and_step_summary(self):
        self.leaky_repo()
        summary = self.tmp / "summary.md"
        code, out, err = self.run_cli("--initial", "--format", "github", "--summary-file", str(summary))
        self.assertEqual(code, 1)
        self.assertIn("::error file=notes/leak.md,line=2,title=publish-guard::notes/leak.md:2: email address", out)
        redacted = [line for line in out.splitlines() if "<redacted>" in line]
        self.assertTrue(redacted)
        self.assertTrue(all("file=" not in line for line in redacted))
        text = summary.read_text(encoding="utf-8")
        self.assertIn("## publish-guard: ", text)
        self.assertIn("does NOT guarantee 100% coverage", text)
        self.assertNoSecrets(out, err, text)

    def test_text_mode_scans_only_the_text(self):
        self.leaky_repo()
        body = self.tmp / "body.md"
        body.write_text("Ping me at " + h.PRIVATE_EMAIL + "\n", encoding="utf-8")
        code, out, err = self.run_cli("--pr-title", "Fix " + h.COMPANY + " login", "--pr-body-file", str(body))
        self.assertEqual(code, 1)
        self.assertIn("pr:title:1: enterprise name", err)
        self.assertIn("pr:body:1: email address", err)
        self.assertNotIn("notes/leak.md", err)
        self.assertNoSecrets(out, err)
        code, _, _ = self.run_cli("--scan-text", "all good")
        self.assertEqual(code, 0)

    def github_env(self, event_name, event):
        event_path = self.tmp / "event.json"
        event_path.write_text(json.dumps(event), encoding="utf-8")
        output = self.tmp / "output.txt"
        summary = self.tmp / "summary.md"
        personal = self.tmp / "ci-rules.yaml"
        personal.write_text("extra_terms:\n  - " + h.PERSONAL_TERM + "\n", encoding="utf-8")
        env = dict(self.env, GITHUB_EVENT_NAME=event_name, GITHUB_EVENT_PATH=str(event_path),
                   GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary),
                   PUBLISH_GUARD_RULES=str(personal))
        return env, output, summary

    def test_github_pull_request_event(self):
        self.write("old.env", h.ASSIGNMENT + "\n")
        self.commit("old leak")
        os.remove(str(self.repo / "old.env"))
        base = self.commit("cleanup")
        self.git("checkout", "-q", "-b", "feature")
        self.write("feature.txt", "feature\n")
        head = self.commit("feature " + h.SLACK_TOKEN)
        event = {"pull_request": {"title": "Add feature", "body": "Thanks " + h.PERSONAL_TERM,
                                  "base": {"sha": base}, "head": {"sha": head}}}
        env, output, summary = self.github_env("pull_request", event)
        code, out, err = self.run_cli("--github", env=env)
        self.assertEqual(code, 1, err)
        self.assertIn("::error title=publish-guard::pr:body:1: personal rule", out)
        self.assertIn(":message:1: API token", out)
        self.assertNotIn("credential assignment", out)  # pre-existing history is out of range
        self.assertIn("1 commits", out)
        self.assertNotIn("user.term", out)
        self.assertEqual(output.read_text().strip(), "hits=2")
        text = summary.read_text(encoding="utf-8")
        self.assertIn("Pull request: commits in base..head", text)
        self.assertIn("| Personal rule files | 1 |", text)
        self.assertNoSecrets(out, err, text)

        env, output, _ = self.github_env("pull_request", event)
        code, out, _ = self.run_cli("--github", "--github-history", "none", env=env)
        self.assertEqual(code, 1, out)
        self.assertIn("pr:body:1: personal rule", out)
        self.assertNotIn(":message:", out)
        code, out, _ = self.run_cli("--github", "--no-pr-metadata", "--github-history", "none", env=env)
        self.assertEqual(code, 0, out)

    def test_github_push_event(self):
        self.write("a.txt", "a\n")
        before = self.commit("one")
        self.write("b.txt", h.UUID + "\n")
        after = self.commit("two")
        env, output, _ = self.github_env("push", {"before": before, "after": after, "ref": "refs/heads/main",
                                                  "repository": {"default_branch": "main"}})
        code, out, err = self.run_cli("--github", env=env)
        self.assertEqual(code, 1, err)
        self.assertIn("1 commits", out)
        self.assertEqual(output.read_text().strip(), "hits=3")  # worktree + index + history
        env, _, _ = self.github_env("push", {"before": "0" * 40, "after": after})
        code, out, _ = self.run_cli("--github", env=env)
        self.assertIn("2 commits", out)

    def test_pre_push_hook(self):
        remote = self.tmp / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.tmp)
        self.git("remote", "add", "origin", str(remote))
        hooks = self.repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "pre-push").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        code, _, err = self.run_cli("install-hook")
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        code, out, _ = self.run_cli("install-hook", "--force")
        self.assertEqual(code, 0, out)
        self.assertTrue(any(name.startswith("pre-push.backup-") for name in os.listdir(str(hooks))))
        code, out, _ = self.run_cli("install-hook")
        self.assertEqual(code, 0, out)  # re-install over our own hook is fine

        self.write("a.txt", "clean\n")
        self.commit("clean")
        self.git("push", "-q", "origin", "main")

        self.write("b.txt", "server " + h.PRIVATE_IPV4 + "\n")
        self.commit("leak")
        result = subprocess.run(["git", "push", "origin", "main"], cwd=str(self.repo), env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[publish-guard] BLOCKED", result.stderr)
        self.assertIn("b.txt:1: IPv4 address", result.stderr)
        self.assertNoSecrets(result.stdout, result.stderr)
        remote_head = self.git("rev-parse", "main", cwd=remote)
        self.assertNotEqual(remote_head, self.git("rev-parse", "HEAD"))

        # Personal rules from ~/.config/publish-guard/personal.yaml are honoured by the hook.
        self.git("reset", "-q", "--hard", "HEAD~1")
        config = self.home / ".config" / "publish-guard"
        config.mkdir(parents=True)
        (config / "personal.yaml").write_text("extra_terms: [" + h.PERSONAL_HOST + "]\n", encoding="utf-8")
        self.write("c.txt", "deployed on " + h.PERSONAL_HOST + "\n")
        self.commit("host")
        result = subprocess.run(["git", "push", "origin", "main"], cwd=str(self.repo), env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("c.txt:1: personal rule", result.stderr)
        self.assertNoSecrets(result.stdout, result.stderr)

    def test_list_rules_hides_personal_rules(self):
        personal = self.tmp / "p.yaml"
        personal.write_text("extra_terms: [" + h.PERSONAL_TERM + "]\n", encoding="utf-8")
        code, out, _ = self.run_cli("list-rules", "--rules", str(personal))
        self.assertEqual(code, 0)
        self.assertIn("generic.email", out)
        self.assertIn("personal rules: 1", out)
        self.assertNotIn(h.PERSONAL_TERM, out)
        self.assertNotIn(str(personal), out)


class SelfScanTest(unittest.TestCase):
    def test_repository_passes_its_own_gate(self):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("PUBLISH_GUARD", "GITHUB_"))}
        args = ["--root", str(h.ROOT), "--no-user-rules"]
        if not (h.ROOT / ".git").exists():
            args.append("--no-index")
        result = subprocess.run([os.sys.executable, str(h.BIN)] + args, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
