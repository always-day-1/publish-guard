import os
import unittest

from tests import helpers as h
from publish_guard.config import build_ruleset
from publish_guard.scanner import Scanner, link_escapes


class ScanTest(h.TempRepoCase):
    def scanner(self, **kwargs):
        kwargs.setdefault("use_user_rules", False)
        kwargs.setdefault("environ", {})
        scanner = Scanner(build_ruleset(self.repo, **kwargs), self.repo)
        self.addCleanup(scanner.close)
        return scanner

    def hits(self, scanner):
        return sorted((hit.source, hit.location, hit.line, hit.rule.id) for hit in scanner.hits)

    def test_worktree_content_names_symlinks_and_encodings(self):
        self.write("clean.txt", "nothing to see\n")
        self.write("notes/leak.md", "line one\ncontact " + h.PRIVATE_EMAIL + "\n")
        self.write("utf16.txt", ("token " + h.GITHUB_TOKEN + "\n").encode("utf-16"))
        self.write("utf16le.txt", ("id " + h.UUID + "\n").encode("utf-16-le"))
        self.write(h.PRIVATE_IPV4 + ".log", "")
        os.symlink("/etc/hostname", str(self.repo / "outside"))
        os.symlink("clean.txt", str(self.repo / "inside"))
        self.write(".git/should-not-be-scanned", h.PRIVATE_EMAIL)
        scanner = self.scanner()
        scanner.scan_worktree()
        found = {(hit.location, hit.rule.id) for hit in scanner.hits}
        self.assertIn(("notes/leak.md", "generic.email"), found)
        self.assertIn(("utf16.txt", "generic.token"), found)
        self.assertIn(("utf16le.txt", "generic.uuid"), found)
        self.assertIn((h.PRIVATE_IPV4 + ".log", "generic.ipv4"), found)
        self.assertIn(("outside", "structure.symlink-outside"), found)
        self.assertNotIn("inside", {location for location, _ in found})
        self.assertFalse(any(".git" in location for location, _ in found))
        line = [hit.line for hit in scanner.hits if hit.location == "notes/leak.md"]
        self.assertEqual(line, [2])

    def test_skip_dirs_and_allow_paths(self):
        self.write(".publish-guard.yaml", "skip_dirs: [vendor]\nallow_paths:\n  - path: docs/**\n"
                                          "    rules: [generic.uuid]\n")
        self.write("vendor/x.txt", h.PRIVATE_EMAIL)
        self.write("docs/a.md", h.UUID + "\n" + h.PRIVATE_EMAIL)
        scanner = self.scanner()
        scanner.scan_worktree()
        self.assertEqual([(hit.location, hit.rule.id) for hit in scanner.hits], [("docs/a.md", "generic.email")])

    def test_index_detects_staged_content_and_submodules(self):
        self.write("b.txt", "base\n")
        commit = self.commit("first")
        self.write("a.txt", "token " + h.AWS_KEY)
        self.git("add", "a.txt")
        os.remove(str(self.repo / "a.txt"))
        self.git("update-index", "--add", "--cacheinfo", "160000," + commit + ",vendored")
        scanner = self.scanner()
        scanner.scan_index()
        found = {(hit.location, hit.rule.id) for hit in scanner.hits}
        self.assertIn(("index:a.txt", "generic.token"), found)
        self.assertIn(("index:vendored", "structure.submodule"), found)

    def test_history_finds_removed_secrets_identities_and_messages(self):
        self.write("config.env", h.ASSIGNMENT + "\n")
        first = self.commit("add config")
        self.write("config.env", "pass" + "word = placeholder\n")
        self.commit("remove secret")
        env = dict(self.env, GIT_AUTHOR_EMAIL=h.PRIVATE_EMAIL, GIT_AUTHOR_NAME=h.PERSONAL_TERM)
        self.write("b.txt", "fine\n")
        self.commit("mention " + h.SLACK_TOKEN, env=env)
        self.write("c.txt", "fine\n")
        self.commit("third", env=dict(self.env, GIT_COMMITTER_EMAIL="not-an-email"))
        personal = self.tmp / "personal.yaml"
        personal.write_text("extra_terms: [" + h.PERSONAL_TERM + "]\n", encoding="utf-8")

        scanner = self.scanner(rule_files=[str(personal)])
        scanner.scan_history("HEAD")
        rules = {(hit.location.split(":", 1)[1], hit.rule.id) for hit in scanner.hits}
        self.assertIn(("config.env", "generic.credential-assignment"), rules)
        self.assertIn(("author email", "generic.email"), rules)
        self.assertTrue(any(loc == "author name" and rid.startswith("user.") for loc, rid in rules))
        self.assertIn(("message", "generic.token"), rules)
        self.assertIn(("committer email", "identity.invalid-email"), rules)
        self.assertEqual(scanner.counts["commits"], 4)

        partial = self.scanner(rule_files=[str(personal)])
        partial.scan_history("HEAD", [first])
        partial_rules = {hit.rule.id for hit in partial.hits}
        self.assertNotIn("generic.credential-assignment", partial_rules)
        self.assertEqual(partial.counts["commits"], 3)

    def test_history_reports_a_leak_once_across_commits(self):
        self.write("leak.txt", h.UUID + "\n")
        self.commit("one")
        for index in range(3):
            self.write("other{}.txt".format(index), "x")
            self.commit("more")
        scanner = self.scanner()
        scanner.scan_history("HEAD")
        self.assertEqual(len([hit for hit in scanner.hits if hit.rule.id == "generic.uuid"]), 1)

    def test_history_symlink_escape(self):
        os.symlink("../../outside", str(self.repo / "link"))
        self.commit("link")
        scanner = self.scanner()
        scanner.scan_history("HEAD")
        self.assertIn("structure.symlink-outside", {hit.rule.id for hit in scanner.hits})

    def test_link_escapes(self):
        self.assertTrue(link_escapes("a/b", "/etc/passwd"))
        self.assertTrue(link_escapes("a/b", "../../x"))
        self.assertFalse(link_escapes("a/b", "../x"))
        self.assertFalse(link_escapes("a/b", "c"))


if __name__ == "__main__":
    unittest.main()
