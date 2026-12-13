import os
from pathlib import Path
import tempfile
import unittest

from tests import helpers as h
from publish_guard.config import ConfigError, build_ruleset, user_rules_path
from publish_guard.scanner import Matcher

ENTERPRISE = "byte" + "dance"


def rules(root, **kwargs):
    kwargs.setdefault("use_user_rules", False)
    kwargs.setdefault("environ", {})
    return build_ruleset(root, **kwargs)


class GenericPresetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.matcher = Matcher(rules(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, text):
        return sorted({rule.id for rule, _ in self.matcher.findings(text)})

    def test_positive_samples(self):
        expected = {
            h.PRIVATE_EMAIL: "generic.email",
            h.PRIVATE_IPV4: "generic.ipv4",
            h.GLOBAL_IPV6: "generic.ipv6",
            h.UUID: "generic.uuid",
            h.KEY_HEADER: "generic.key-material",
            h.GITHUB_TOKEN: "generic.token",
            h.AWS_KEY: "generic.token",
            h.SLACK_TOKEN: "generic.token",
            h.JWT: "generic.token",
            h.SSH_PUBLIC: "generic.token",
            h.ASSIGNMENT: "generic.credential-assignment",
            h.BEARER_HEADER: "generic.credential-assignment",
        }
        for sample, rule_id in expected.items():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, self.ids("x " + sample + " y"))

    def test_safe_samples(self):
        safe = [h.NOREPLY_EMAIL, h.DOC_EMAIL, h.DOC_IPV4, h.LOOPBACK_IPV4, h.DOC_IPV6, "::1",
                h.PLACEHOLDER_ASSIGNMENT, "pass" + "word: ${{ secrets.TOKEN }}",
                "api" + "_key = os.environ['X']", "version 1.2.3", "12:30:45", "a[1:2]",
                "999.1.1.1", "private key material", "no" + "reply" + AT() + "github.com"]
        for sample in safe:
            with self.subTest(sample=sample):
                self.assertEqual(self.ids(sample), [])

    def test_line_numbers(self):
        text = "clean\nclean\n" + h.PRIVATE_EMAIL + "\n" + h.UUID
        self.assertEqual([(rule.id, line) for rule, line in self.matcher.findings(text)],
                         [("generic.email", 3), ("generic.uuid", 4)])

    def test_redact(self):
        redacted = self.matcher.redact("dir:" + h.PRIVATE_EMAIL + " /file\x07")
        self.assertEqual(redacted, "dir:<redacted> /file\\x07")


def AT():
    return "@"


class EnterprisePresetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_fixture_lines(self):
        matcher = Matcher(rules(self.tmp.name))
        lines = (h.FIXTURES / "enterprise-samples.txt").read_text(encoding="utf-8").splitlines()
        for line in lines[1:]:
            ids = {rule.id for rule, _ in matcher.findings(line)}
            with self.subTest(line=line.split(":")[0]):
                if line.startswith("negative"):
                    self.assertEqual(ids, set())
                else:
                    self.assertTrue(any(rule_id.startswith(ENTERPRISE + ".") for rule_id in ids), ids)

    def test_generic_only(self):
        matcher = Matcher(rules(self.tmp.name, presets="generic"))
        self.assertEqual(matcher.findings(" ".join(h.ALL_ENTERPRISE)), [])

    def test_unknown_preset(self):
        with self.assertRaises(ConfigError):
            rules(self.tmp.name, presets="nope")


class LayeringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_personal_rules_from_file_env_and_home(self):
        personal = self.write("p.yaml", "extra_terms:\n  - " + h.PERSONAL_TERM + "\n")
        second = self.write("q.yaml", "extra_regexes:\n  - '" + h.PERSONAL_HOST.replace("-", "[-_]") + "'\n")
        home = self.root / "home"
        (home / "publish-guard").mkdir(parents=True)
        (home / "publish-guard" / "personal.yaml").write_text(
            "extra_terms:\n  - term: qwfpgj\n    word: true\n", encoding="utf-8")
        environ = {"PUBLISH_GUARD_RULES": second, "XDG_CONFIG_HOME": str(home)}
        self.assertEqual(user_rules_path(environ), str(home / "publish-guard" / "personal.yaml"))
        ruleset = build_ruleset(self.root, rule_files=[personal], environ=environ)
        matcher = Matcher(ruleset)
        text = "\n".join([h.PERSONAL_TERM, h.PERSONAL_HOST, "x qwfpgj y", "qwfpgjzz"])
        self.assertEqual([line for _, line in matcher.findings(text)], [1, 2, 3])
        self.assertTrue(all(rule.public_label() == "personal rule" for rule, _ in matcher.findings(text)))
        disabled = build_ruleset(self.root, rule_files=[], environ=environ, use_user_rules=False)
        self.assertEqual(len(Matcher(disabled).findings(text)), 1)  # env file still applies

    def test_repo_allowances_never_cover_personal_rules(self):
        self.write(".publish-guard.yaml",
                   "allow_paths:\n  - '**'\n  - docs/**\nallow_values:\n  - value: " + h.PERSONAL_TERM + "\n")
        personal = self.write("p.yaml", "extra_terms: [" + h.PERSONAL_TERM + "]\n")
        ruleset = build_ruleset(self.root, rule_files=[personal], environ={}, use_user_rules=False)
        matcher = Matcher(ruleset)
        rule = [rule for rule, _ in matcher.findings(h.PERSONAL_TERM)]
        self.assertEqual(len(rule), 1)
        self.assertFalse(ruleset.path_allowed("docs/a.md", rule[0]))
        generic = [r for r in ruleset.rules if r.id == "generic.email"][0]
        self.assertTrue(ruleset.path_allowed("docs/a.md", generic))

    def test_scoped_allowances(self):
        self.write(".publish-guard.yaml", "\n".join([
            "presets: generic," + ENTERPRISE,
            "allow_paths:",
            "  - path: fixtures/**",
            "    rules: [" + ENTERPRISE + ".*]",
            "allow_values:",
            "  - value: presets/" + ENTERPRISE + ".yaml",
            "    rules: [" + ENTERPRISE + ".*]",
            "allow_emails: [" + h.PRIVATE_EMAIL + "]",
            "",
        ]))
        ruleset = build_ruleset(self.root, environ={}, use_user_rules=False)
        matcher = Matcher(ruleset)
        self.assertEqual(matcher.findings("see presets/" + ENTERPRISE + ".yaml and " + h.PRIVATE_EMAIL), [])
        self.assertEqual(len(matcher.findings("see " + ENTERPRISE + ".net")), 2)
        company = [r for r in ruleset.rules if r.id == ENTERPRISE + ".company"][0]
        token = [r for r in ruleset.rules if r.id == "generic.token"][0]
        self.assertTrue(ruleset.path_allowed("fixtures/a/b.txt", company))
        self.assertFalse(ruleset.path_allowed("fixtures/a/b.txt", token))
        self.assertFalse(ruleset.path_allowed("src/a.txt", company))

    def test_config_errors_do_not_echo_terms(self):
        cases = [
            "unknown_key: " + h.PERSONAL_TERM + "\n",
            "extra_regexes: ['(" + h.PERSONAL_TERM + "']\n",
            "rules:\n  - id: x\n    regex: " + h.PERSONAL_TERM + "\n    bogus: 1\n",
            "allow_values: ['ab']\n",
        ]
        for text in cases:
            path = self.write("bad.yaml", text)
            with self.assertRaises(ConfigError) as caught:
                build_ruleset(self.root, rule_files=[path], environ={}, use_user_rules=False)
            self.assertNotIn(h.PERSONAL_TERM, str(caught.exception))

    def test_missing_rule_file(self):
        with self.assertRaises(ConfigError):
            build_ruleset(self.root, rule_files=[os.path.join(self.tmp.name, "missing.yaml")],
                          environ={}, use_user_rules=False)


if __name__ == "__main__":
    unittest.main()
