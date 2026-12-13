import unittest

from tests.helpers import PERSONAL_TERM  # noqa: F401  (sets sys.path)
from publish_guard import miniyaml


class MiniYamlTest(unittest.TestCase):
    def test_nested_structures(self):
        data = miniyaml.loads(
            "# comment\n"
            "name: demo  # trailing comment\n"
            "count: 3\n"
            "flag: true\n"
            "empty:\n"
            "items:\n"
            "  - one\n"
            "  - 'two # not a comment'\n"
            "  - \"three\\tfour\"\n"
            "rules:\n"
            "  - id: a.b\n"
            "    regexes:\n"
            "      - '\\bx\\b'\n"
            "      - 'it''s'\n"
            "    rules: [x.*, 'y', \"z\"]\n"
            "  - id: c\n"
            "same_indent_list:\n"
            "- p\n"
            "- q\n"
        )
        self.assertEqual(data["name"], "demo")
        self.assertEqual(data["count"], 3)
        self.assertIs(data["flag"], True)
        self.assertIsNone(data["empty"])
        self.assertEqual(data["items"], ["one", "two # not a comment", "three\tfour"])
        self.assertEqual(data["rules"][0]["regexes"], ["\\bx\\b", "it's"])
        self.assertEqual(data["rules"][0]["rules"], ["x.*", "y", "z"])
        self.assertEqual(data["rules"][1], {"id": "c"})
        self.assertEqual(data["same_indent_list"], ["p", "q"])

    def test_json_and_empty(self):
        self.assertEqual(miniyaml.loads('{"extra_terms": ["a"]}'), {"extra_terms": ["a"]})
        self.assertEqual(miniyaml.loads("# only comments\n\n"), {})

    def test_errors_report_line_numbers_without_content(self):
        bad_documents = [
            "a: 1\n  b: 2\n",
            "key: 'unterminated " + PERSONAL_TERM + "\n",
            "a: |\n  block\n",
            "a: 1\na: 2\n",
            "- " + PERSONAL_TERM + "\nkey: value\n",
            "\tkey: " + PERSONAL_TERM + "\n",
        ]
        for document in bad_documents:
            with self.assertRaises(miniyaml.YAMLError) as caught:
                miniyaml.loads(document)
            self.assertIn("line", str(caught.exception))
            self.assertNotIn(PERSONAL_TERM, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
