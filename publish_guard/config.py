"""Rule layers: built-in presets, repository config and personal rule files.

Layers are ranked ``preset < repo < user``. An allowance (``allow_paths``,
``allow_values``) only suppresses rules defined in its own layer or a lower
one, so a repository config can never switch off a contributor's personal
rules.
"""

import fnmatch
import ipaddress
import os
from pathlib import Path
import re

from . import miniyaml

LAYER_RANK = {"preset": 0, "repo": 1, "user": 2}
DEFAULT_PRESETS = tuple("generic,bytedance".split(","))
REPO_CONFIG_NAMES = (".publish-guard.yaml", ".publish-guard.yml", ".publish-guard.json")
FILTER_KINDS = ("regex", "email", "ipv4", "ipv6", "assignment")
LAYER_KEYS = {
    "name", "description", "version", "presets", "rules", "extra_terms", "extra_regexes",
    "allow_paths", "allow_values", "allow_emails", "allow_ipv4", "allow_ipv6",
    "placeholders", "skip_dirs", "max_file_bytes",
}
RULE_KEYS = {"id", "label", "description", "kind", "regex", "regexes", "terms", "word",
             "case_sensitive"}


class ConfigError(ValueError):
    pass


def preset_dirs():
    here = Path(__file__).resolve().parent
    return [here / "presets", here.parent / "presets"]


def available_presets():
    names = set()
    for directory in preset_dirs():
        if directory.is_dir():
            names.update(path.stem for path in directory.glob("*.yaml"))
    return sorted(names)


def find_preset(name):
    if not re.match(r"^[a-z0-9][a-z0-9_-]*$", name):
        raise ConfigError("invalid preset name")
    for directory in preset_dirs():
        candidate = directory / (name + ".yaml")
        if candidate.is_file():
            return candidate
    raise ConfigError("unknown preset '{}' (available: {})".format(name, ", ".join(available_presets())))


def split_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ConfigError("expected a list or a comma separated string")


class Rule:
    def __init__(self, rule_id, label, pattern, kind, layer):
        self.id = rule_id
        self.label = label
        self.pattern = pattern
        self.kind = kind
        self.layer = layer

    def public_label(self):
        """Label safe for public logs: personal rules never reveal their ids."""
        if self.layer == "user":
            return "personal rule"
        return "{} [{}]".format(self.label, self.id)


class Allowance:
    """Suppresses rules matching ``rules`` (glob) from layers up to ``layer``."""

    def __init__(self, layer, rules):
        self.layer = layer
        self.rules = rules or ["*"]

    def covers(self, rule_id, rule_layer):
        if LAYER_RANK[rule_layer] > LAYER_RANK[self.layer]:
            return False
        return any(fnmatch.fnmatchcase(rule_id, pattern) for pattern in self.rules)


class PathAllowance(Allowance):
    def __init__(self, layer, patterns, rules):
        Allowance.__init__(self, layer, rules)
        self.patterns = patterns

    def matches_path(self, path):
        path = path.replace(os.sep, "/")
        for pattern in self.patterns:
            if pattern.endswith("/**"):
                prefix = pattern[:-3]
                if path == prefix or path.startswith(prefix + "/"):
                    return True
            if fnmatch.fnmatchcase(path, pattern):
                return True
        return False


class ValueAllowance(Allowance):
    def __init__(self, layer, value, rules):
        Allowance.__init__(self, layer, rules)
        self.value = value
        self.regex = re.compile(re.escape(value), re.I)


class RuleSet:
    def __init__(self):
        self.rules = []
        self.path_allowances = []
        self.value_allowances = []
        self.allow_emails = set()
        self.allow_ipv4 = []
        self.allow_ipv6 = []
        self.placeholders = set()
        # Worktree-only skips for untracked build/cache output; tracked files are still
        # covered by the index and history scans.
        self.skip_dirs = {".git", "__pycache__", "node_modules", ".venv", ".tox", ".mypy_cache",
                          ".pytest_cache", ".eggs"}
        self.max_file_bytes = 50 * 1024 * 1024
        self.presets = []
        self.sources = []

    # ---- loading -------------------------------------------------------------------------

    def add_layer(self, data, layer, source):
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigError("{}: top level must be a mapping".format(source))
        unknown = set(data) - LAYER_KEYS
        if unknown:
            raise ConfigError("{}: unknown keys: {}".format(source, ", ".join(sorted(unknown))))
        self.sources.append((layer, source))
        prefix = {"repo": "repo", "user": "user"}.get(layer)
        for index, item in enumerate(data.get("rules") or []):
            self._add_rule(item, layer, source, index)
        for index, term in enumerate(data.get("extra_terms") or []):
            item = term if isinstance(term, dict) else {"terms": [term]}
            item = dict(item)
            item.setdefault("id", "{}.term.{}".format(prefix or "preset", len(self.rules) + 1))
            item.setdefault("label", "{} term".format(prefix or "preset"))
            if "term" in item:
                item["terms"] = [item.pop("term")]
            self._add_rule(item, layer, source, index)
        for index, regex in enumerate(data.get("extra_regexes") or []):
            item = regex if isinstance(regex, dict) else {"regex": regex}
            item = dict(item)
            item.setdefault("id", "{}.regex.{}".format(prefix or "preset", len(self.rules) + 1))
            item.setdefault("label", "{} pattern".format(prefix or "preset"))
            self._add_rule(item, layer, source, index)
        for entry in data.get("allow_paths") or []:
            if isinstance(entry, str):
                self.path_allowances.append(PathAllowance(layer, [entry], None))
            elif isinstance(entry, dict) and (entry.get("path") or entry.get("paths")):
                patterns = split_list(entry.get("paths")) + split_list(entry.get("path"))
                self.path_allowances.append(PathAllowance(layer, patterns, split_list(entry.get("rules"))))
            else:
                raise ConfigError("{}: allow_paths entries need 'path'".format(source))
        for entry in data.get("allow_values") or []:
            if isinstance(entry, str):
                value, rules = entry, None
            elif isinstance(entry, dict) and isinstance(entry.get("value"), str):
                value, rules = entry["value"], split_list(entry.get("rules"))
            else:
                raise ConfigError("{}: allow_values entries need 'value'".format(source))
            if len(value) < 3:
                raise ConfigError("{}: allow_values entries must be at least 3 characters".format(source))
            self.value_allowances.append(ValueAllowance(layer, value, rules))
        for email in split_list(data.get("allow_emails")):
            self.allow_emails.add(email.lower().lstrip("@"))
        for key, target, factory in (("allow_ipv4", self.allow_ipv4, ipaddress.IPv4Network),
                                     ("allow_ipv6", self.allow_ipv6, ipaddress.IPv6Network)):
            for block in split_list(data.get(key)):
                try:
                    target.append(factory(block, strict=False))
                except ValueError:
                    raise ConfigError("{}: invalid network in {}".format(source, key))
        self.placeholders.update(item.lower() for item in split_list(data.get("placeholders")))
        self.skip_dirs.update(split_list(data.get("skip_dirs")))
        if data.get("max_file_bytes") is not None:
            if not isinstance(data["max_file_bytes"], int) or data["max_file_bytes"] <= 0:
                raise ConfigError("{}: max_file_bytes must be a positive integer".format(source))
            self.max_file_bytes = data["max_file_bytes"]

    def _add_rule(self, item, layer, source, index):
        where = "{}: rule #{}".format(source, index + 1)
        if not isinstance(item, dict):
            raise ConfigError(where + " must be a mapping")
        unknown = set(item) - RULE_KEYS
        if unknown:
            raise ConfigError("{} has unknown keys: {}".format(where, ", ".join(sorted(unknown))))
        rule_id = item.get("id")
        if not isinstance(rule_id, str) or not re.match(r"^[A-Za-z0-9_.-]+$", rule_id):
            raise ConfigError(where + " needs an 'id' made of letters, digits, '.', '_' or '-'")
        if any(rule.id == rule_id for rule in self.rules):
            raise ConfigError(where + " duplicates an existing rule id")
        kind = item.get("kind", "regex")
        if kind not in FILTER_KINDS:
            raise ConfigError(where + " has an unknown kind")
        sources = split_list(item.get("regexes")) if isinstance(item.get("regexes"), list) else []
        if isinstance(item.get("regex"), str):
            sources.append(item["regex"])
        word = bool(item.get("word", False))
        for term in item.get("terms") or []:
            if not isinstance(term, str) or not term.strip():
                raise ConfigError(where + " has an empty term")
            escaped = re.escape(term.strip())
            if word:
                escaped = r"(?<![A-Za-z0-9])" + escaped + r"(?![A-Za-z0-9])"
            sources.append(escaped)
        if not sources:
            raise ConfigError(where + " needs 'regex', 'regexes' or 'terms'")
        flags = 0 if item.get("case_sensitive") else re.I
        try:
            pattern = re.compile("|".join("(?:{})".format(source) for source in sources)
                                 if kind == "regex" else sources[0], flags)
        except re.error:
            raise ConfigError(where + " has an invalid regular expression")
        if kind == "assignment" and pattern.groups < 1:
            raise ConfigError(where + " (assignment) needs a capture group for the value")
        label = item.get("label") or rule_id
        self.rules.append(Rule(rule_id, str(label), pattern, kind, layer))

    # ---- queries -------------------------------------------------------------------------

    def path_allowed(self, path, rule):
        return any(allowance.covers(rule.id, rule.layer) and allowance.matches_path(path)
                   for allowance in self.path_allowances)

    def email_allowed(self, address, domain):
        address = address.lower()
        domain = domain.lower()
        if address in self.allow_emails or domain in self.allow_emails:
            return True
        return any(entry.startswith("*.") and (domain.endswith(entry[1:]) or domain == entry[2:])
                   for entry in self.allow_emails)


def load_file(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError("cannot read rule file {} ({})".format(path, type(error).__name__))
    try:
        return miniyaml.loads(text)
    except miniyaml.YAMLError as error:
        raise ConfigError("{}: {}".format(path, error))


def user_rules_path(environ=None):
    environ = os.environ if environ is None else environ
    base = environ.get("PUBLISH_GUARD_HOME")
    if not base:
        config_home = environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
        base = os.path.join(config_home, "publish-guard")
    return os.path.join(base, "personal.yaml")


def find_repo_config(root):
    for name in REPO_CONFIG_NAMES:
        candidate = Path(root) / name
        if candidate.is_file():
            return candidate
    return None


def build_ruleset(root, presets=None, config=None, rule_files=(), use_user_rules=True,
                  environ=None):
    """Assemble the active rules.

    ``presets`` from the command line are merged with the presets the repository
    config asks for; when neither names any, ``DEFAULT_PRESETS`` apply.
    """
    environ = os.environ if environ is None else environ
    ruleset = RuleSet()
    repo_data = {}
    repo_source = None
    if config:
        repo_source = Path(config)
        if not repo_source.is_absolute():
            repo_source = Path(root) / repo_source
        if not repo_source.is_file():
            raise ConfigError("config file not found: {}".format(config))
    else:
        repo_source = find_repo_config(root)
    if repo_source is not None:
        repo_data = load_file(repo_source)
        if not isinstance(repo_data, dict):
            raise ConfigError("{}: top level must be a mapping".format(repo_source))
    names = split_list(presets) + split_list(repo_data.get("presets"))
    if not names:
        names = list(DEFAULT_PRESETS)
    seen = []
    for name in names:
        if name not in seen:
            seen.append(name)
    for name in seen:
        path = find_preset(name)
        ruleset.add_layer(load_file(path), "preset", "preset:" + name)
    ruleset.presets = seen
    if repo_source is not None:
        ruleset.add_layer(repo_data, "repo", str(repo_source))
    files = list(rule_files)
    files += [item for item in (environ.get("PUBLISH_GUARD_RULES") or "").split(os.pathsep) if item]
    if use_user_rules:
        personal = user_rules_path(environ)
        if os.path.isfile(personal):
            files.append(personal)
    loaded = set()
    for path in files:
        resolved = os.path.realpath(os.path.expanduser(path))
        if resolved in loaded:
            continue
        loaded.add(resolved)
        if not os.path.isfile(resolved):
            raise ConfigError("rule file not found: {}".format(path))
        ruleset.add_layer(load_file(resolved), "user", "user rules #{}".format(len(loaded)))
    return ruleset
