"""Scanning engine: worktree, git index, commit history and free text."""

import bisect
import fnmatch
import ipaddress
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess

from .config import Rule

EMAIL_ADDRESS = re.compile(
    r"""^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+$""", re.I)
ZERO_OID = "0" * 40


def _structural(rule_id, label):
    return Rule(rule_id, label, None, "structure", "preset")


SYMLINK_OUTSIDE = _structural("structure.symlink-outside", "symlink points outside the repository")
SUBMODULE = _structural("structure.submodule", "unscanned submodule")
FILE_TYPE = _structural("structure.file-type", "unsupported file type")
UNREADABLE = _structural("structure.unreadable", "unreadable path")
TOO_LARGE = _structural("structure.too-large", "file too large to scan")
INVALID_EMAIL = _structural("identity.invalid-email", "invalid commit email")


class Hit:
    __slots__ = ("source", "location", "path", "line", "rule", "where")

    def __init__(self, source, location, path, line, rule, where="content"):
        self.source = source      # worktree | index | history | text
        self.location = location  # raw location, must be redacted before printing
        self.path = path          # repository path for allow_paths / annotations (or None)
        self.line = line
        self.rule = rule
        self.where = where        # content | name | identity | structure


class GitError(RuntimeError):
    pass


class Git:
    def __init__(self, root):
        self.root = str(root)
        self._batch = None

    def run(self, *args):
        command = ["git", "--no-replace-objects", "-c", "log.showSignature=false",
                   "-c", "core.quotePath=false"] + list(args)
        result = subprocess.run(command, cwd=self.root, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        if result.returncode != 0:
            raise GitError("git {} failed".format(args[0]))
        return result.stdout

    def blob(self, oid):
        if self._batch is None:
            self._batch = subprocess.Popen(
                ["git", "--no-replace-objects", "cat-file", "--batch"], cwd=self.root,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._batch.stdin.write(oid.encode("ascii") + b"\n")
        self._batch.stdin.flush()
        header = self._batch.stdout.readline().split()
        if len(header) != 3:
            raise GitError("cannot read object")
        size = int(header[2])
        data = self._batch.stdout.read(size)
        self._batch.stdout.read(1)
        return data

    def close(self):
        if self._batch is not None:
            self._batch.stdin.close()
            self._batch.stdout.close()
            self._batch.wait()
            self._batch = None

    def resolve(self, revision):
        if not revision or revision.startswith("-"):
            raise GitError("invalid revision")
        return self.run("rev-parse", "--verify", "--quiet", revision + "^{commit}").decode().strip()

    def exists(self, revision):
        try:
            self.resolve(revision)
            return True
        except GitError:
            return False


def is_git_repo(root):
    result = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(root),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def decode(data):
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    sample = data[:4096]
    if len(sample) >= 4 and sample.count(b"\0") * 3 >= len(sample):
        odd = sample[1:len(sample):2].count(b"\0")
        even = sample[0:len(sample):2].count(b"\0")
        if odd > even * 4:
            return data.decode("utf-16-le", errors="replace")
        if even > odd * 4:
            return data.decode("utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")


def link_escapes(path, target):
    if not target or target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", target):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), target.replace("\\", "/")))
    return joined == ".." or joined.startswith("../")


class Matcher:
    """Applies the rule set to text; handles filters and value allowances."""

    def __init__(self, ruleset):
        self.ruleset = ruleset

    def _blocked(self, rule, match):
        rs = self.ruleset
        if rule.kind == "email":
            address = match.group(0)
            return not rs.email_allowed(address, address.rsplit("@", 1)[-1])
        if rule.kind == "ipv4":
            try:
                octets = [int(part) for part in match.group(0).split(".")]
            except ValueError:
                return False
            if len(octets) != 4 or max(octets) > 255:
                return False
            address = ipaddress.IPv4Address(bytes(octets))
            return not any(address in network for network in rs.allow_ipv4)
        if rule.kind == "ipv6":
            try:
                address = ipaddress.IPv6Address(match.group(0).split("%")[0])
            except ValueError:
                return False
            return not any(address in network for network in rs.allow_ipv6)
        if rule.kind == "assignment":
            value = next((group for group in match.groups() if group), "").lower()
            if not value or len(set(value)) == 1:
                return False
            return not any(fnmatch.fnmatchcase(value, pattern) for pattern in rs.placeholders)
        return True

    def spans(self, text, use_allowances=True):
        """Yield (rule, start, end) for every blocking match."""
        allowed = []
        if use_allowances and self.ruleset.value_allowances:
            for allowance in self.ruleset.value_allowances:
                for found in allowance.regex.finditer(text):
                    allowed.append((allowance, found.start(), found.end()))
        for rule in self.ruleset.rules:
            for match in rule.pattern.finditer(text):
                if match.end() == match.start() or not self._blocked(rule, match):
                    continue
                if any(start <= match.start() and match.end() <= end
                       and allowance.covers(rule.id, rule.layer)
                       for allowance, start, end in allowed):
                    continue
                yield rule, match.start(), match.end()

    def findings(self, text):
        """Return sorted unique (rule, line) pairs."""
        starts = [0]
        position = text.find("\n")
        while position != -1:
            starts.append(position + 1)
            position = text.find("\n", position + 1)
        seen = set()
        result = []
        for rule, start, _ in self.spans(text):
            line = bisect.bisect_right(starts, start)
            if (rule.id, line) not in seen:
                seen.add((rule.id, line))
                result.append((rule, line))
        result.sort(key=lambda item: (item[1], item[0].id))
        return result

    def redact(self, text):
        spans = sorted((start, end) for _, start, end in self.spans(text, use_allowances=False))
        output = []
        cursor = 0
        for start, end in spans:
            if start >= cursor:
                output += [text[cursor:start], "<redacted>"]
            cursor = max(cursor, end)
        output.append(text[cursor:])
        cleaned = "".join(output)
        return "".join(char if char.isprintable() else "\\x{:02x}".format(ord(char)) if ord(char) < 256
                       else "\\u{:04x}".format(ord(char)) for char in cleaned)


class Scanner:
    def __init__(self, ruleset, root):
        self.ruleset = ruleset
        self.root = Path(root).resolve()
        self.matcher = Matcher(ruleset)
        self.hits = []
        self.counts = {"worktree files": 0, "index entries": 0, "commits": 0, "texts": 0}
        self._blob_cache = {}
        self._reported = set()
        self.git = None

    # ---- helpers ---------------------------------------------------------------------------

    def _add(self, hit, dedupe=None):
        if hit.path is not None and self.ruleset.path_allowed(hit.path, hit.rule):
            return
        if dedupe is not None:
            # History repeats the same blob / identity in many commits: report it once,
            # at the newest commit that carries it.
            key = (hit.where, hit.rule.id, hit.line) + tuple(dedupe)
            if key in self._reported:
                return
            self._reported.add(key)
        self.hits.append(hit)

    def _content(self, source, location, path, text):
        for rule, line in self.matcher.findings(text):
            self._add(Hit(source, location, path, line, rule))

    def _name(self, source, location, path, dedupe=None):
        for rule, _ in self.matcher.findings(path):
            self._add(Hit(source, location, path, None, rule, "name"), dedupe)

    def _blob_findings(self, oid, data_loader):
        if oid not in self._blob_cache:
            data = data_loader()
            if data is None:
                self._blob_cache[oid] = None
            else:
                self._blob_cache[oid] = self.matcher.findings(decode(data))
        return self._blob_cache[oid]

    def _skip_dir(self, relative, name):
        return any(name == entry or relative == entry or fnmatch.fnmatchcase(relative, entry)
                   for entry in self.ruleset.skip_dirs)

    def _git(self):
        if self.git is None:
            self.git = Git(self.root)
        return self.git

    # ---- scans -----------------------------------------------------------------------------

    def scan_worktree(self):
        root = self.root

        def onerror(error):
            path = os.path.relpath(str(error.filename), str(root)) if error.filename else "."
            self._add(Hit("worktree", path, path, None, UNREADABLE, "structure"))

        for parent, dirs, files in os.walk(str(root), onerror=onerror):
            parent_rel = os.path.relpath(parent, str(root))
            parent_rel = "" if parent_rel == "." else parent_rel.replace(os.sep, "/")
            kept = []
            for name in sorted(dirs):
                relative = posixpath.join(parent_rel, name) if parent_rel else name
                if not self._skip_dir(relative, name):
                    kept.append(name)
            dirs[:] = kept
            for name in sorted(kept + files):
                relative = posixpath.join(parent_rel, name) if parent_rel else name
                if name in files and self._skip_dir(relative, name):
                    continue  # e.g. the .git file of a linked worktree or submodule
                path = Path(parent) / name
                self._name("worktree", relative, relative)
                try:
                    mode = path.lstat().st_mode
                except OSError:
                    self._add(Hit("worktree", relative, relative, None, UNREADABLE, "structure"))
                    continue
                if stat.S_ISDIR(mode):
                    continue
                self.counts["worktree files"] += 1
                if stat.S_ISLNK(mode):
                    target = os.readlink(str(path))
                    self._content("worktree", relative, relative, target)
                    try:
                        path.resolve().relative_to(root)
                    except (OSError, RuntimeError, ValueError):
                        self._add(Hit("worktree", relative, relative, None, SYMLINK_OUTSIDE, "structure"))
                    if link_escapes(relative, target):
                        self._add(Hit("worktree", relative, relative, None, SYMLINK_OUTSIDE, "structure"))
                elif stat.S_ISREG(mode):
                    try:
                        size = path.stat().st_size
                        if size > self.ruleset.max_file_bytes:
                            self._add(Hit("worktree", relative, relative, None, TOO_LARGE, "structure"))
                            continue
                        data = path.read_bytes()
                    except OSError:
                        self._add(Hit("worktree", relative, relative, None, UNREADABLE, "structure"))
                        continue
                    self._content("worktree", relative, relative, decode(data))
                else:
                    self._add(Hit("worktree", relative, relative, None, FILE_TYPE, "structure"))

    def _tree_entry(self, source, prefix, mode, kind, oid, path):
        location = prefix + path
        dedupe = (path, oid) if source == "history" else None
        self._name(source, location, path, dedupe and (path,))
        if kind == "commit" or mode == "160000":
            self._add(Hit(source, location, path, None, SUBMODULE, "structure"), dedupe)
            return
        git = self._git()
        findings = self._blob_findings(oid, lambda: self._read_blob(git, oid))
        if findings is None:
            self._add(Hit(source, location, path, None, TOO_LARGE, "structure"), dedupe)
            return
        for rule, line in findings:
            self._add(Hit(source, location, path, line, rule), dedupe)
        if mode == "120000":
            target = decode(git.blob(oid))
            if link_escapes(path, target):
                self._add(Hit(source, location, path, None, SYMLINK_OUTSIDE, "structure"), dedupe)

    def _read_blob(self, git, oid):
        size = int(git.run("cat-file", "-s", oid).decode().strip())
        if size > self.ruleset.max_file_bytes:
            return None
        return git.blob(oid)

    def scan_index(self):
        git = self._git()
        for entry in git.run("ls-files", "--stage", "-z").split(b"\0"):
            if not entry:
                continue
            record, raw_path = entry.split(b"\t", 1)
            mode, oid, _ = record.decode("ascii").split(" ")
            self.counts["index entries"] += 1
            self._tree_entry("index", "index:", mode, "blob", oid, os.fsdecode(raw_path))

    def scan_history(self, tip, exclude=()):
        """Scan commits reachable from ``tip`` but not from any revision in ``exclude``."""
        git = self._git()
        tip_oid = git.resolve(tip)
        args = ["log", "-z", "--no-color", "--format=%H%x1f%T%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B", tip_oid]
        excluded = [git.resolve(item) for item in exclude if item]
        if excluded:
            args += ["--not"] + excluded
        output = git.run(*args)
        trees = set()
        for record in output.split(b"\0"):
            if not record.strip():
                continue
            fields = record.split(b"\x1f", 6)
            if len(fields) != 7:
                raise GitError("unexpected git log output")
            commit, tree = fields[0].decode("ascii").strip(), fields[1].decode("ascii")
            short = commit[:12]
            self.counts["commits"] += 1
            for role, data in (("author name", fields[2]), ("committer name", fields[4])):
                self._identity(short, role, decode(data))
            for role, data in (("author email", fields[3]), ("committer email", fields[5])):
                text = decode(data)
                if not EMAIL_ADDRESS.match(text):
                    self._add(Hit("history", short + ":" + role, None, None, INVALID_EMAIL, "identity"),
                              (role, text))
                self._identity(short, role, text)
            self._content("history", short + ":message", None, decode(fields[6]))
            if tree in trees:
                continue
            trees.add(tree)
            for entry in git.run("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
                if not entry:
                    continue
                record, raw_path = entry.split(b"\t", 1)
                mode, kind, oid = record.decode("ascii").split(" ")
                self._tree_entry("history", short + ":", mode, kind, oid, os.fsdecode(raw_path))

    def _identity(self, short, role, text):
        for rule, _ in self.matcher.findings(text):
            self._add(Hit("history", short + ":" + role, None, None, rule, "identity"), (role, text))

    def scan_text(self, location, text):
        self.counts["texts"] += 1
        self._content("text", location, None, text)

    def close(self):
        if self.git is not None:
            self.git.close()
