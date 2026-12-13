"""Command line interface.

    publish-guard [scan] [options]      scan worktree, index, history and/or text
    publish-guard pre-push REMOTE URL   git pre-push hook entry point (reads stdin)
    publish-guard install-hook          install the pre-push hook in a repository
    publish-guard list-rules            show the active rule layers
    publish-guard version
"""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from . import __version__
from .config import ConfigError, available_presets, build_ruleset, user_rules_path
from .report import SCOPE_NOTE, SCOPE_NOTE_ZH, annotation, describe, location, step_summary, summary_line
from .scanner import ZERO_OID, Git, GitError, Scanner, is_git_repo

COMMANDS = ("scan", "pre-push", "install-hook", "list-rules", "version")
HOOK_MARKER = "publish-guard pre-push hook"


def _repo_root(start):
    result = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(start),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if result.returncode == 0:
        return Path(result.stdout.decode().strip())
    return Path(start)


def _add_rule_options(parser):
    parser.add_argument("--root", help="Repository root (default: git top level of the current directory).")
    parser.add_argument("--presets", "--preset", action="append", default=[],
                        help="Presets to enable, comma separated (default: generic,bytedance). "
                             "Merged with the presets named in the repository config.")
    parser.add_argument("--config", help="Repository config (default: .publish-guard.yaml in the root).")
    parser.add_argument("--rules", action="append", default=[], metavar="PATH",
                        help="Personal rule file; may be repeated. Also read from PUBLISH_GUARD_RULES "
                             "(path list) and ~/.config/publish-guard/personal.yaml.")
    parser.add_argument("--no-user-rules", action="store_true",
                        help="Do not auto-load ~/.config/publish-guard/personal.yaml.")


def _scan_parser():
    parser = argparse.ArgumentParser(
        prog="publish-guard",
        description="Block personal data, credentials and internal identifiers before they go public.",
        epilog=SCOPE_NOTE)
    _add_rule_options(parser)
    history = parser.add_mutually_exclusive_group()
    history.add_argument("--initial", action="store_true", help="Scan the complete history of --tip.")
    history.add_argument("--base", help="Scan commits in BASE..TIP.")
    parser.add_argument("--tip", default="HEAD", help="Tip revision for history scans (default: HEAD).")
    parser.add_argument("--no-worktree", action="store_true", help="Skip the worktree scan.")
    parser.add_argument("--no-index", action="store_true", help="Skip the git index scan.")
    parser.add_argument("--pr-title", help="Pull request title to scan.")
    parser.add_argument("--pr-body", help="Pull request body to scan.")
    parser.add_argument("--pr-body-file", help="File holding the pull request body.")
    parser.add_argument("--scan-text", action="append", default=[], help="Extra text to scan; may be repeated.")
    parser.add_argument("--with-repo", action="store_true",
                        help="Also scan the repository when text options are given.")
    parser.add_argument("--github", action="store_true",
                        help="GitHub Actions mode: derive history range and PR metadata from the event.")
    parser.add_argument("--github-history", choices=("auto", "full", "none"), default="auto")
    parser.add_argument("--no-pr-metadata", action="store_true", help="GitHub mode: skip PR title/body.")
    parser.add_argument("--format", choices=("text", "github"), default=None)
    parser.add_argument("--summary-file", help="Append a Markdown summary to this file.")
    parser.add_argument("--no-fail", action="store_true", help="Exit 0 even when there are hits.")
    return parser


def _load_rules(args, root):
    return build_ruleset(root, presets=",".join(args.presets) or None, config=args.config,
                         rule_files=args.rules, use_user_rules=not args.no_user_rules)


def _report(scanner, ruleset, output_format, extra=""):
    matcher = scanner.matcher
    for hit in scanner.hits:
        if output_format == "github":
            print(annotation(matcher, hit))
        else:
            print("{}: {}".format(location(matcher, hit), describe(hit)), file=sys.stderr)
    print(summary_line(scanner, ruleset, extra))
    print(SCOPE_NOTE)
    print(SCOPE_NOTE_ZH)


def _ensure_history(git, revisions):
    """GitHub mode: make sure the commits needed for a range scan are present."""
    shallow = git.run("rev-parse", "--is-shallow-repository").decode().strip() == "true"
    if shallow:
        git.run("fetch", "--quiet", "--no-tags", "--unshallow", "origin")
    for revision in revisions:
        if revision and not git.exists(revision):
            git.run("fetch", "--quiet", "--no-tags", "origin", revision)


def _github_plan(args, git, environ):
    """Return (tip, exclude, full, texts, context) for the current GitHub event."""
    event_name = environ.get("GITHUB_EVENT_NAME", "")
    event = {}
    event_path = environ.get("GITHUB_EVENT_PATH")
    if event_path and os.path.isfile(event_path):
        with open(event_path, encoding="utf-8") as handle:
            event = json.load(handle)
    texts = []
    pull = event.get("pull_request") or {}
    is_pull = event_name.startswith("pull_request") and bool(pull)
    if is_pull and not args.no_pr_metadata:
        texts = [("pr:title", pull.get("title") or ""), ("pr:body", pull.get("body") or "")]
    if args.github_history == "none":
        return None, [], False, texts, "Event `{}`: history scan disabled.".format(event_name)
    if is_pull:
        base = (pull.get("base") or {}).get("sha")
        head = (pull.get("head") or {}).get("sha")
        if args.github_history == "full":
            _ensure_history(git, [head])
            return head, [], True, texts, "Pull request: full history of the head commit."
        _ensure_history(git, [base, head])
        return head, [base], False, texts, "Pull request: commits in base..head, worktree and PR title/body."
    if event_name == "push" and args.github_history == "auto":
        before = event.get("before") or ""
        after = event.get("after") or "HEAD"
        _ensure_history(git, [])
        if after != "HEAD" and not git.exists(after):
            after = "HEAD"
        if before and before != ZERO_OID and git.exists(before):
            return after, [before], False, texts, "Push: commits in before..after and worktree."
        default = (event.get("repository") or {}).get("default_branch")
        if default and re.match(r"^[A-Za-z0-9._/-]+$", default) and event.get("ref") != "refs/heads/" + default:
            remote_ref = "refs/remotes/origin/" + default
            if git.exists(remote_ref):
                return after, [remote_ref], False, texts, "Push of a new branch: commits not on the default branch."
        return after, [], True, texts, "Push: full history."
    _ensure_history(git, [])
    return "HEAD", [], True, texts, "Event `{}`: full history.".format(event_name or "local")


def cmd_scan(argv, environ=None):
    environ = os.environ if environ is None else environ
    args = _scan_parser().parse_args(argv)
    root = Path(args.root).resolve() if args.root else _repo_root(Path.cwd())
    output_format = args.format or ("github" if args.github else "text")
    texts = []
    if args.pr_title is not None:
        texts.append(("pr:title", args.pr_title))
    if args.pr_body is not None:
        texts.append(("pr:body", args.pr_body))
    try:
        if args.pr_body_file:
            texts.append(("pr:body", Path(args.pr_body_file).read_text(encoding="utf-8", errors="replace")))
        for index, text in enumerate(args.scan_text, 1):
            texts.append(("text#{}".format(index), text))
        ruleset = _load_rules(args, root)
    except (ConfigError, OSError) as error:
        print("publish-guard: configuration error: {}".format(error), file=sys.stderr)
        return 2
    text_only = bool(texts) and not (args.with_repo or args.initial or args.base or args.github)
    scanner = Scanner(ruleset, root)
    context = ""
    try:
        in_git = is_git_repo(root)
        if not text_only:
            if not args.no_worktree:
                scanner.scan_worktree()
            if in_git and not args.no_index:
                scanner.scan_index()
            if args.github:
                if not in_git:
                    raise GitError("GitHub mode needs a git checkout")
                git = scanner._git()
                tip, exclude, full, event_texts, context = _github_plan(args, git, environ)
                texts += event_texts
                if tip and (full or exclude):
                    scanner.scan_history(tip, exclude)
            elif args.initial or args.base:
                if not in_git:
                    raise GitError("history scan needs a git repository")
                git = scanner._git()
                if args.initial and args.tip == "HEAD" and not git.run("rev-list", "--all", "--max-count=1"):
                    pass  # empty repository: nothing committed yet
                else:
                    scanner.scan_history(args.tip, [args.base] if args.base else [])
        for name, text in texts:
            scanner.scan_text(name, text)
    except (OSError, ValueError, GitError, subprocess.SubprocessError) as error:
        print("publish-guard: scan incomplete ({}: {})".format(type(error).__name__, error), file=sys.stderr)
        return 2
    finally:
        scanner.close()
    _report(scanner, ruleset, output_format)
    summary_file = args.summary_file or (environ.get("GITHUB_STEP_SUMMARY") if args.github else None)
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(step_summary(scanner, ruleset, scanner.matcher, context))
    if args.github and environ.get("GITHUB_OUTPUT"):
        with open(environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write("hits={}\n".format(len(scanner.hits)))
    if scanner.hits and not args.no_fail:
        return 1
    return 0


def cmd_pre_push(argv, stdin=None):
    parser = argparse.ArgumentParser(prog="publish-guard pre-push")
    _add_rule_options(parser)
    parser.add_argument("remote", nargs="?", default="origin")
    parser.add_argument("url", nargs="?", default="")
    args = parser.parse_args(argv)
    stdin = sys.stdin if stdin is None else stdin
    root = Path(args.root).resolve() if args.root else _repo_root(Path.cwd())
    try:
        ruleset = _load_rules(args, root)
    except (ConfigError, OSError) as error:
        print("[publish-guard] BLOCKED: configuration error: {}".format(error), file=sys.stderr)
        return 2
    scanner = Scanner(ruleset, root)
    try:
        git = scanner._git()
        tracking = []
        if re.match(r"^[A-Za-z0-9._-]+$", args.remote):
            refs = git.run("for-each-ref", "--format=%(objectname)", "refs/remotes/" + args.remote + "/")
            tracking = sorted(set(refs.decode().split()))
        for line in stdin:
            parts = line.split()
            if len(parts) != 4:
                continue
            local_ref, local_sha, remote_ref, remote_sha = parts
            if local_sha == ZERO_OID:
                continue  # branch deletion
            if remote_sha != ZERO_OID and git.exists(remote_sha):
                exclude = [remote_sha]
            else:
                exclude = tracking
            scanner.scan_history(local_sha, exclude)
    except (OSError, ValueError, GitError, subprocess.SubprocessError) as error:
        print("[publish-guard] BLOCKED: scan incomplete ({})".format(type(error).__name__), file=sys.stderr)
        return 2
    finally:
        scanner.close()
    _report(scanner, ruleset, "text")
    if scanner.hits:
        print("[publish-guard] BLOCKED push to {}: fix the hits above (rewrite the commits that contain "
              "them), then push again.".format(args.remote), file=sys.stderr)
        return 1
    return 0


def _hook_script():
    package_parent = str(Path(__file__).resolve().parent.parent)
    return (
        "#!/bin/sh\n"
        "# {marker} (installed by `publish-guard install-hook`).\n"
        "# Scans outgoing commits with the repository config and your personal rules.\n"
        "PYTHONPATH={parent}${{PYTHONPATH:+:$PYTHONPATH}} exec {python} -m publish_guard pre-push \"$@\"\n"
    ).format(marker=HOOK_MARKER, parent=shlex.quote(package_parent), python=shlex.quote(sys.executable))


def cmd_install_hook(argv):
    parser = argparse.ArgumentParser(prog="publish-guard install-hook")
    parser.add_argument("--repo", default=".", help="Repository to install into (default: current).")
    parser.add_argument("--force", action="store_true", help="Replace an existing pre-push hook (kept as backup).")
    args = parser.parse_args(argv)
    root = Path(args.repo).resolve()
    if not is_git_repo(root):
        print("publish-guard: not a git repository", file=sys.stderr)
        return 2
    git = Git(root)
    try:
        hooks_dir = git.run("config", "--get", "core.hooksPath").decode().strip()
    except GitError:
        hooks_dir = ""
    if hooks_dir:
        hooks = Path(os.path.expanduser(hooks_dir))
        if not hooks.is_absolute():
            hooks = Path(git.run("rev-parse", "--show-toplevel").decode().strip()) / hooks
    else:
        common = Path(git.run("rev-parse", "--git-common-dir").decode().strip())
        hooks = (common if common.is_absolute() else root / common) / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-push"
    if hook.exists() or hook.is_symlink():
        current = ""
        try:
            current = hook.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        if HOOK_MARKER not in current:
            if not args.force:
                print("publish-guard: {} already exists; re-run with --force to replace it "
                      "(a backup is kept)".format(hook), file=sys.stderr)
                return 2
            backup = hook.with_name("pre-push.backup-{}".format(time.strftime("%Y%m%d%H%M%S")))
            hook.rename(backup)
            print("publish-guard: previous hook saved as {}".format(backup))
    hook.write_text(_hook_script(), encoding="utf-8")
    hook.chmod(0o755)
    print("publish-guard: installed {}".format(hook))
    personal = user_rules_path()
    if not os.path.isfile(personal):
        print("publish-guard: tip: put your personal terms (names, host names, private code names) "
              "in {}".format(personal))
    return 0


def cmd_list_rules(argv):
    parser = argparse.ArgumentParser(prog="publish-guard list-rules")
    _add_rule_options(parser)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else _repo_root(Path.cwd())
    try:
        ruleset = _load_rules(args, root)
    except (ConfigError, OSError) as error:
        print("publish-guard: configuration error: {}".format(error), file=sys.stderr)
        return 2
    print("available presets: {}".format(", ".join(available_presets())))
    print("active presets: {}".format(", ".join(ruleset.presets)))
    for layer, source in ruleset.sources:
        print("layer {}: {}".format(layer, source))
    personal = 0
    for rule in ruleset.rules:
        if rule.layer == "user":
            personal += 1
        else:
            print("  {:<36} {:<8} {}".format(rule.id, rule.layer, rule.label))
    print("  personal rules: {}".format(personal))
    print("allowances: {} path, {} value".format(len(ruleset.path_allowances), len(ruleset.value_allowances)))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv and argv[0] in COMMANDS + ("--version",) else "scan"
    if argv and argv[0] in COMMANDS + ("--version",):
        argv = argv[1:]
    if command in ("version", "--version"):
        print("publish-guard {}".format(__version__))
        return 0
    if command == "pre-push":
        return cmd_pre_push(argv)
    if command == "install-hook":
        return cmd_install_hook(argv)
    if command == "list-rules":
        return cmd_list_rules(argv)
    return cmd_scan(argv)
