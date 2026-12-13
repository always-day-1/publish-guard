"""Output: plain text, GitHub annotations and the Actions step summary.

Nothing here ever prints matched content. Locations (paths, commit ids) are
passed through ``Matcher.redact`` so a leaking file name becomes ``<redacted>``.
"""

SCOPE_NOTE = (
    "Scope: publish-guard detects generic personal data, credentials, emails, IP addresses and "
    "public enterprise identifiers. It does NOT guarantee 100% coverage of personal information: "
    "personal names, host names and private project code names must be covered by each "
    "contributor's own rules (--rules, PUBLISH_GUARD_RULES or "
    "~/.config/publish-guard/personal.yaml)."
)
SCOPE_NOTE_ZH = (
    "范围声明：publish-guard 检测通用个人信息、凭据、邮箱、IP 与公共企业标识，"
    "不保证 100% 覆盖个人信息；个人姓名、开发机名、私有项目代号等须由贡献者通过各自的本地/私有规则保障。"
)
MAX_SUMMARY_ROWS = 200


def describe(hit):
    label = hit.rule.public_label()
    if hit.where == "name":
        label += " in path name"
    return label


def location(matcher, hit):
    text = matcher.redact(hit.location)
    if hit.line is not None:
        text += ":{}".format(hit.line)
    return text


def _escape_data(value):
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value):
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def annotation(matcher, hit):
    properties = ["title=publish-guard"]
    if hit.source in ("worktree", "index") and hit.path is not None:
        redacted = matcher.redact(hit.path)
        if redacted == hit.path:
            properties.insert(0, "file=" + _escape_property(hit.path))
            if hit.line is not None:
                properties.insert(1, "line={}".format(hit.line))
    message = "{}: {}".format(location(matcher, hit), describe(hit))
    return "::error {}::{}".format(",".join(properties), _escape_data(message))


def summary_line(scanner, ruleset, extra=""):
    counts = ", ".join("{} {}".format(value, key) for key, value in scanner.counts.items() if value)
    personal = sum(1 for layer, _ in ruleset.sources if layer == "user")
    return "publish-guard: {} hit(s){}; presets: {}; personal rule files: {}{}".format(
        len(scanner.hits), " ({})".format(counts) if counts else "", ", ".join(ruleset.presets),
        personal, extra)


def step_summary(scanner, ruleset, matcher, context=""):
    hits = scanner.hits
    status = "no hits" if not hits else "{} hit(s) - push/merge blocked".format(len(hits))
    lines = ["## publish-guard: {}".format(status), ""]
    if context:
        lines += [context, ""]
    personal = sum(1 for layer, _ in ruleset.sources if layer == "user")
    repo_config = [source for layer, source in ruleset.sources if layer == "repo"]
    lines += [
        "| Item | Value |",
        "| --- | --- |",
        "| Presets | {} |".format(", ".join(ruleset.presets)),
        "| Repository config | {} |".format("yes" if repo_config else "none"),
        "| Personal rule files | {} |".format(personal),
    ]
    for key, value in scanner.counts.items():
        lines.append("| {} | {} |".format(key.capitalize(), value))
    lines.append("")
    if hits:
        lines += ["| Location | Rule |", "| --- | --- |"]
        for hit in hits[:MAX_SUMMARY_ROWS]:
            lines.append("| `{}` | {} |".format(location(matcher, hit).replace("`", "'").replace("|", "\\|"),
                                                describe(hit).replace("|", "\\|")))
        if len(hits) > MAX_SUMMARY_ROWS:
            lines.append("| ... | {} more |".format(len(hits) - MAX_SUMMARY_ROWS))
        lines += ["", "Matched values are never printed. Fix the content (and rewrite history if a "
                      "commit already contains it), or add a scoped allowance to `.publish-guard.yaml`.", ""]
    lines += ["> " + SCOPE_NOTE, ">", "> " + SCOPE_NOTE_ZH, ""]
    return "\n".join(lines)
