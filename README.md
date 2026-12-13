# publish-guard

Zero-dependency gate that blocks personal data, credentials and internal identifiers before they reach a public repository — in pull requests, on push, and locally in a `pre-push` hook.

```yaml
# .github/workflows/publish-guard.yml — mount it on any repository
on: { pull_request: {}, push: { branches: [main] } }
jobs:
  publish-guard:
    uses: always-day-1/publish-guard/.github/workflows/publish-guard-reusable.yml@v1
```

> **Scope.** publish-guard detects generic personal data, credentials, emails, IP addresses and public enterprise identifiers. It does **not** guarantee 100% coverage of personal information. Personal names, host names and private project code names must be covered by **each contributor's own rules** (see [Personal rules](#personal-rules)). The same note is printed in every CLI run and GitHub step summary.
>
> **范围声明**：publish-guard 提供通用个人信息 / 凭据 / 邮箱 / IP 检测与公共企业规则，**不声明对个人信息提供 100% 保障**；个人姓名、开发机名、私有项目代号等须由贡献者通过各自的本地 / 私有规则保障。

## What it scans

| Target | Details |
| --- | --- |
| Worktree | File contents (UTF-8 / UTF-16) and path names; symlinks escaping the repository; FIFOs / devices |
| Git index | Staged blobs, gitlinks (unscanned submodules) |
| Commit history | Every commit in `BASE..TIP` (or the full history): author / committer name and email (incl. validity), message, every blob and path in the tree |
| PR metadata | Pull request title and body (`--pr-title`, `--pr-body`, `--pr-body-file`, `--scan-text`) |

Output never contains a matched value: hits are reported as `location:line: rule`, and locations that themselves leak (e.g. a file named after an email address) are printed as `<redacted>` — in the terminal, in `::error` annotations and in the step summary.

## Quick start

**Organization repositories** — the `always-day-1/.github` repository ships a workflow template ("publish-guard") under *Actions → New workflow*, which contains the snippet above.

**Composite action** — when you need your own job:

```yaml
steps:
  - uses: actions/checkout@v5
    with: { fetch-depth: 0 }
  - uses: always-day-1/publish-guard@v1
    with:
      presets: generic,bytedance          # default
      extra-rules: ${{ secrets.PUBLISH_GUARD_RULES }}   # optional private rules
```

| Action input | Default | Meaning |
| --- | --- | --- |
| `presets` | `generic,bytedance` | Built-in presets; merged with `presets` from the repository config |
| `config` | `.publish-guard.yaml` | Repository config path |
| `extra-rules` / `extra-rules-file` | — | Private rules as text (from a secret) or a file; never echoed |
| `fail-on-hit` / `scan-pr-metadata` | `true` / `true` | Fail the job on hits / scan PR title and body |
| `history` | `auto` | `auto`: PR `base..head`, push `before..after`; `full`; `none` |

The reusable workflow exposes the same options as `presets`, `config`, `extra_rules_file`, `fail_on_hit`, `scan_pr_metadata`, `history`, `runs_on`, plus the optional secret `extra_rules`.

**Local CLI** (Python ≥ 3.9, standard library only):

```bash
git clone https://github.com/always-day-1/publish-guard ~/.local/share/publish-guard
alias publish-guard="python3 ~/.local/share/publish-guard/bin/publish-guard"   # or: pip install .
publish-guard --initial                 # worktree + index + full history
publish-guard --base origin/main        # worktree + index + commits not on origin/main
publish-guard --scan-text "PR body..."  # text only
publish-guard install-hook              # gate every `git push` of this repository
```

Exit codes: `0` clean, `1` hits, `2` configuration or scan error (treated as blocking by the hook and the action).

## Rules and layers

Rules come from three layers. An allowance only applies to rules of its own layer or below, so **a repository config can never switch off a contributor's personal rules**.

| Layer | Source | Typical content |
| --- | --- | --- |
| Presets | `presets/generic.yaml`, `presets/bytedance.yaml` | Public baseline, maintained here |
| Repository | `.publish-guard.yaml` (or `.yml` / `.json`) in the repository root | Preset choice, scoped allowances, project terms |
| Personal | `--rules PATH` (repeatable), `PUBLISH_GUARD_RULES` (path list), `~/.config/publish-guard/personal.yaml` (auto, disable with `--no-user-rules`), action `extra-rules` | Your names, host names, private code names |

**`presets/generic.yaml`** — non-allowlisted emails (documentation domains and GitHub / bot no-reply addresses are allowed), IPv4 / IPv6 outside RFC 5737, RFC 3849 and loopback, UUIDs, private-key headers, common API tokens (GitHub, GitLab, Slack, AWS, Google, Stripe, npm, PyPI, Hugging Face, OpenAI-style keys, JWTs, SSH public keys), and credential assignments such as `api_key = …` with a placeholder allowlist (`changeme`, `your-…`, `secrets.…`, `os.environ…`, …). Symlinks leaving the repository and unscanned submodules are always reported.

**`presets/bytedance.yaml`** — public enterprise identifiers only: company names, public domains, publicly documented tool names and the public open-platform app-id format. It intentionally contains **no** personal names, host names or non-public project code names.

### Repository config

```yaml
# .publish-guard.yaml
presets: generic,bytedance        # or [generic]
allow_paths:                      # path globs; "dir/**" covers a subtree
  - path: docs/samples/**
    rules: [generic.uuid]         # rule id globs; omit to cover every rule of this layer and below
allow_values:                     # literal context: hits fully inside these strings are ignored
  - value: build-id-0000
allow_emails: [team@example.org]  # full address, domain or *.suffix
extra_terms: [project-nickname]   # case-insensitive substring; {term: x, word: true} for word match
extra_regexes: ['ticket-[0-9]{6}']
skip_dirs: [vendor]               # worktree scan only; tracked files are still scanned via index/history
```

Rule ids are listed by `publish-guard list-rules`. JSON is accepted for every rule file. The parser supports the YAML subset shown above (mappings, lists, flow lists, quoted strings, comments); errors report line numbers only.

### Personal rules

Personal terms must **never** go into a repository config — that file is public. Keep them in `~/.config/publish-guard/personal.yaml` (or any file passed with `--rules`):

```yaml
extra_terms:
  - my-real-name
  - term: my-devbox-01
    word: true
extra_regexes:
  - 'internal-codename-[a-z]+'
```

The local hook and every CLI run load it automatically. In CI, store the same YAML in a repository or organization secret and pass it as `extra-rules` (action) or `extra_rules` (reusable workflow secret). Hits from personal rules are reported only as `personal rule`, never with the rule id or term. Secrets are not available to pull requests from forks, so fork PRs are checked with the public layers only — keep your local hook on.

## Branch protection

Organization-wide rulesets are not available on the GitHub Free plan, so the setup is two-fold:

1. The organization workflow template in `always-day-1/.github` mounts the reusable workflow in each repository.
2. `scripts/enable-repo-guard.sh` makes the check required on each repository:

```bash
GH=gh scripts/enable-repo-guard.sh my-repo                     # check "publish-guard / publish-guard"
scripts/enable-repo-guard.sh --check publish-guard publish-guard  # repositories using the action directly
scripts/enable-repo-guard.sh --require-pr --enforce-admins my-repo
```

## Development

```bash
python3 -m unittest discover -s tests -t .   # unit + end-to-end tests (real git repositories)
python3 bin/publish-guard --initial           # the repository gates itself
```

This repository's own `.publish-guard.yaml` exempts the enterprise rules (`bytedance.*`) only for the preset file, the synthetic fixtures in `tests/fixtures/` and literal references to the preset name; every other rule applies to all files. Test samples are assembled at runtime so the sources stay clean.

## 中文要点

- **定位**：零依赖 Python 3（≥ 3.9）门禁，覆盖 PR、push 与本地 `pre-push`；扫描工作区、暂存区、完整提交历史（作者 / 提交者 / 邮箱 / 消息 / 历史树）与 PR 标题正文；命中内容一律 `<redacted>`，公开 CI 日志不出现原文。
- **接入**：组织内仓库在 *Actions → New workflow* 选用 publish-guard 模板，或直接写上方 4 行 `uses: …publish-guard-reusable.yml@v1`；再用 `scripts/enable-repo-guard.sh` 把检查设为必过。
- **分层**：公共预设（`presets/generic.yaml` 通用基线 + `presets/bytedance.yaml` 公共企业标识）→ 仓库 `.publish-guard.yaml` → 个人规则（`--rules`、`PUBLISH_GUARD_RULES`、`~/.config/publish-guard/personal.yaml`、CI Secret）。仓库级豁免不作用于个人规则。
- **责任边界**：公开仓库只承载公共规则；个人姓名、开发机名、私有代号写在各自的个人规则里，本工具不对个人信息做 100% 保障。

## License

MIT
