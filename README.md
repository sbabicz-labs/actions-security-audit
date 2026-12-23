# actions-security-audit

**A security score for GitHub Actions: for your workflows, and for any action before you depend on it.**

[Quick start](#quick-start) · [The score](#the-score) · [What it checks](#what-it-checks) · [Evaluate an action](#evaluate-an-action-before-you-use-it) · [GitHub Action](#github-action) · [Ignoring a finding](#ignoring-a-finding) · [Next to other tools](#next-to-other-tools) · [How it was tested](#how-it-was-tested) · [Limitations](#limitations) · [Versions](#versions)

A workflow file is a program that runs with your repository's token and secrets. Several of the
supply-chain incidents of 2025 and 2026 started in one: a `pull_request_target` workflow that ran
a stranger's code, an issue title pasted into a shell script, a release tag of an action that was
moved to a commit which sent every secret away.

This tool reads workflow and action files and answers three questions:

1. **What is wrong**, with the line, the reason and the fix.
2. **How bad it is here**: the same mistake is critical in a job that holds a deploy key and
   medium in a job that holds nothing. Severity follows who can make it happen and what the job
   can reach.
3. **One number**: each file gets 0 to 100 and a grade from A to F; a repository gets the score
   of its worst file.

It is one Python file with no dependencies (Python 3.9 or newer, nothing to install). It runs on
your machine, against any repository on GitHub without cloning it, and as a GitHub Action.

```text
$ python3 scanner.py local demo

demo/.github/workflows/preview.yml   0/100 F   on: issue_comment
  CRITICAL pwn-request  line 9
           Job `preview` runs on issue_comment and checks out the pull request's code (`ref: refs/pull/${{ github.event.issue.number }}/merge`), then runs it (line 12). The job may have a token that can write and uses secrets (DEPLOY_TOKEN).
  CRITICAL template-injection  line 15
           ${{ github.event.comment.body }} is pasted into the script before it runs. An outsider chooses this text and can add commands.
  MEDIUM   excessive-permissions  line 5
           No `permissions:` for 1 of 1 job(s) (preview): they get the repository's default token, which can write in older repositories and organisations.
  MEDIUM   unpinned-action  line 16
           some-org/deploy-preview@v2 names a tag, which its owner can move: a third-party action in a job that may have a token that can write and uses secrets (DEPLOY_TOKEN).
  LOW      dangerous-trigger  line 3
           issue_comment runs with the repository's secrets and a token that can write, on events that outsiders cause.
  LOW      unpinned-action  line 9
           actions/checkout@v4 names a tag, which its owner can move: GitHub's own action.
  LOW      credential-persistence  line 9
           Job `preview` keeps the job token in .git/config after the checkout, where every later step and tool can read it.

No findings in 1 file(s): demo/.github/workflows/ci.yml

What to do
  pwn-request: Pull request code runs with the repository's token and secrets. Build and test pull request code in a pull_request workflow, which gets no secrets. ...
  template-injection: Text an outsider controls is pasted into a script. Hand the value over in an environment variable and use it quoted: ...
  ...

2 file(s), 7 finding(s): 2 critical, 2 medium, 3 low.
Score 0/100, grade F (the score of the worst file).
```

## Quick start

```bash
python3 scanner.py local                          # this folder: .github/workflows/, every action.yml, the lockfile
python3 scanner.py local ~/code/app ~/code/api    # several checkouts, or single files
python3 scanner.py local --online                 # also look up every action the workflows use on GitHub
python3 scanner.py repo OWNER/REPO                # a repository on GitHub, nothing is cloned
python3 scanner.py repo OWNER/REPO@v2.1.0         # at a tag, branch or commit
python3 scanner.py action OWNER/REPO@v4           # evaluate one action before you depend on it
python3 test_scanner.py                           # the tests: no network, a few seconds
```

Options, for all three commands:

| Option | What it does |
|---|---|
| `--fail-on critical\|high\|medium\|low` | Exit with 1 if a finding at or above this severity exists. Default: `high`. |
| `--min-score N` | Exit with 1 if the score is below N. |
| `--format text\|json\|sarif` | `json` is the whole report as one document; `sarif` is for GitHub code scanning. |
| `--output FILE` | Write the report to a file instead of the terminal. |
| `--sarif FILE` | Write a SARIF report in addition to the chosen format. |

| Exit code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on`, and the score is not below `--min-score`. |
| 1 | A finding at or above `--fail-on`, or a score below `--min-score`. |
| 2 | The scan could not run: a path that does not exist, a repository that cannot be read. |

`local` without `--online` uses no network at all. `repo`, `action` and `--online` call the GitHub
API; without a token GitHub allows 60 requests an hour, with one 5,000:

```bash
GITHUB_TOKEN="$(gh auth token)" python3 scanner.py action docker/build-push-action
```

The token is sent to `api.github.com` only. A token without any permission is enough for public
repositories.

## The score

| Severity | Points it costs | Meaning |
|---|---|---|
| critical | 80 | Someone without access to the repository can run code with its secrets or its write token. |
| high | 20 | The same, with a condition in the way: an approval, a maintainer's action, a sandbox. Or a control that is switched off. |
| medium | 6 | Needs something else to go wrong first: an action's tag gets moved, a cache gets poisoned, a token leaks. |
| low | 1 | Hygiene. It makes other findings worse and costs little to fix. |

- A file starts at 100. Each finding costs its points, and **one rule costs points three times
  at most per file**, so a file with forty unpinned actions is not worse than one with three.
- **A repository gets the score of its worst file.** An attacker needs one workflow, not the average.
- Grades: **A** from 90, **B** from 75, **C** from 50, **D** from 25, **F** below. One critical
  finding is always an F.
- A file that cannot be read is a `high` finding, not a pass: nothing in it was checked.

Severity is not fixed per rule. The scanner works out, for each job:

- **who can start it**: anyone (`pull_request_target`, `issue_comment`, `issues`, `workflow_run`,
  ...), anyone with a pull request (`pull_request`), or only people with write access;
- **what it can reach**: a token that can write, named secrets, cloud credentials through OIDC,
  or nothing (`permissions: {}` and no secrets);
- **what stands in between**: a check of the author, a label, an environment that needs
  approval. An approval counts only when the checkout names the approved commit. If it names a
  branch or a pull request number, a push after the approval is what runs, and the finding says so.

## What it checks

39 rules. `python3 scanner.py local --format json` lists each finding with its rule; the text
report ends with what to do for every rule that fired.

**Outsiders running code**

| Rule | Severity | What it finds |
|---|---|---|
| `pwn-request` | critical to low | A privileged workflow checks out pull request code and runs it. Knows that `actions/checkout` v7 refuses this unless `allow-unsafe-pr-checkout` is set, follows `gh pr checkout` and `git fetch` + `git checkout` in scripts, and tells a fetch that is only read from a checkout that is run. |
| `template-injection` | critical to low | `${{ }}` with text an outsider wrote (issue and pull request titles, bodies, comments, branch names, commit messages) pasted into a script, into `actions/github-script`, or into 22 other actions that run their input. Only reported for triggers that fill that context, and not when the context is only compared. |
| `github-env-write` | high, medium | Outsider's text written to `GITHUB_ENV` or `GITHUB_PATH`, followed through shell variables. |
| `artifact-poisoning` | medium | A `workflow_run` workflow downloads the artifact of the run that started it. |
| `self-hosted-runner` | high, medium | Pull requests or other outside events reach a self-hosted runner. |
| `dangerous-trigger` | low | `pull_request_target`, `workflow_run`, `issue_comment`: a marker, so you know which files to read twice. |

**AI agents in workflows**

| Rule | Severity | What it finds |
|---|---|---|
| `ai-agent-open-access` | high to low | `anthropics/claude-code-action`, `openai/codex-action`, `google-github-actions/run-gemini-cli` or a CLI agent with its guard rails off: open to users without write access, open to all bots, fork pull requests allowed, sandbox or permission prompts disabled. |
| `ai-prompt-injection` | critical to medium | Issue, comment or pull request text reaches the prompt of an agent that holds a token or secrets, or an agent without an access check runs on a trigger anyone can cause. |

**Tokens and secrets**

| Rule | Severity | What it finds |
|---|---|---|
| `excessive-permissions` | high to low | No `permissions:` block, `write-all`, write permissions for every job. |
| `unscoped-app-token` | medium | A GitHub App token created without `permission-*` inputs: it gets everything the app has. |
| `secrets-inherit` | medium, low | `secrets: inherit` hands a called workflow every secret. |
| `all-secrets-exposed` | high, medium | `toJSON(secrets)` or `secrets[...]` with a computed name: the runner receives every secret. |
| `secret-stealer` | critical, high | The shape of the 2026 credential stealers: every secret serialised and sent over the network, the runner's memory read, hidden text decoded and run. |
| `credential-persistence` | high, low | The whole checkout uploaded as an artifact with the token inside; a checkout older than v6 that leaves the token in `.git/config`. |
| `hardcoded-credentials` | high | Tokens, keys and registry passwords written in the file. |
| `long-lived-publish-token` | low | A stored token publishes to npm, PyPI, crates.io or RubyGems, which all accept trusted publishing. |

**Supply chain**

| Rule | Severity | What it finds |
|---|---|---|
| `unpinned-action` | medium, low | An action named by tag or branch. Medium for a third-party action in a job that holds something. Tags covered by GitHub's workflow lockfile (`.github/workflows/actions.lock`) are not reported. |
| `unpinned-workflow` | high to low | A reusable workflow named by tag or branch; high when it receives secrets. The lockfile does not cover these. |
| `unpinned-image` | medium, low | A container image without a digest, also when the image is named through the matrix. |
| `known-vulnerable-action` | as published | The version in use has an advisory in the GitHub Advisory Database. The version is read from the tag, or from the comment after a pinned hash. |
| `unverified-script` | medium | `curl ... \| sh` and its relatives, with no checksum. |
| `cache-poisoning` | medium | A job that publishes, or a workflow that runs for releases, restores a cache. |
| `lockfile-gap` | high to low | A lockfile exists, but a workflow or an action is missing from it, or an entry has no commit. |

**Logic that does not do what it says**

| Rule | Severity | What it finds |
|---|---|---|
| `always-true-condition` | high, medium | `if:` with text outside `${{ }}`, or a block scalar that ends in a line break: GitHub reads it as text, and text is true. |
| `spoofable-bot-check` | high, low | `github.actor == 'dependabot[bot]'`: true for anyone who gets the bot to act on their pull request. |
| `unsound-contains` | low | `contains('a list as one string', value)` also matches parts of it. |
| `insecure-commands` | high, medium | `ACTIONS_ALLOW_UNSECURE_COMMANDS`, `::set-env`, `::add-path`. |
| `debug-enabled` | low | Debug logging switched on in the file. |
| `hidden-unicode` | high | Invisible or direction-changing characters: the file reads differently from what runs. |
| `parse-error` | high | The file could not be read, so nothing in it was checked. |

**Action files** (`action.yml`)

| Rule | Severity | What it finds |
|---|---|---|
| `action-input-injection` | high to low | An input pasted into a script of a composite action. Medium for an action that others use, low for an action that only this repository calls. |
| `deprecated-runtime` | medium, low | `using: node12`, `node16` or `node20`. |

**With `--online`, and in `action` mode** (these ask GitHub)

| Rule | Severity | What it finds |
|---|---|---|
| `missing-action` | high | The repository of an action does not exist: whoever registers the name controls the step. |
| `renamed-action` | medium | The action is reached through a redirect that ends when someone registers the old name. |
| `archived-action` | high, medium | The action's repository is archived. |
| `impostor-commit` | high | The pinned commit is not on a tag, the default branch or a branch head of the repository it names: it may come from a fork. |
| `version-mismatch` | medium | The version in the comment is not the version of the pinned commit. |
| `mutable-release` | low | The action's release is not immutable: its tags can be moved. |
| `unmaintained-action` | low | No push to the repository for three years. |

`--online` also replaces the built-in advisory list with today's, and lowers `unpinned-action` to
low where the tag belongs to an immutable release, because that tag cannot be moved.

## Evaluate an action before you use it

`action` looks at one action from three sides and gives each a score:

```text
$ python3 scanner.py action aquasecurity/trivy-action@v0.28.0
...
aquasecurity/trivy-action at v0.28.0 is commit 915b19bbe73b92a6cf82a1bc12b087c9a19a5fe2 (v0.28.0)
  what runs in your job           15/100 F   the action file and 1 of the 2 action(s) it uses
  how it is published             20/100 F   release immutable: yes, archived: no, advisories in its history: 2
  the publisher's own workflows   85/100 B   5 workflow file(s): the way in for whoever wants to change the action
  do not use this version: it has a published advisory. Evaluate the fixed version instead.

8 file(s), 47 finding(s): 2 critical, 6 medium, 39 low.
Score 15/100, grade F (the lowest of the three).
```

- **What runs in your job**: the action file, and the action files of every action it uses, three
  levels deep. A composite action that pulls in an unpinned or vulnerable action brings it into
  your job.
- **How it is published**: whether the release is immutable, whether the repository is archived
  or abandoned, and the advisories for this version.
- **The publisher's own workflows**: scored like any repository. In March 2026 nearly every tag
  of `aquasecurity/trivy-action` was moved to a commit that stole secrets, with credentials
  taken from the publisher's own repository weeks earlier, by published accounts through a
  `pull_request_target` workflow. The workflows of a publisher are the way in to everyone who
  uses the action.

For a version without advisories the last line is the line to copy, pinned to the commit:

```text
  pin it like this:   uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
```

Without `@REF` the latest release is evaluated. `OWNER/REPO/DIR@REF` evaluates an action in a
subfolder.

## GitHub Action

```yaml
name: Actions security audit
on:
  pull_request:          # not pull_request_target: nothing here needs secrets
  push:
    branches: [main]
permissions: {}
jobs:
  audit:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read     # all it needs: findings go to annotations and the job summary
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - id: audit
        uses: sbabicz-labs/actions-security-audit@8137a12d44a7afebcf8109c87e12f374734263db  # v1.0.1
        with:
          fail-on: high          # critical | high | medium | low
          # min-score: "75"      # also fail below a B
          # online: "true"       # also look up every action on GitHub
          # path: "."            # space-separated directories or files
      - if: always()
        env:
          SCORE: ${{ steps.audit.outputs.score }}
          GRADE: ${{ steps.audit.outputs.grade }}
        run: echo "score $SCORE, grade $GRADE"
```

The hash is version v1.0.1. Every version is listed with its hash under [Versions](#versions). Name the
action by hash, never by `@main` or a tag.

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Directories or files to scan, space-separated. |
| `fail-on` | `high` | Fail the step at this severity or above. |
| `min-score` | `0` | Fail the step below this score. |
| `online` | `false` | Look up the actions in use on GitHub (advisories of today, archived, missing, impostor commits). |
| `token` | the job token | Only used for the lookups of `online`. It needs no permissions. |
| `report` | `actions-security-audit.json` | Where the JSON report goes. |
| `sarif` | empty | Where a SARIF report goes. Empty writes none. |

| Output | Value |
|---|---|
| `score`, `grade` | 0 to 100 and A to F. Empty if there was nothing to scan. |
| `findings` | Number of findings. |
| `failed` | `true` if the step failed on `fail-on` or `min-score`. |
| `report` | Path of the JSON report. |

Critical, high and medium findings appear as annotations on the lines, and the job summary has a
table of every finding with the fix for each rule.

To see the findings under **Security → Code scanning**, write a SARIF file and upload it. The
upload is the only step that needs a write permission:

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: sbabicz-labs/actions-security-audit@8137a12d44a7afebcf8109c87e12f374734263db  # v1.0.1
        with:
          sarif: actions-security-audit.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c  # v4.39.7
        with:
          sarif_file: actions-security-audit.sarif
```

The action is built for the untrusted files it reads:

- **No script injection.** Inputs reach the shell as environment variables only, and `fail-on`,
  `online` and `min-score` are checked against fixed forms before anything runs.
- **No workflow-command injection.** The scanner runs under `::stop-commands::` with a random
  token, so nothing it prints can act as a command. Annotations are escaped with GitHub's rules,
  Markdown and HTML are taken out of the job summary, and control characters never reach the log.
- **Nothing to download.** A composite action that runs the `scanner.py` of the commit you pinned
  on the runner's own `python3`. No setup step, no package, no container.
- **No token unless you ask.** Without `online: true` the scanner gets no token and makes no
  network request.

## Ignoring a finding

Put a comment on the line of the finding or on the line above it. Say why: the comment is the
record of the decision.

```yaml
      # actions-audit: ignore[pwn-request] the job has no secrets and runs in a throwaway VM
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
```

`ignore[rule-a, rule-b]` ignores those rules on that line, `ignore` without brackets every rule.
The report counts what was ignored.

## JSON output

```jsonc
{
  "tool": "actions-security-audit", "version": "1.0.1", "target": "demo",
  "summary": {"score": 0, "grade": "F", "files": 2, "findings": 7,
              "by_severity": {"critical": 2, "high": 0, "medium": 2, "low": 3},
              "ignored": 0, "fail_on": "high", "min_score": 0, "failed": true,
              "advisories_date": "2026-12-23", "online": false, "online_stopped": ""},
  "files": [{"path": "demo/.github/workflows/preview.yml", "kind": "workflow", "part": "", "score": 0, "grade": "F",
             "triggers": ["issue_comment"],
             "findings": [{"rule": "pwn-request", "severity": "critical", "line": 9, "message": "..."}]}],
  "rules": {"pwn-request": {"title": "...", "fix": "..."}}
}
```

Files are listed worst first. `score` and `grade` are `null` when no workflow or action file was
found. In `action` mode the report also has an `action` object with the commit, the tag, the
three scores and the line to pin, and `part` says which of the three a file counts towards.

## Next to other tools

Use this next to [zizmor](https://github.com/zizmorcore/zizmor) and
[actionlint](https://github.com/rhysd/actionlint), not instead of them. What each is for:

| Tool | What it gives you |
|---|---|
| **actionlint** | Correctness: syntax, types of expressions, shellcheck on scripts. Not a security scanner. |
| **zizmor** | The widest set of security audits for workflows, with auto-fixes and an online mode. No score. |
| **poutine** | Security rules for several CI systems and whole organisations. No score. |
| **OpenSSF Scorecard** | A score for the security posture of a whole repository; workflows are a few of its checks. |
| **this tool** | A score per workflow and per repository, severity that depends on what the job can reach, an evaluation of a single action, rules for AI agents, and awareness of the 2026 changes (workflow lockfiles, `actions/checkout` v7, immutable releases). |

Both tools were run on the same 1,713 workflows and 247 action files of 70 well-known public
repositories (zizmor 1.33.1, offline, default settings, December 2026):

| | zizmor | this tool |
|---|---|---|
| Findings | 9,297 | 3,644 |
| Rated high or critical | 2,831 | 32 |
| Template injection rated high or critical | 567 | 0 |

The difference in the last row is a difference in what "high" means. 444 of zizmor's 567 are
workflow inputs (`inputs.*`), which only someone with write access or the calling workflow can
set; most of the rest are names that cannot hold shell characters, such as a user name or a
commit hash. This tool reports inputs as low and keeps high and critical for text that a
stranger writes. Neither reading is wrong: zizmor tells you every place where text is pasted
into code, this tool ranks them by who holds the pen.

The comparison also showed what this tool was missing, and those checks were added from it: a
matrix computed from another job's output, GitHub App tokens without a scope, caches in workflows
that run for releases, steps grouped under `parallel:`, and a mistake in this repository's own CI.

What zizmor has and this tool does not: auto-fixes, a typosquatting check, checks of Dependabot
configuration, checks for obfuscated expressions and for secrets that are not masked, and a
longer record of use.

## How it was tested

- **79 rule cases** in `test_scanner.py`, each a small workflow with the severity it must get,
  and for most rules a near miss that must stay silent.
- **The YAML reader** is this project's own, because Python has none in its standard library. It
  was compared with PyYAML on 3,211 YAML files (the 70 repositories above and the test data of
  zizmor, poutine, actionlint and Scorecard): the same value for every file both can read, and no
  file that PyYAML reads and this reader does not. `CORPUS=/path python3 test_scanner.py` repeats
  the comparison on any folder of checkouts.
- **3,000 damaged files**: the test suite cuts and splices the test workflows at random and
  checks that every one of them returns a report instead of an exception.
- **Files written against the scanner.** It reads files that an attacker may have written, so it
  was attacked: 30 files built to make it hang (a line of 300,000 spaces, 100,000 unclosed
  expressions, aliases that unfold into billions of values, a list over 300,000 lines). Nine of
  them did hang it; each is fixed at its cause and now takes a second or less, and ten of them are
  in the test suite. A file over 2 MB or with a line over 100,000 characters is reported as not
  checked instead of read; the largest real workflow in the 70 repositories has 0.4 MB and lines
  of 7,000 characters. A link that points out of the scanned folder is not followed. What a
  workflow says is quoted before it becomes part of a request to GitHub.
- **A pretend GitHub** answers the lookups in the tests, so the online rules and `action` mode
  are tested without network.
- **Every critical and high finding** on the 70 repositories was read by hand against the
  workflow; the false ones became test cases. The 1,960 files take under five seconds.
- **The action's script** was run in a Linux container the way a runner runs it: against this
  repository, against a hostile file, with invalid inputs, and without network.
- **On a real runner.** The CI workflow of this repository runs on every push to `main`: the
  tests on three Python versions, the action scanning this repository (100, A), and the action
  failing on a workflow that is known to be bad (F).

## Advisories

`scanner.py` carries a snapshot of the GitHub Advisory Database for the `actions` ecosystem (73
advisories for 50 actions on 2026-12-23), so `local` works offline. `--online`, `repo` and
`action` fetch the current list. To refresh the snapshot in a copy of the file:

```bash
python3 advisories.py     # rewrites the block between BEGIN ADVISORIES and END ADVISORIES in scanner.py
```

Advisory data: [GitHub Advisory Database](https://github.com/advisories), licensed
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Limitations

- **Static and pattern-based.** It reads files; it does not run them. It will miss an injection
  that travels through a step output, a file or another job, and it will sometimes flag a
  workflow that has a protection it cannot see. Read the finding, and use an ignore comment with
  a reason when it is wrong.
- **A clean report is not proof.** The rules cover the known ways in. An A means none of them was
  found in the files that were scanned.
- **"Runs it" is a list of commands.** After a checkout of pull request code, the scanner looks
  for build tools and scripts of the workspace. A build tool that is not on the list makes the
  finding high instead of critical.
- **Reusable workflows in other repositories are not followed.** They are reported when unpinned,
  and `action` mode follows actions three levels deep, up to 25 actions.
- **Versions are read from tags and comments.** A pinned hash with no version comment cannot be
  matched against advisories offline; `--online` looks the commit up.
- **The YAML reader covers what workflows use**, not all of YAML: no complex keys, first document
  only. A file it cannot read, or one that is too large to read, is reported as `parse-error`
  with severity high. It never counts as clean.
- **`repo` reads one commit**, the default branch unless you name another. Workflows on other
  branches can run too.
- **Repository settings are out of scope**: default token permissions, who may approve runs,
  branch protection, the "require lockfile" policy. A workflow without `permissions:` is reported
  because the scanner cannot see the default.

## Versions

Every version is a release whose tag names one commit. In this repository a tag cannot be moved or deleted, and the files of a release cannot be replaced, by anyone, the owner included. Only the text of the release notes can still be edited. So the commit hash is the version: ask for that hash and you get exactly these files, or an error.

| Version | Date | Commit |
| --- | --- | --- |
| v1.0.1 | 2026-12-23 | `8137a12d44a7afebcf8109c87e12f374734263db` |
| v1.0.0 | 2026-12-23 | `dcfcae97d956ae95cc21e1a4119af1d94a1c90ff` |

A version is added to this table in the commit after its release, because a commit cannot contain its own hash.

### Get exactly one version

In GitHub Actions, name the commit. A tag or a branch name can be pointed somewhere else later, a commit hash cannot:

```yaml
      - uses: sbabicz-labs/actions-security-audit@8137a12d44a7afebcf8109c87e12f374734263db   # v1.0.1
```

Anywhere else, download the scanner from that commit and check the file before running it:

```sh
curl -fsSLo scanner.py https://raw.githubusercontent.com/sbabicz-labs/actions-security-audit/8137a12d44a7afebcf8109c87e12f374734263db/scanner.py
echo "ca9fcff62c0c583734539ef0e940f9b488aa5471716ff6d72e1bd1d021b2631c  scanner.py" | shasum -a 256 -c -   # stops here if the file is not the one from v1.0.1
python3 scanner.py local .
```

Or take the whole repository at that commit:

```sh
git clone https://github.com/sbabicz-labs/actions-security-audit
cd actions-security-audit
git checkout --detach 8137a12d44a7afebcf8109c87e12f374734263db   # v1.0.1
python3 test_scanner.py                                             # ends with: all checks passed
```

### Check a version

```sh
git ls-remote https://github.com/sbabicz-labs/actions-security-audit v1.0.1   # prints the commit the tag names: compare it with the table
gh release verify v1.0.1 -R sbabicz-labs/actions-security-audit   # checks GitHub's signed record of that release
git rev-parse HEAD   # inside a clone: the commit you are on
```

## Contributing

Pull requests and issues are switched off: this repository takes no contributions. Fork it if you want to change it.

## License

[MIT](LICENSE). The advisory snapshot inside `scanner.py` comes from the GitHub Advisory Database (CC BY 4.0).
