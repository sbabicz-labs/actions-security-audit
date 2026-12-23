#!/usr/bin/env python3
"""Score the security of GitHub Actions workflows and actions.

  python3 scanner.py local [PATH ...]               # a checkout: workflows, action files, lockfile. Offline
  python3 scanner.py repo OWNER/REPO[@REF]          # the same for a repository on GitHub, nothing is cloned
  python3 scanner.py action OWNER/REPO[/DIR][@REF]  # evaluate one action before you depend on it

Each file gets a score from 0 to 100 and a grade from A to F; the target gets the score of its worst file.
--online also looks up every action the workflows use: advisories, archived or missing repositories,
commits that are not in the repository they name. Set GITHUB_TOKEN to raise the GitHub API rate limit.
Exit code 1 if a finding at or above --fail-on (default: high) exists or the score is below --min-score, 2 on errors.
Needs Python 3.9 or newer and nothing else.
"""
import argparse
import bisect
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "1.0.1"
SEVERITIES = ("critical", "high", "medium", "low")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
WEIGHTS = {"critical": 80, "high": 20, "medium": 6, "low": 1}  # points a finding costs
PER_RULE = 3  # one rule costs points at most this many times per file
MAX_FILE, MAX_LINE, MAX_NODES = 2_000_000, 100_000, 2_000_000  # past these a file is reported, not read: the largest real workflow seen is 0.4 MB
OVERSIZE = "\x00oversize"  # stands for the text of a file that was too large to read

# ---------- YAML ----------
# ponytail: reads the YAML that workflows are written in (block and flow collections, every scalar
# style, anchors, merge keys), not the whole specification: no complex keys ("? "), first document
# only. Every scalar stays a string. A file it cannot read is reported as parse-error, never skipped.
# test_scanner.py compares it with PyYAML on any corpus you point it at.


class YamlError(Exception):
    pass


class S(str):
    """A scalar that knows the line it starts on and how it was written: | > " ' or plain."""
    line = 0
    block = ""


class M(dict):
    def __init__(self, line=0):
        super().__init__()
        self.line, self.lines = line, {}


class L(list):
    line = 0


def _scalar(text, line, block=""):
    s = S(text)
    s.line, s.block = line, block
    return s


def _indent(raw):
    return len(raw) - len(raw.lstrip(" "))


def _uncomment(t):
    m = re.search(r"(?:^|\s)#", t)
    return t[:m.start()] if m else t


_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
        "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028", "P": "\u2029"}


def _unescape(t):
    def one(m):
        c = m.group(1)
        return chr(int(c[1:], 16)) if c[0] in "xuU" and len(c) > 1 else _ESC.get(c, "\\" + c)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U000[0-9a-fA-F]{5}|.)", one, t, flags=re.S)


def _close(t, p, q):
    """Index of the quote that closes a scalar whose text starts at t[p], or -1."""
    while p < len(t):
        if q == '"' and t[p] == "\\":
            p += 2
        elif t[p] == q:
            if q == "'" and t[p + 1:p + 2] == "'":
                p += 2
            else:
                return p
        else:
            p += 1
    return -1


def _fold_quoted(frags, q):
    """The pieces of a quoted scalar, one per line, as the string they stand for."""
    text, blanks = (frags[0] if len(frags) == 1 else frags[0].rstrip(" \t")), 0
    for k, f in enumerate(frags[1:], 1):
        last = k == len(frags) - 1
        f = f.lstrip(" \t") if last else f.strip(" \t")
        if not f and not last:
            blanks += 1
            continue
        if q == '"' and (len(text) - len(text.rstrip("\\"))) % 2:  # a backslash before the line break joins the lines
            text = text[:-1] + f
        else:
            text += ("\n" * blanks if blanks else " ") + f
        blanks = 0
    return _unescape(text) if q == '"' else text.replace("''", "'")


def _fold_block(lines):
    text, pending, prev_more, first = "", 0, False, True
    for ln in lines:
        if not ln:
            pending += 1
            continue
        more = ln[0] in " \t"
        if first:
            text = "\n" * pending + ln
        elif more or prev_more:
            text += "\n" * (pending + 1) + ln
        else:
            text += ("\n" * pending if pending else " ") + ln
        pending, prev_more, first = 0, more, False
    return text


def _split_key(t):
    """'key: rest' -> (key, offset of rest). None when the line does not start a mapping entry."""
    if t[0] in "\"'":
        end = _close(t, 1, t[0])
        m = re.match(r"\s*:(?:\s+|$)", t[end + 1:]) if end > 0 else None
        if not m:
            return None
        return (_unescape(t[1:end]) if t[0] == '"' else t[1:end].replace("''", "'")), end + 1 + m.end()
    m = re.search(r":(?:\s|$)", t)
    if not m or t[0] in "[{" or re.search(r"(?:^|\s)#", t[:m.start()]):
        return None
    return t[:m.start()].rstrip(), len(t) - len(t[m.end():].lstrip())


def _flow_end(t, st):
    """Index after the bracket that closes the flow collection starting at t[0], or 0 if it is still open.
    st is [position, depth, may a scalar start here, open quote]: a longer text is read on from where the last call stopped."""
    p, depth, start, quote = st
    while p < len(t):
        c = t[p]
        if quote:
            if (quote == '"' and c == "\\") or (c == quote == "'" and t[p + 1:p + 2] == "'"):
                if p + 1 >= len(t):
                    break  # the second half of the pair is on the next line
                p += 1
            elif c == quote:
                quote, start = "", False
        elif c in "\"'" and start:
            quote = c
        elif c == "#" and (p == 0 or t[p - 1] in " \t\n"):
            p = t.find("\n", p)
            if p < 0:
                p = len(t)
                break
            continue
        else:
            if c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
                if not depth:
                    return p + 1
            start = c in "[{,: \t\n"
        p += 1
    st[:] = [p, depth, start, quote]
    return 0


_DASH = re.compile(r"-(?: |$)")
_FLOW_REF = re.compile(r"([*&])([^\s,\[\]{}]+)\s*")
_FLOW_PLAIN = re.compile(r"(?:[^,\[\]{}:#]|:(?![\s,\[\]{}])|(?<=\S)#)+")


class _Yaml:
    def __init__(self, text):
        self.L = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.i, self.anchors, self.started = 0, {}, False

    def err(self, i, msg):
        raise YamlError(f"line {i + 1}: {msg}")

    def peek(self):
        """Index of the next line with content, or None."""
        while self.i < len(self.L):
            raw = self.L[self.i]
            t = raw.strip()
            if raw.startswith("...") or (self.started and raw.startswith("---")):  # the first document ends
                self.i = len(self.L)
                break
            if not t or t[0] == "#" or (raw[0] == "%" and not self.started) or raw.rstrip() == "---":
                self.i += 1
                continue
            if raw.startswith("--- "):
                self.L[self.i] = raw = raw[4:].lstrip()
            if "\t" in raw[:len(raw) - len(raw.lstrip())]:
                self.err(self.i, "tab in the indentation")
            self.started = True
            return self.i
        return None

    def node(self, floor, parent):
        """The node that starts on the next line, if that line is indented by at least `floor`."""
        i = self.peek()
        if i is None or _indent(self.L[i]) < floor:
            return _scalar("", len(self.L) if i is None else i)
        ind = _indent(self.L[i])
        t = self.L[i][ind:].rstrip()
        if _DASH.match(t):
            return self.seq(ind)
        if t.startswith("? "):
            self.err(i, "complex keys are not supported")
        if t[0] in "&!":
            return self.value(i, ind, t, parent, True)
        if _split_key(t):
            return self.map(ind)
        return self.inline(i, ind, parent)

    def value(self, i, col, rest, n, in_seq):
        """What follows 'key:' or '- ' on line i. n is the indent of the mapping or sequence it is in."""
        anchor = None
        while True:
            m = re.match(r"(&[^\s,\[\]{}]+|!\S*)(?:\s+|$)", rest)
            if not m:
                break
            if rest[0] == "&":
                anchor = m.group(1)[1:]
            col, rest = col + m.end(), rest[m.end():]
        if not rest or rest[0] == "#":
            self.i = i + 1
            j = self.peek()
            ind = _indent(self.L[j]) if j is not None else -1
            if ind > n:
                val = self.node(n + 1, n)
            elif ind == n and not in_seq and _DASH.match(self.L[j][n:]):
                val = self.seq(n)  # a sequence may sit at the indent of its key
            else:
                val = _scalar("", i + 1)
        elif in_seq:
            self.L[i] = " " * col + rest  # the item now reads like a node of its own
            val = self.node(col, n)
        else:
            val = self.inline(i, col, n)
        if anchor:
            self.anchors[anchor] = val
        return val

    def map(self, n):
        out = M(self.i + 1)
        while True:
            i = self.peek()
            if i is None or _indent(self.L[i]) < n:
                break
            ind = _indent(self.L[i])
            t = self.L[i][ind:].rstrip()
            if ind == n and _DASH.match(t):
                break  # a list item at this indent ends the mapping; whoever called decides whether it may stand there
            kv = _split_key(t) if ind == n else None
            if not kv:
                self.err(i, "expected 'key: value'")
            key, off = kv
            val = self.value(i, n + off, t[off:], n, False)
            if key == "<<":
                for src in (val if isinstance(val, list) else [val]):
                    for k, v in (src.items() if isinstance(src, dict) else ()):
                        if k not in out:
                            out[k], out.lines[k] = v, getattr(src, "lines", {}).get(k, i + 1)
            else:
                out[key], out.lines[key] = val, i + 1
        return out

    def seq(self, n):
        out = L()
        out.line = self.i + 1
        while True:
            i = self.peek()
            if i is None or _indent(self.L[i]) < n:
                break
            raw = self.L[i].rstrip()
            if _indent(raw) > n:
                self.err(i, "unexpected indentation")
            if not _DASH.match(raw[n:]):
                break
            rest = raw[n + 1:].lstrip(" ")
            out.append(self.value(i, len(raw) - len(rest), rest, n, True))
        return out

    def inline(self, i, col, parent):
        t = self.L[i][col:].rstrip()
        if t[0] in "|>" and re.match(r"[|>][+\-0-9]*\s*(?:#.*)?$", t):
            return self.block(i, t, parent)
        if t[0] == "*":
            name = _uncomment(t[1:]).strip()
            if name not in self.anchors:
                self.err(i, f"unknown alias *{name}")
            self.i = i + 1
            return self.anchors[name]
        if t[0] in "[{":
            return self.flow(i, col)
        if t[0] in "\"'":
            return self.quoted(i, col)
        parts, j, blanks = [_uncomment(t).rstrip()], i + 1, 0
        while j < len(self.L):  # a plain scalar goes on while the lines stay indented deeper than its parent
            raw = self.L[j]
            line = raw.strip()
            if not line:
                blanks, j = blanks + 1, j + 1
                continue
            if _indent(raw) <= parent or line[0] == "#":
                break
            parts.append(("\n" * blanks if blanks else " ") + _uncomment(line).rstrip())
            blanks, j = 0, j + 1
        if any(re.search(r":(?:\s|$)", part) for part in parts):
            self.err(i, "a second 'key: value' on one line, or a value that needs quotes")
        self.i = j
        return _scalar("".join(parts), i + 1)

    def quoted(self, i, col):
        q, buf, j, frags = self.L[i][col], self.L[i][col + 1:], i, []
        while True:
            end = _close(buf, 0, q)
            if end >= 0:
                break
            frags.append(buf)
            j += 1
            if j >= len(self.L):
                self.err(i, "a quoted scalar is not closed")
            buf = self.L[j]
        frags.append(buf[:end])
        tail = buf[end + 1:].strip()
        if tail and tail[0] != "#":
            self.err(j, "unexpected text after a quoted scalar")
        self.i = j + 1
        return _scalar(_fold_quoted(frags, q), i + 1, q)

    def block(self, i, head, parent):
        m = re.match(r"([|>])([+-]?)([1-9]?)([+-]?)", head)
        style, chomp = m.group(1), m.group(2) or m.group(4)
        cind = max(parent, 0) + int(m.group(3)) if m.group(3) else None
        lines, j = [], i + 1
        while j < len(self.L):
            raw = self.L[j]
            if not raw.strip():
                lines.append(raw[cind:] if cind is not None and len(raw) > cind else "")
                j += 1
                continue
            ind = _indent(raw)
            if cind is None:
                if ind <= parent:
                    break
                cind = ind
            if ind < cind:
                break
            lines.append(raw[cind:])
            j += 1
        self.i = j
        k = len(lines)
        while k and not lines[k - 1]:
            k -= 1
        body, trail = lines[:k], len(lines) - k
        text = "\n".join(body) if style == "|" else _fold_block(body)
        if body and j == len(self.L) and not trail:
            pass  # the file ends inside the last line: there is no line break to keep
        elif body:
            text += "" if chomp == "-" else "\n" * (1 + trail if chomp == "+" else 1)
        elif chomp == "+":
            text = "\n" * trail
        return _scalar(text, i + 1, style)

    def flow(self, i, col):
        j, buf, st, step = i + 1, self.L[i][col:], [0, 0, True, ""], 1
        while True:
            end = _flow_end(buf, st)
            if end:
                break
            if j >= len(self.L):
                self.err(i, "a flow collection is not closed")
            buf += "\n" + "\n".join(self.L[j:j + step])  # twice as many lines each time: the text is copied a few times, not once per line
            j, step = j + step, step * 2
        j = i + buf.count("\n", 0, end)  # the line it closes on
        tail = buf[end:].split("\n", 1)[0].strip()
        if tail and tail[0] != "#":
            self.err(j, "unexpected text after a flow collection")
        self.i, self.f, self.fl = j + 1, buf[:end], i + 1
        self.fnl = [k for k, c in enumerate(self.f) if c == "\n"]
        return self.fnode(0)[0]

    def fskip(self, p):
        t = self.f
        while p < len(t):
            if t[p] in " \t\n":
                p += 1
            elif t[p] == "#" and (p == 0 or t[p - 1] in " \t\n"):
                q = t.find("\n", p)
                p = len(t) if q < 0 else q
            else:
                break
        return p

    def fnode(self, p):
        t = self.f
        p = self.fskip(p)
        line = self.fl + bisect.bisect_left(self.fnl, p)
        c = t[p:p + 1]
        if c in ("[", "{"):
            out, close = (L(), "]") if c == "[" else (M(line), "}")
            out.line = line
            p = self.fskip(p + 1)
            while t[p:p + 1] != close:
                if p >= len(t):
                    self.err(line - 1, "a flow collection is not closed")
                key, p = self.fnode(p)
                p = self.fskip(p)
                val = None
                if t[p:p + 1] == ":":
                    val, p = self.fnode(p + 1)
                    p = self.fskip(p)
                if c == "{":
                    out[str(key)], out.lines[str(key)] = (_scalar("", line) if val is None else val), getattr(key, "line", line)
                elif val is None:
                    out.append(key)
                else:  # [key: value] is a sequence holding a one-pair mapping
                    pair = M(line)
                    pair[str(key)] = val
                    out.append(pair)
                if t[p:p + 1] == ",":
                    p = self.fskip(p + 1)
                elif t[p:p + 1] != close:
                    self.err(line - 1, "expected ',' in a flow collection")
            return out, p + 1
        if c and c in "\"'":
            end = _close(t, p + 1, c)
            return _scalar(_fold_quoted(t[p + 1:end].split("\n"), c), line, c), end + 1
        m = _FLOW_REF.match(t, p)
        if m and m.group(1) == "*":
            if m.group(2) not in self.anchors:
                self.err(line - 1, f"unknown alias *{m.group(2)}")
            return self.anchors[m.group(2)], m.end()
        if m:
            val, p = self.fnode(m.end())
            self.anchors[m.group(2)] = val
            return val, p
        m = _FLOW_PLAIN.match(t, p)
        if not m:
            return _scalar("", line), p  # an empty value, as in {a: , b: }
        return _scalar(" ".join(m.group(0).split()), line), m.end()


def _weight(node, memo):
    """How many nodes a value has once its aliases are written out."""
    if not isinstance(node, (dict, list)):
        return 1
    if id(node) not in memo:
        memo[id(node)] = 0  # a value cannot contain itself here: aliases only point backwards
        memo[id(node)] = 1 + sum(_weight(v, memo) for v in (node.values() if isinstance(node, dict) else node))
    return memo[id(node)]


def load(text):
    y = _Yaml(text)
    doc = y.node(0, -1)
    if y.peek() is not None:
        y.err(y.i, "unexpected content")
    if y.anchors and _weight(doc, {}) > MAX_NODES:
        raise YamlError("line 1: the aliases unfold into more than two million values")
    return doc


# ---------- rules ----------

RULES = {  # id: (what is wrong, what to do)
    "pwn-request": ("Pull request code runs with the repository's token and secrets",
                    "Build and test pull request code in a pull_request workflow, which gets no secrets. If a privileged "
                    "workflow must read it, check it out in a separate job with `permissions: {}` and no secrets, and never run it."),
    "template-injection": ("Text an outsider controls is pasted into a script",
                           "Hand the value over in an environment variable and use it quoted: "
                           "`env: {TITLE: \"${{ github.event.issue.title }}\"}` and then `\"$TITLE\"` in the script."),
    "github-env-write": ("Untrusted data is written to GITHUB_ENV or GITHUB_PATH",
                         "Later steps trust these files. Do not write untrusted values to them; use step outputs."),
    "ai-agent-open-access": ("An AI agent runs without its guard rails",
                             "Keep the action's default of running only for people with write access, keep its sandbox on, "
                             "and give it only the tools the task needs."),
    "ai-prompt-injection": ("Text an outsider controls reaches an AI agent that holds credentials",
                            "Treat issue, comment and pull request text as hostile instructions. Run the agent with a read-only "
                            "token and no other secrets, restrict who can trigger it, and do the privileged part in a later job."),
    "excessive-permissions": ("The job token can do more than the job needs",
                              "Put `permissions: {}` or `contents: read` at the top of the workflow and grant each job only what it uses."),
    "unscoped-app-token": ("A GitHub App token with every permission of the app",
                           "List what the job needs: `permission-contents: read`, `permission-pull-requests: write`, and name the repositories."),
    "secrets-inherit": ("A called workflow receives every secret",
                        "Pass the secrets it needs by name instead of `secrets: inherit`."),
    "all-secrets-exposed": ("The whole secrets context is handed over",
                            "Reference each secret by name. `toJSON(secrets)` and `secrets[...]` give the job every secret of the repository."),
    "secret-stealer": ("The workflow behaves like a credential stealer",
                       "Treat the repository as compromised: find who added this, rotate every secret the workflow could reach, "
                       "and check the run history for gaps."),
    "credential-persistence": ("The checkout leaves the token on disk",
                               "Add `persist-credentials: false` to actions/checkout, or use checkout v6 or newer."),
    "hardcoded-credentials": ("A credential is written in the file",
                              "Revoke it now, then store the new one as an encrypted secret."),
    "insecure-commands": ("Deprecated workflow commands are switched on",
                          "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use the GITHUB_ENV and GITHUB_PATH files."),
    "debug-enabled": ("Debug logging is switched on in the file",
                      "Remove ACTIONS_STEP_DEBUG and ACTIONS_RUNNER_DEBUG: debug logs can print secrets."),
    "unpinned-action": ("An action is not pinned to a commit",
                        "Pin it to the full commit hash, with the version in a comment: `uses: owner/action@<40 hex digits> # v1.2.3`. "
                        "Or lock the workflow with `gh actions-lock`."),
    "unpinned-workflow": ("A reusable workflow is not pinned to a commit",
                          "Pin it to the full commit hash. The workflow lockfile does not cover reusable workflows from other repositories."),
    "unpinned-image": ("A container image is not pinned to a digest",
                       "Add the digest: `image: name:tag@sha256:...`."),
    "known-vulnerable-action": ("This version of the action has a published advisory",
                                "Update to the first patched version and pin it by commit hash."),
    "unverified-script": ("A script is downloaded and run without a check",
                          "Download a fixed version, compare its checksum, then run it."),
    "lockfile-gap": ("The workflow lockfile does not cover this",
                     "Run `gh actions-lock` and commit `.github/workflows/actions.lock`."),
    "dangerous-trigger": ("This trigger runs with secrets on events that outsiders cause",
                          "Keep it only if the workflow needs the secrets, and make sure it never runs or reads pull request code."),
    "spoofable-bot-check": ("A bot check that an attacker can pass",
                            "`github.actor` is whoever caused the latest event, not the author. Compare "
                            "`github.event.pull_request.user.login` instead."),
    "always-true-condition": ("A condition that is always true",
                              "Write the whole condition as one expression: `if: ${{ a && b }}`, or with `>-` when it spans lines."),
    "unsound-contains": ("contains() on a string also matches parts of it",
                         "Compare against a list: `contains(fromJSON('[\"refs/heads/main\"]'), github.ref)`."),
    "self-hosted-runner": ("Outside events run on a self-hosted runner",
                           "Use ephemeral runners for anything pull requests can reach, or keep those jobs on hosted runners."),
    "cache-poisoning": ("A job that publishes restores a cache",
                        "Build what you publish without caches. A cache entry written by a less trusted workflow ends up in the release."),
    "artifact-poisoning": ("A privileged workflow trusts an artifact from another run",
                           "Treat the artifact as attacker-controlled: unpack it into a temporary folder, validate every value, never run it."),
    "long-lived-publish-token": ("A stored token publishes where trusted publishing exists",
                                 "Switch to trusted publishing (OIDC): the registry then accepts only this workflow and there is no token to steal."),
    "hidden-unicode": ("Invisible or direction-changing characters",
                       "Delete them. They make a file read differently from what runs."),
    "action-input-injection": ("An action input is pasted into a script",
                               "Pass inputs through `env:` and use them quoted. Callers hand this action text they do not control."),
    "deprecated-runtime": ("The action runs on a Node.js version that is end of life",
                           "Move the action to `using: node24`."),
    "parse-error": ("The file could not be read, so nothing in it was checked",
                    "Fix the YAML. If GitHub accepts the file as it is, the gap is in this scanner: check the file by hand."),
    "missing-action": ("The action's repository does not exist",
                       "Remove the step or replace the action. Whoever registers that name controls what runs here."),
    "renamed-action": ("The action is reached through a redirect",
                       "Use the current name. The redirect ends when someone registers the old name again."),
    "archived-action": ("The action's repository is archived", "Replace it: an archived action gets no security fixes."),
    "impostor-commit": ("The pinned commit is not in the action's repository",
                        "A commit of a fork can be addressed through the parent's name. Pin a commit that a tag or branch of the repository contains."),
    "version-mismatch": ("The version comment does not match the pinned commit",
                         "Fix the comment or the hash, so reviewers and update tools see the version that runs."),
    "mutable-release": ("Release tags of this action can still be moved",
                        "Use the action by commit hash. Its publisher can switch on immutable releases to protect tags."),
    "unmaintained-action": ("The action has not changed for years", "Check that it still gets fixes, or replace it."),
}

PRIV = {"pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "workflow_run",
        "commit_comment", "fork", "watch", "gollum"}  # outsiders cause these, and they run with secrets
PRLIKE = {"pull_request", "pull_request_review", "pull_request_review_comment", "workflow_call"}
FAMILY = [  # the events that fill a context with text an outsider wrote
    (r"github\.event\.issue\.", {"issues", "issue_comment"}),
    (r"github\.event\.comment\.", {"issue_comment", "discussion_comment", "commit_comment", "pull_request_review_comment"}),
    (r"github\.event\.pull_request\.|github\.head_ref$", {"pull_request_target", "pull_request", "pull_request_review",
                                                          "pull_request_review_comment"}),
    (r"github\.event\.review\.", {"pull_request_review"}),
    (r"github\.event\.(discussion|answer)\.", {"discussion", "discussion_comment"}),
    (r"github\.event\.workflow_run\.", {"workflow_run"}),
    (r"github\.event\.(head_commit|commits)\.", {"push"}),
    (r"github\.event\.pages\.", {"gollum"}),
]
T_FREE = re.compile(r"""github\.head_ref
    |github\.event\.(issue|pull_request|discussion)\.(title|body)
    |github\.event\.(comment|review|answer)\.body
    |github\.event\.pull_request\.head\.(ref|label)
    |github\.event\.pull_request\.head\.repo\.(default_branch|description|homepage)
    |github\.event\.pages\.\*\.(page_name|title)
    |github\.event\.(commits\.\*|head_commit)\.(message|(author|committer)\.(name|email))
    |github\.event\.workflow_run\.(head_branch|display_title|head_commit\.(message|(author|committer)\.(name|email))
        |pull_requests\.\*\.head\.ref|head_repository\.description)
    |github\.event\.changes\.(title|body|name)\.from""", re.X)
T_OBJECT = re.compile(r"github\.event(\.(issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run))?")
T_LABEL = re.compile(r"github\.event\.label\.name|github\.event\.(issue|pull_request)\.labels\.\*\.name"
                     r"|github\.event\.(issue|pull_request)\.milestone\.(title|description)|github\.event\.client_payload\..+")
T_INPUT = re.compile(r"(github\.event\.)?inputs\..+|github\.ref(_name)?|github\.event\.release\.(tag_name|name|body)")  # write access needed

EXPR = re.compile(r"\$\{\{((?:[^}$]|\}(?!\})|\$(?!\{\{))*)\}\}")
CTX = re.compile(r"(?<![\w.-])(github|inputs|env|secrets|steps|needs|matrix|vars)((?:\.[\w*-]+)+)", re.I)
USES = re.compile(r"([\w.-]+)/([\w.-]+)((?:/[^@\s]+)?)@(\S+)")
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
TRUSTED_OWNERS = ("actions", "github")  # GitHub's own actions

SECRETS = [(n, re.compile(rx)) for n, rx in (
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T\w+/B\w+/\w{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}"),
    ("Docker Hub token", r"\bdckr_pat_[\w-]{27,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Anthropic API key", r"\bsk-ant-[\w-]{40,}"),
    ("private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
)]
PR_REF = re.compile(r"head\.(sha|ref)|head_ref|merge_commit_sha|refs/pull/|workflow_run\.(head_sha|head_branch|head_commit)"
                    r"|workflow_run\.pull_requests", re.I)
PR_REPO = re.compile(r"head\.repo\.full_name|workflow_run\.head_repository", re.I)
COMPUTED_REF = re.compile(r"(?:steps|needs)\.[\w.-]*outputs\.[\w-]*(?:sha|ref|head|branch)", re.I)
_PR_NAME = r"(?:pull/|head\.sha|head\.ref|head_ref|HEAD_SHA|HEAD_REF|PR_SHA|PR_REF|PR_BRANCH)"
RUN_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+pull\b[^\n]{0,400}\bpull/|\bgit\s+(?:checkout|switch|merge)\b[^\n]{0,400}" + _PR_NAME, re.I)
RUN_FETCH = re.compile(r"\bgit\s+fetch\b[^\n]{0,400}" + _PR_NAME, re.I)
RUN_SWITCH = re.compile(r"\bgit\s+(?:checkout|switch|merge|reset|rebase|cherry-pick|worktree\s+add)\b[^\n]{0,400}")
# ponytail: a list of commands that run files of the workspace; a build tool that is not listed makes the finding high instead of critical
EXEC = re.compile(r"""\b(?:npm|pnpm|yarn|bun)\s+(?:ci|install|i|run|test|build|exec|start)\b(?![^\n]{0,400}\s-g\b)|\bnpx\b
    |\bpip3?\s+install\b[^\n]{0,400}(?:\s\.|\s-r\b|\s-e\b)|\bpython3?\s+(?:-m\s+(?:pytest|build|unittest|tox|nox)\b|[\w./-]+\.py\b)
    |\b(?:make|mvn|mvnw|gradle|gradlew|ant|sbt|bazel|bazelisk|pytest|tox|nox|pre-commit|hatch)\b
    |\b(?:cargo|go|dotnet)\s+(?:build|test|run|check|clippy|bench|generate|vet|restore|install)\b
    |\b(?:bundle|composer|poetry|uv|pdm)\s+(?:install|exec|sync|run)\b|\bdocker\s+(?:build|buildx|compose)\b
    |(?:^|[\s;&|(\"'])\.{0,1}/?(?!/)(?:[\w.-]+/)+[\w.-]+\.(?:sh|py|js|mjs|cjs|ts|rb|pl|php|ps1)\b|(?:^|[\s;&|(])\./[\w./-]+""", re.X | re.M)
BUILD_ACTIONS = ("docker/build-push-action", "docker/bake-action")
FORK_GUARD = re.compile(r"head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.pull_request"
                        r"\.head\.repo\.full_name|head\.repo\.fork\s*(?:==\s*false|!=\s*true)|!\s*github\.event\.pull_request\.head\.repo\.fork"
                        r"|workflow_run\.head_repository\.full_name\s*==\s*github\.repository", re.I)
ACTOR_GUARD = re.compile(r"author_association|getCollaboratorPermissionLevel|check-user-permission|labels\.\*\.name|github\.event\.label\.name"
                         r"|github\.(?:triggering_)?actor\s*==\s*'(?![^']*\[bot\])|github\.event\.sender\.login\s*==", re.I)
BOT_CHECK = re.compile(r"github\.(?:triggering_)?actor\s*==\s*'[^']*\[bot\]'|'[^']*\[bot\]'\s*==\s*github\.(?:triggering_)?actor"
                       r"|contains\(\s*github\.(?:triggering_)?actor\s*,\s*'[^']*bot", re.I)
ENV_FILE = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?)\s*\"?\$\{?GITHUB_(ENV|PATH)\b|\$env:GITHUB_(ENV|PATH)", re.I)
PIPE_SH = re.compile(r"\b(?:curl|wget)\b[^\n|;&]{0,400}https?://[^\n|]{0,400}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b"
                     r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b[^\n]{0,400}https?://"
                     r"|\b(?:iex|Invoke-Expression)\b[^\n]{0,400}\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b"
                     r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,400}\|\s*(?:iex|Invoke-Expression)\b", re.I)
NETWORK = re.compile(r"\b(?:curl|wget|nc|ncat|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|requests\.post|urllib|fetch\(", re.I)
MEMORY = re.compile(r"/proc/[^\s/\"']+/mem\b|\bgcore\b|\bpgrep\b[^\n]{0,400}Runner\.(?:Worker|Listener)|\"isSecret\"\s*:\s*true")
DECODE_RUN = re.compile(r"base64\s+(?:-d|-D|--decode)\b[^\n]{0,400}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
                        r"|\beval\s+\"?\$\(\s*(?:echo|printf)\b[^\n]{0,400}base64\s+(?:-d|-D|--decode)"
                        r"|python3?\s+-c\s+[\"'][^\n]{0,400}b64decode[^\n]{0,400}exec\(", re.I)
ALL_SECRETS = re.compile(r"tojson\(\s*secrets\s*\)", re.I)
ANY_SECRET = re.compile(r"(?<![\w.-])secrets[ \t]*\[[ \t]*(?!')", re.I)
HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u2060]")
PUBLISH = re.compile(r"\b(?:npm|pnpm|yarn(?:\s+npm)?)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b"
                     r"|\bdocker\s+(?:buildx\s+build\b[^\n]{0,400}--push|push)\b|\bgh\s+release\s+(?:create|upload)\b"
                     r"|\bgoreleaser\s+release\b|\bdotnet\s+nuget\s+push\b|\buv\s+publish\b|\bpoetry\s+publish\b")
PUBLISH_ACTIONS = ("pypa/gh-action-pypi-publish", "softprops/action-gh-release", "ncipollo/release-action",
                   "js-devtools/npm-publish", "goreleaser/goreleaser-action", "changesets/action", "rubygems/release-gem",
                   "cycjimmy/semantic-release-action", "actions/attest-build-provenance")
CACHE_ACTIONS = ("actions/cache", "swatinem/rust-cache", "gradle/actions", "gradle/gradle-build-action", "mozilla-actions/sccache-action",
                 "ramsey/composer-install", "namespacelabs/nscloud-cache-action")
SETUP_CACHE = ("actions/setup-node", "actions/setup-python", "actions/setup-java", "actions/setup-dotnet")
TOKEN_PUBLISH = [(r"\bnpm\s+publish\b|\bpnpm\s+publish\b", r"(?:NODE_AUTH_TOKEN|NPM_TOKEN)\s*:\s*\$\{\{\s*secrets\.", "npm"),
                 (r"\btwine\s+upload\b|\buv\s+publish\b", r"(?:TWINE_PASSWORD|UV_PUBLISH_TOKEN)\s*:\s*\$\{\{\s*secrets\.", "PyPI"),
                 (r"\bcargo\s+publish\b", r"CARGO_REGISTRY_TOKEN\s*:\s*\$\{\{\s*secrets\.", "crates.io"),
                 (r"\bgem\s+push\b", r"GEM_HOST_API_KEY\s*:\s*\$\{\{\s*secrets\.", "RubyGems")]
# ponytail: the action inputs that are run as code, from the lists CodeQL and zizmor publish; extend when a new one turns up
SCRIPT_INPUTS = {"actions/github-script": ("script",), "azure/cli": ("inlinescript",), "azure/powershell": ("inlinescript",),
                 "appleboy/ssh-action": ("script",), "nick-fields/retry": ("command",), "nick-invision/retry": ("command",),
                 "wandalen/wretry.action": ("command",), "mikefarah/yq": ("cmd",), "sergeysova/jq-action": ("cmd",),
                 "addnab/docker-run-action": ("run",), "jannekem/run-python-script-action": ("script",), "amadevus/pwsh-script": ("script",),
                 "cardinalby/js-eval-action": ("expression",), "satackey/action-js-inline": ("script",), "mathiasvr/command-output": ("run",),
                 "uraimo/run-on-arch-action": ("run", "install", "setup"), "cross-platform-actions/action": ("run",),
                 "garygrossgarten/github-action-ssh": ("command",), "fifsky/ssh-action": ("command",), "borales/actions-yarn": ("cmd",),
                 "cloudflare/wrangler-action": ("command", "precommands", "postcommands"), "gacts/run-and-post-run": ("run", "post"),
                 "pytooling/actions": ("main", "post")}
AI_ACTIONS = {  # action: (inputs that carry the prompt, whether it checks by itself who triggered it)
    "anthropics/claude-code-action": (("prompt", "direct_prompt", "custom_instructions", "override_prompt"), True),
    "anthropics/claude-code-base-action": (("prompt", "system_prompt", "append_system_prompt"), False),
    "google-github-actions/run-gemini-cli": (("prompt",), False),
    "google-gemini/gemini-cli-action": (("prompt",), False),
    "openai/codex-action": (("prompt",), True),
    "actions/ai-inference": (("prompt", "system-prompt", "input"), None),  # None: no tools unless switched on
}
AI_CLI = re.compile(r"\bclaude\b[^\n]{0,400}--dangerously-skip-permissions|\bcodex\b[^\n]{0,400}(?:--dangerously-bypass-approvals-and-sandbox|--yolo)"
                    r"|\bgemini\b[^\n]{0,400}(?:--yolo|\s-y\b)|\bcopilot\b[^\n]{0,400}--allow-all-tools")

# BEGIN ADVISORIES (written by advisories.py from the GitHub Advisory Database, CC BY 4.0)
ADVISORIES_DATE = "2026-12-23"
ADVISORIES = [
    ('actions/download-artifact', '>= 4.0.0, < 4.1.3', '4.1.3', 'GHSA-cxww-7g56-2vh6', 'high', '@actions/download-artifact has an Arbitrary File Write via artifact extraction'),
    ('actions/runner', '< 2.283.4', '2.283.4', 'GHSA-2c6m-6gqh-6qg3', 'high', 'Docker Command Escaping in the GitHub Actions Runner'),
    ('actions/runner', '>= 2.284.0, < 2.285.2', '2.285.2', 'GHSA-2c6m-6gqh-6qg3', 'high', 'Docker Command Escaping in the GitHub Actions Runner'),
    ('actions/runner', '>= 2.286.0, < 2.289.4', '2.289.4', 'GHSA-2c6m-6gqh-6qg3', 'high', 'Docker Command Escaping in the GitHub Actions Runner'),
    ('actions/runner', '>= 2.290.0, < 2.293.1', '2.293.1', 'GHSA-2c6m-6gqh-6qg3', 'high', 'Docker Command Escaping in the GitHub Actions Runner'),
    ('actions/runner', '>= 2.294.0, < 2.296.1', '2.296.2', 'GHSA-2c6m-6gqh-6qg3', 'high', 'Docker Command Escaping in the GitHub Actions Runner'),
    ('afichet/openexr-viewer', '< 0.6.1', '0.6.1', 'GHSA-99jg-r3f4-rpxj', 'critical', 'memory overflow vulnerability in OpenEXR-viewer'),
    ('anthropics/claude-code-action', '< 1.0.74', '1.0.74', 'GHSA-8q5r-mmjf-575q', 'medium', 'Claude Code Action: Malicious MCP Server Configuration in PRs Enables Remote Code Execution and Secret Exfiltr'),
    ('aquasecurity/setup-trivy', '< 0.2.6', '0.2.6', 'GHSA-69fq-xp46-6x23', 'critical', 'Trivy ecosystem supply chain was briefly compromised'),
    ('aquasecurity/trivy-action', '< 0.35.0', '0.35.0', 'GHSA-69fq-xp46-6x23', 'critical', 'Trivy ecosystem supply chain was briefly compromised'),
    ('aquasecurity/trivy-action', '>= 0.31.0, < 0.34.0', '0.34.0', 'GHSA-9p44-j4g5-cfx5', 'medium', 'Trivy Action has a script injection via sourced env file in composite action'),
    ('atlassian/gajira-create', '< 2.0.1', '2.0.1', 'GHSA-4xqx-pqpj-9fqw', 'critical', 'gajira-create GitHub action vulnerable to arbitrary code execution'),
    ('azure/setup-kubectl', '< 3', '3', 'GHSA-p756-rfxh-x63h', 'low', 'Azure/setup-kubectl: Escalation of privilege vulnerability for v3 and lower'),
    ('boldestdungeon/steam-workshop-deploy', '< 2.0.0', '2.0.0', 'GHSA-x6gv-2rvh-qmp6', 'critical', 'm00nl1ght-dev/steam-workshop-deploy: Exposure of Version-Control Repository to an Unauthorized Control Sphere '),
    ('broadinstitute/cromwell', '>= 87, < 90', '90', 'GHSA-phf6-hm3h-x8qp', 'critical', 'Cromwell GitHub Actions Secrets exfiltration via `Issue_comment`'),
    ('buildalon/setup-steamcmd', '< 1.1.0', '1.1.0', 'GHSA-mj96-mh85-r574', 'high', 'buildalon/setup-steamcmd leaked authentication token in job output logs'),
    ('bullfrogsec/bullfrog', '< 0.8.4', '0.8.4', 'GHSA-m32f-fjw2-37v3', 'medium', "Bullfrog's DNS over TCP bypasses domain filtering"),
    ('canonical/get-workflow-version-action', '< 1.0.1', '1.0.1', 'GHSA-26wh-cc3r-w6pj', 'high', 'canonical/get-workflow-version-action can leak a partial GITHUB_TOKEN in exception output'),
    ('check-spelling/check-spelling', '< 0.0.19', '0.0.19', 'GHSA-g86g-chm8-7r2p', 'critical', 'check-spelling workflow vulnerable to token leakage via symlink attack'),
    ('dawidd6/action-download-artifact', '< 6', '6', 'GHSA-5xr6-xhww-33m4', 'high', 'Artifact poisoning vulnerability in action-download-artifact v5 and earlier'),
    ('embano1/wip', '< 2', '2', 'GHSA-rg3q-prf8-qxmp', 'high', 'Arbitrary command injection in embano1/wip'),
    ('fish-shop/syntax-check', '< 1.6.12', '1.6.12', 'GHSA-xj87-mqvh-88w2', 'medium', 'fish-shop/syntax-check Improper Neutralization of Delimiters'),
    ('getplumber/plumber', '<= 0.3.86', '0.3.87', 'GHSA-w2xj-4v44-6rqr', 'high', 'plumber: Remote Code Execution and Arbitrary File Read from Untrusted Repositories'),
    ('github/codeql-action', '>= 2.26.11, < 3.0.0', '', 'GHSA-vqf5-2xx6-9wfm', 'high', 'GitHub PAT written to debug artifacts'),
    ('github/codeql-action', '>= 3.26.11, <= 3.28.2', '3.28.3', 'GHSA-vqf5-2xx6-9wfm', 'high', 'GitHub PAT written to debug artifacts'),
    ('google-github-actions/run-gemini-cli', '< 0.1.22', '0.1.22', 'GHSA-wpqr-6v78-jr5g', 'critical', 'Gemini CLI: Remote Code Execution via workspace trust and tool allowlisting bypasses'),
    ('gouef/githubtoplanguages', '< 1.1.4', '1.1.4', 'GHSA-c3xh-98xp-6qhf', 'high', 'githubtoplanguages: Command Injection via Issue Title in Discord Notification Workflow'),
    ('gradle/gradle-build-action', '< 2.4.2', '2.4.2', 'GHSA-h3qr-39j9-4r5v', 'high', 'Data written to GitHub Actions Cache may expose secrets'),
    ('hashicorp/vault-action', '< 2.2.0', '2.2.0', 'GHSA-4mgv-m5cm-f9h7', 'high', 'Vault GitHub Action did not correctly mask multi-line secrets in output'),
    ('https:/', '< 2.0.1', '', 'GHSA-hw6r-g8gj-2987', 'medium', 'Actions expression injection in `filter-test-configs` (`GHSL-2023-181`)'),
    ('j178/prek-action', '<= 1.0.5', '1.0.6', 'GHSA-pwf7-47c3-mfhx', 'critical', 'j178/prek-action vulnerable to arbitrary code injection in composite action'),
    ('kartverket/github-workflows', '< 2.7.5', '2.7.5', 'GHSA-f9qj-7gh3-mhj4', 'high', 'run-terraform allows for RCE via terraform plan'),
    ('lycheeverse/lychee-action', '< 2.0.2', '2.0.2', 'GHSA-65rg-554r-9j5x', 'medium', 'lychee link checking action affected by arbitrary code injection in composite action'),
    ('m00nl1ght-dev/steam-workshop-deploy', '< 4', '4', 'GHSA-x6gv-2rvh-qmp6', 'critical', 'm00nl1ght-dev/steam-workshop-deploy: Exposure of Version-Control Repository to an Unauthorized Control Sphere '),
    ('njzjz/wenxian', '<= 0.3.1', '', 'GHSA-r4fj-r33x-8v88', 'critical', 'wenxian: Command Injection in GitHub Actions Workflow via `issue_comment.body`'),
    ('ozi-project/publish', '>= 1.13.2, < 1.13.6', '1.13.6', 'GHSA-2487-9f55-2vg9', 'medium', 'OZI-Project/ozi-publish Code Injection vulnerability'),
    ('psf/black', '< 26.3.0', '26.3.0', 'GHSA-v53h-f6m7-xcgm', 'high', "Black's vulnerable version parsing leads to RCE in GitHub Action"),
    ('pypa/gh-action-pypi-publish', '< 1.13.0', '1.13.0', 'GHSA-vxmw-7h4f-hqxh', 'low', 'PyPI publish GitHub Action vulnerable to injectable expression expansions in action steps'),
    ('pypa/gh-action-pypi-publish', '<= 1.14.2', '1.14.3', 'GHSA-5xjx-3w67-w9x9', 'critical', 'pypi-publish action revocation of CA in the chain that Sigstore uses in Trusted Publishing and Digital Attesta'),
    ('rageagainstthepixel/setup-steamcmd', '< 1.3.0', '1.3.0', 'GHSA-c5qx-p38x-qf5w', 'high', 'RageAgainstThePixel/setup-steamcmd leaked authentication token in job output logs'),
    ('reviewdog/action-setup', '= 1', '', 'GHSA-qmg3-hpqr-gqvc', 'high', 'Multiple Reviewdog actions were compromised during a specific time period'),
    ('rlespinasse/github-slug-action', '<= 1.1.0', '1.1.1', 'GHSA-7f32-hm4h-w77q', 'medium', 'github-slug-action use of `set-env` Runner commands which are processed via stdout'),
    ('rlespinasse/github-slug-action', '>= 2.0.0, <= 2.1.0', '2.1.1', 'GHSA-7f32-hm4h-w77q', 'medium', 'github-slug-action use of `set-env` Runner commands which are processed via stdout'),
    ('rlespinasse/github-slug-action', '>= 4.0.0, < 4.4.1', '4.4.1', 'GHSA-6q4m-7476-932w', 'high', 'github-slug-action vulnerable to arbitrary code execution'),
    ('samsung/credsweeper', '>= 1.11.6, < 1.17.0', '1.17.0', 'GHSA-q5pw-pp6j-mvfc', 'high', 'CredSweeper GitHub Action argument injection allows arbitrary command execution via --log_config'),
    ('shadd0wtaka/zen-ai-pentest', '<= 3.0.0', '', 'GHSA-f67f-hcr6-94mf', 'critical', 'Zen-AI-Pentest has Shell Injection via untrusted issue title in ZenClaw Discord Integration workflow'),
    ('shivammathur/setup-php', '< 2.37.1', '2.37.1', 'GHSA-5wxr-w449-57cm', 'medium', 'Setup PHP: GitHub tokens configured by setup-php may be exposed through pinned affected Composer versions'),
    ('shivammathur/setup-php', '>= 2.25.0, < 2.37.1', '2.37.1', 'GHSA-pqwm-q9pv-ph8r', 'medium', 'Setup PHP: Command Injection in Repository-Derived PHP Version Resolution'),
    ('some-natalie/ghas-to-csv', '< 1', '1', 'GHSA-634p-93h9-92vh', 'medium', 'ghas-to-csv vulnerable to Improper Neutralization of Formula Elements in a CSV File'),
    ('sonarsource/sonarqube-scan-action', '>= 4.0.0, < 6.0.0', '6.0.0', 'GHSA-5xq9-5g24-4g6f', 'high', 'Argument injection vulnerability in SonarQube Scan Action'),
    ('sonarsource/sonarqube-scan-action', '>= 4.0.0, <= 5.3.0', '5.3.1', 'GHSA-f79p-9c5r-xg88', 'high', 'Command Injection via sonarqube-scan-action GitHub Action'),
    ('step-security/harden-runner', '< 2.10.2', '2.10.2', 'GHSA-g85v-wf27-67xc', 'low', 'Harden-Runner has a command injection weaknesses in `setup.ts` and `arc-runner.ts`'),
    ('step-security/harden-runner', '< 2.14.2', '2.14.2', 'GHSA-cpmj-h4f6-r6pq', 'medium', 'Harden-Runner: Bypassing Logging of Outbound Connections Using sendto, sendmsg, and sendmmsg in Harden-Runner '),
    ('step-security/harden-runner', '<= 2.15.1', '2.16.0', 'GHSA-46g3-37rh-v698', 'medium', 'Egress Policy Bypass via DNS over HTTPS (DoH) in Harden-Runner (Community Tier)'),
    ('step-security/harden-runner', '<= 2.15.1', '2.16.0', 'GHSA-g699-3x6g-wm3g', 'medium', 'Egress Policy Bypass via DNS over TCP in Harden-Runner (Community Tier)'),
    ('step-security/harden-runner', '>= 0.12.0, < 2.12.0', '2.12.0', 'GHSA-mxr3-8whj-j74r', 'medium', "Harden-Runner allows evasion of 'disable-sudo' policy"),
    ('super-linter/super-linter', '>= 6.0.0, < 8.3.1', '8.3.1', 'GHSA-r79c-pqj3-577x', 'high', 'Super-linter is vulnerable to command injection via crafted filenames in Super-linter Action'),
    ('tiryoh/actions-mkdocs', '<= 0.24.0', '0.25.0', 'GHSA-6p2j-742g-835f', 'medium', 'actions-mkdocs: Command Injection via issue title in internal GitHub Actions workflow'),
    ('tj-actions/branch-names', '< 7.0.7', '7.0.7', 'GHSA-8v8w-v8xg-79rf', 'critical', "tj-actions/branch-names's Improper Sanitization of Branch Name Leads to Arbitrary Code Injection"),
    ('tj-actions/branch-names', '<= 8.2.1', '9.0.0', 'GHSA-gq52-6phf-x2r6', 'critical', 'tj-actions/branch-names has a Command Injection Vulnerability'),
    ('tj-actions/changed-files', '< 41', '41', 'GHSA-mcph-m25j-8j63', 'high', 'tj-actions/changed-files has Potential Actions command injection in output filenames (GHSL-2023-271)'),
    ('tj-actions/changed-files', '<= 45.0.7', '46.0.1', 'GHSA-mrrh-fwg8-r2c3', 'high', 'tj-actions changed-files through 45.0.7 allows remote attackers to discover secrets by reading actions logs.'),
    ('tj-actions/verify-changed-files', '< 17', '17', 'GHSA-ghm2-rq8q-wrhc', 'high', 'Potential Actions command injection in output filenames (GHSL-2023-275)'),
    ('tmatens/compose-lint', '= 0.32.0', '0.33.0', 'GHSA-rm8w-w798-g545', 'low', 'compose-lint: Incomplete fix for GHSA-jf3h-8jvx-vcrg: a run stopped at the finding limit quotes a secret from '),
    ('tmatens/compose-lint', '>= 0.2.0, <= 0.24.0', '0.25.0', 'GHSA-whr6-fgpq-fpv9', 'low', 'compose-lint: A committed symlink makes compose-lint quote a file from outside the project into its output'),
    ('tmatens/compose-lint', '>= 0.2.0, <= 0.30.0', '0.31.0', 'GHSA-6f4g-xm8v-pgv6', 'medium', 'compose-lint: Compose file text can issue GitHub Actions workflow commands through the compose-lint Action'),
    ('tmatens/compose-lint', '>= 0.2.0, <= 0.31.0', '0.32.0', 'GHSA-88f4-frh5-gmcr', 'low', 'compose-lint: A `.compose-lint.yml` symlinked outside the project is read, and a parse error quotes part of th'),
    ('tmatens/compose-lint', '>= 0.22.0, <= 0.30.0', '0.31.0', 'GHSA-6wcv-rj3c-mhv3', 'low', "compose-lint: .env read through a symlink outside the project can expose the CI job's environment"),
    ('tmatens/compose-lint', '>= 0.22.0, <= 0.31.0', '0.32.0', 'GHSA-jf3h-8jvx-vcrg', 'low', 'compose-lint: A pull request can make compose-lint quote a secret from a CI-generated `.env` into its findings'),
    ('tmatens/compose-lint', '>= 0.30.0, <= 0.31.0', '0.32.0', 'GHSA-xcf7-88g6-7xr8', 'low', 'compose-lint: Workflow command injection through SARIF-directory errors triggered by pull request symlinks'),
    ('ultralytics/actions', '<= 0.0.2', '0.0.3', 'GHSA-7x29-qqmq-v6qc', 'high', 'GitHub Actions Script Injection in `ultralytics/actions`'),
    ('wktk/conflibot', '< 1.2.1', '1.2.1', 'GHSA-2qvg-qr73-mqxp', 'critical', 'conflibot vulnerable to command injection via crafted pull request branch names under pull_request_target'),
    ('xygeni/xygeni-action', '>= 5, < 6.4.0', '6.4.0', 'GHSA-f8q5-h5qh-33mh', 'critical', 'xygeni-action v5 tag poisoned with C2 backdoor'),
]
# END ADVISORIES


def scalars(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from scalars(v)
    elif isinstance(node, list):
        for v in node:
            yield from scalars(v)
    elif isinstance(node, str):
        yield node


def text_of(node):
    return "\n".join(scalars(node))


def expressions(node):
    """Everything inside ${{ }} below a node, as one text."""
    return " ; ".join(m for s in scalars(node) for m in EXPR.findall(s))


def on(v):
    return str(v).strip().lower() == "true"


def as_map(v):
    return v if isinstance(v, dict) else {}


def as_list(v):
    return v if isinstance(v, list) else []


def steps_of(node):
    """The steps of a job or of a composite action. Steps grouped under `parallel:` count one by one."""
    out = []
    for s in as_list(node):
        if isinstance(s, dict):
            out += steps_of(s["parallel"]) if isinstance(s.get("parallel"), list) else [s]
    return out


def line_at(s, pos):
    """The file line of position pos inside scalar s."""
    if getattr(s, "block", "") != "|":
        return getattr(s, "line", 0)
    if not hasattr(s, "breaks"):
        s.breaks = [k for k, c in enumerate(s) if c == "\n"]
    return s.line + 1 + bisect.bisect_left(s.breaks, pos)


def bump(sev, by):
    return SEVERITIES[min(max(RANK[sev] - by, 0), 3)]


def contexts(expr):
    """The context paths whose text an expression can return, normalised: github.event['issue'].title ->
    github.event.issue.title. A context that is only compared, as in startsWith(x, 'a') or x == 'a', is left out."""
    e = re.sub(r"\s*\[\s*'([\w-]+)'\s*\]", r".\1", expr)
    e = re.sub(r"\s*\[\s*(?:\d+|\*)\s*\]", ".*", e)
    e = re.sub(r"'(?:[^']|'')*'", "''", e)
    e = re.sub(r"\b(?:startswith|endswith|contains)\((?:[^()]|\([^()]*\))*\)", "true", re.sub(r"\s*\.\s*", ".", e), flags=re.I)
    e = re.sub(r"[\w.*'-]+\s*(?:[=!]=|[<>]=?)\s*[\w.*'-]+", "true", e)
    return [(m.group(1) + m.group(2)).lower() for m in CTX.finditer(e)]


def taint(path, triggers, whole):
    """The severity of pasting this context into code under these triggers, or None if no outsider controls it."""
    if triggers is None or triggers == "local":  # an action file: the caller decides the event
        return ("low" if triggers else "medium") if T_INPUT.fullmatch(path) else "high" if T_FREE.fullmatch(path) else None
    if T_FREE.fullmatch(path) or (whole and T_OBJECT.fullmatch(path)):
        live = set(triggers) if T_OBJECT.fullmatch(path) or ".changes." in path else \
            {t for rx, evs in FAMILY if re.match(rx, path) for t in evs} & set(triggers)
        if not live:
            return "medium" if "workflow_call" in triggers else None
        return "critical" if live & PRIV else "medium"
    if T_LABEL.fullmatch(path):
        return "medium" if set(triggers) & PRIV else "low"
    return "low" if T_INPUT.fullmatch(path) else None


def version(ref, comment=""):
    """(major, minor, patch) of a tag, or of the comment that follows a pinned commit. None where unknown."""
    m = re.fullmatch(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", ref) or (
        SHA.fullmatch(ref) and re.search(r"(?<![\w.])v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?![\w.])", comment))
    return tuple(None if x is None else int(x) for x in m.groups()) if m else None


def affected(ver, rng, patched):
    """Is this version inside an advisory's range? A floating tag such as v4 counts as the newest 4.x."""
    low, high = tuple(x or 0 for x in ver), tuple(99999 if x is None else x for x in ver)
    fixed = version(patched or "")
    for part in rng.split(","):
        m = re.match(r"\s*(<=|>=|<|>|=)\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$", part)
        if not m:
            return False
        given = [int(x) for x in m.groups()[1:] if x is not None]
        bound = tuple(given + [0] * (3 - len(given)))
        op = m.group(1)
        if op == "=":
            ok = all(v is None or v == b for v, b in zip(ver, given))
        elif op in ("<", "<="):
            ok = high < tuple(x or 0 for x in fixed) if fixed else (low < bound if op == "<" else low <= bound)
        else:
            ok = high > bound if op == ">" else high >= bound
        if not ok:
            return False
    return True


class File:
    """One file being scanned, and what was found in it."""

    def __init__(self, path, text, kind):
        self.path, self.raw, self.kind = path, text.split("\n"), kind
        self.findings, self.ignored, self.uses, self.triggers, self.part, self.seen = [], 0, [], None, "", set()
        self.ignores = {}

    def add(self, rule, sev, where, msg):
        line = where if isinstance(where, int) else getattr(where, "line", 0)
        for ln in (line, line - 1):  # "# actions-audit: ignore[rule]" on the line or the one above
            if ln not in self.ignores:
                m = re.search(r"#\s*actions-audit:\s*ignore(?:\[([^\]]*)\])?", self.raw[ln - 1]) if 0 < ln <= len(self.raw) else None
                self.ignores[ln] = None if not m else re.split(r"[\s,]+", m.group(1).strip()) if m.group(1) else []
            if self.ignores[ln] is not None and (not self.ignores[ln] or rule in self.ignores[ln]):
                self.ignored += 1
                return
        if (rule, line, msg) not in self.seen:
            self.seen.add((rule, line, msg))
            self.findings.append({"rule": rule, "severity": sev, "line": line, "message": msg})

    def comment(self, line):
        return self.raw[line - 1].partition("#")[2] if 0 < line <= len(self.raw) else ""

    @property
    def score(self):
        counted = {}
        for f in sorted(self.findings, key=lambda f: RANK[f["severity"]]):
            counted.setdefault(f["rule"], [])
            if len(counted[f["rule"]]) < PER_RULE:
                counted[f["rule"]].append(WEIGHTS[f["severity"]])
        return max(0, 100 - sum(sum(v) for v in counted.values()))


def grade(points):
    return next(g for g, t in (("A", 90), ("B", 75), ("C", 50), ("D", 25), ("F", 0)) if points >= t)


# ---------- checks on steps (workflow jobs and composite actions share these) ----------

def check_uses(f, step, lock, owner, risk):
    """Is the action a step uses pinned? `risk` says what a hijacked action could reach in this job."""
    u = step.get("uses")
    if not isinstance(u, str) or u.startswith(("./", "../", "$/")) or "${{" in u:  # $/ names this repository at this commit
        return None
    if u.startswith("docker://"):
        check_image(f, u, u[9:])
        return None
    m = USES.fullmatch(u.strip())
    if not m:
        return None
    o, r, sub, ref = m.groups()
    name, pinned = f"{o}/{r}".lower(), bool(SHA.fullmatch(ref))
    ver = version(ref, f.comment(u.line))
    f.uses.append({"owner": o, "repo": r, "path": sub.strip("/"), "ref": ref, "line": u.line, "version": ver})
    if ver:
        for row in ADVISORIES:
            if row[0] == name and affected(ver, row[1], row[2]):
                f.add("known-vulnerable-action", row[4], u, f"{o}/{r}@{ref}: {row[5]} ({row[3]})."
                      + (f" Fixed in {row[2]}." if row[2] else " No fixed version."))
    locked = lock is not None and f"{name}@{ref}".lower() in lock
    if not pinned and not locked:
        if o.lower() in TRUSTED_OWNERS or (owner and o.lower() == owner.lower()):
            sev, who = "low", "GitHub's own action" if o.lower() in TRUSTED_OWNERS else "an action of the same owner"
        else:
            sev, who = ("medium" if risk else "low"), "a third-party action"
        kind = "a tag" if version(ref) or re.match(r"v?\d", ref) else "a branch"
        f.add("unpinned-action", sev, u, f"{u} names {kind}, which its owner can move: {who}"
              + (f" in a job that {risk}." if risk and sev != "low" else "."))
    return name


def check_image(f, node, image):
    if "${{" in image or "@sha256:" in image or not image.strip():
        return
    tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
    f.add("unpinned-image", "low" if tag and tag != "latest" else "medium", node,
          f"{image} has no digest" + ("" if tag and tag != "latest" else " and no fixed tag") + ": the registry decides what runs.")


def check_injection(f, text, node, triggers, env, rule, what):
    for m in EXPR.finditer(text):
        whole = "tojson(" in re.sub(r"\s", "", m.group(1).lower())
        for path in contexts(m.group(1)):
            sev = env.get(path[4:]) if path.startswith("env.") else env.get("matrix.*") if path.startswith("matrix.") else taint(path, triggers, whole)
            if sev:
                f.add(rule, sev, line_at(node, m.start()), f"${{{{ {path} }}}} is pasted into {what} before it runs. "
                      + ("Callers pass text they do not control." if rule == "action-input-injection" else
                         "An outsider chooses this text and can add commands." if RANK[sev] < 2 else
                         "Its content can add commands."))


def check_env(f, env):
    for k, v in as_map(env).items():
        if k == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and on(v):
            f.add("insecure-commands", "high", v, "ACTIONS_ALLOW_UNSECURE_COMMANDS lets the output of any program set environment variables.")
        if k in ("ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG") and on(v):
            f.add("debug-enabled", "low", v, f"{k} is set in the file: debug logs can print secrets.")


def check_run(f, step, triggers, env):
    """Checks on what a step executes. Returns the lowercased action name, if it uses one."""
    check_env(f, step.get("env"))
    run, u = step.get("run"), step.get("uses")
    with_ = as_map(step.get("with"))
    name = USES.fullmatch(u.strip()) if isinstance(u, str) else None
    name = f"{name.group(1)}/{name.group(2)}".lower() if name else ""
    inject = "template-injection" if isinstance(triggers, dict) else "action-input-injection"
    if isinstance(run, str):
        check_injection(f, run, run, triggers, env, inject, "the script")
        m = PIPE_SH.search(run)
        if m and not re.search(r"[0-9a-f]{40}", m.group(0)) and not re.search(r"sha(?:256|512)sum|shasum|gpg\s+--verify|cosign\s+verify", run):
            f.add("unverified-script", "medium", line_at(run, m.start()), "A script is fetched from the network and run in the same command, unchecked.")
        m = MEMORY.search(run)
        if m:
            f.add("secret-stealer", "critical", line_at(run, m.start()),
                  f"The script reads the runner's memory ({m.group(0)}), which holds the job's secrets in clear text.")
        m = DECODE_RUN.search(run)
        if m:
            f.add("secret-stealer", "high", line_at(run, m.start()), "The script decodes hidden text and runs it.")
        m = re.search(r"::(?:set-env|add-path)\b", run)
        if m:
            f.add("insecure-commands", "medium", line_at(run, m.start()), f"The script uses the removed `{m.group(0)}` command.")
        m = AI_CLI.search(run)
        if m:
            sev = "low" if not isinstance(triggers, dict) else "high" if set(triggers) & PRIV else "medium" if set(triggers) & PRLIKE else "low"
            f.add("ai-agent-open-access", sev, line_at(run, m.start()), "An AI agent is started with its permission prompts switched off.")
    for key in SCRIPT_INPUTS.get(name, ()):
        for k, v in with_.items():
            if k.lower() == key and isinstance(v, str):
                check_injection(f, v, v, triggers, env, inject, f"the `{k}` of {name}")
    if ALL_SECRETS.search(expressions(step)) and NETWORK.search(str(run or "")):
        f.add("secret-stealer", "critical", step, "The step serialises every secret of the repository and talks to the network.")
    return name


def check_ai(f, step, name, job, triggers, env):
    """AI agents that read text outsiders write. `job` holds what the agent's token and secrets reach."""
    prompts, gate = AI_ACTIONS[name]
    with_ = {k.lower(): v for k, v in as_map(step.get("with")).items() if isinstance(v, str)}
    opened, unboxed, tools = [], [], gate is not None
    who = "high" if set(triggers) & PRIV else "medium" if set(triggers) & PRLIKE else "low"  # can an outsider start it at all?
    for key, bad, why in (("allowed_non_write_users", r"\S", "lets people without write access run it"),
                          ("allow-users", r"\*", "lets every user run it"),
                          ("allowed_bots", r"\*", "lets every bot run it"),
                          ("allow-bots", r"true", "lets bots skip the write-access check"),
                          ("allow_fork_prs", r"true", "runs on pull requests from forks"),
                          ("restrict_untrusted_prs", r"false", "lets it run code from outsiders' pull requests"),
                          ("safety-strategy", r"unsafe", "keeps sudo and the full environment for the agent"),
                          ("sandbox", r"danger-full-access", "removes the sandbox"),
                          ("codex-args", r"dangerously-bypass|danger-full-access", "removes the sandbox"),
                          ("claude_args", r"dangerously-skip-permissions", "switches off its permission checks"),
                          ("copilot-allow-tools", r"\S", "gives the model tools"),
                          ("enable-github-mcp", r"true", "gives the model GitHub tools with the job's token")):
        if key in with_ and re.search(bad, with_[key], re.I):
            if key in ("copilot-allow-tools", "enable-github-mcp"):
                tools = True
                continue
            box = key in ("safety-strategy", "sandbox", "codex-args", "claude_args")
            (unboxed if box else opened).append(key)
            sev = bump(who, 1) if box and who != "high" else bump(who, -1) if key in ("allowed_bots", "allow-bots") else who
            f.add("ai-agent-open-access", sev, with_[key], f"`{key}: {with_[key].strip()[:40]}` {why}.")
    if not tools:
        return
    hit = None
    for key in prompts:
        for m in EXPR.finditer(with_.get(key, "")):
            for path in contexts(m.group(1)):
                sev = env.get(path[4:]) if path.startswith("env.") else taint(path, triggers, False)
                if sev and RANK[sev] < 3 and (hit is None or RANK[sev] < RANK[hit[0]]):
                    hit = (sev, path, line_at(with_[key], m.start()))
    for k, v in as_map(step.get("env")).items():  # the text can also arrive as an environment variable
        if isinstance(v, str) and env.get(k) and (hit is None or RANK[env[k]] < RANK[hit[0]]):
            hit = (env[k], f"env.{k}", v.line)
    ungated, priv = gate is not True or opened, set(triggers) & PRIV
    if hit:  # critical only when nothing stands between the text and a shell: anyone can start it and the sandbox is off
        sev = ("critical" if ungated and unboxed and job["reach"] else "high") if hit[0] == "critical" else "medium"
        f.add("ai-prompt-injection", bump(sev, -1) if job["gated"] else sev, hit[2],
              f"${{{{ {hit[1]} }}}} goes into the prompt of {name}. Whoever writes that text instructs the agent"
              + (f", which {job['reach']}." if job["reach"] else "."))
    elif priv and ungated and not job["gated"]:
        f.add("ai-prompt-injection", "high" if job["reach"] else "medium", step.get("uses"),
              f"{name} runs on {', '.join(sorted(set(triggers) & PRIV))}, which anyone can cause, and reads what they wrote"
              + (f". It {job['reach']}." if job["reach"] else "."))


# ---------- workflows ----------

def env_taint(env, triggers, known=None):
    out = dict(known or {})
    for k, v in as_map(env).items():
        if k == "matrix.*":
            continue
        best = None
        for m in EXPR.finditer(v if isinstance(v, str) else ""):
            whole = "tojson(" in re.sub(r"\s", "", m.group(1).lower())
            for path in contexts(m.group(1)):
                sev = taint(path, triggers, whole)
                if sev and (best is None or RANK[sev] < RANK[best]):
                    best = sev
        if best:
            out[k.lower()] = best
        else:
            out.pop(k.lower(), None)
    return out


def describe(perm, secrets, oidc):
    """What a job can reach, in words: used to say why a finding matters."""
    parts = []
    if perm == "write-all" or (isinstance(perm, dict) and any(str(v).lower() == "write" for k, v in perm.items() if k != "id-token")):
        parts.append("has a token that can write")
    elif perm is None:
        parts.append("may have a token that can write")
    if secrets:
        parts.append("uses secrets (" + ", ".join(sorted(secrets)[:3]) + (", ..." if len(secrets) > 3 else "") + ")")
    if oidc:
        parts.append("can request cloud credentials")
    return " and ".join(parts)


def checkout_version(f, u):
    ver = version(USES.fullmatch(u.strip()).group(4), f.comment(u.line)) if USES.fullmatch(u.strip()) else None
    return ver[0] if ver else None


def scan_workflow(f, doc, lock=None, owner=None):
    trig = doc.get("on")
    triggers = {str(trig): ""} if isinstance(trig, str) else {str(t): "" for t in trig} if isinstance(trig, list) else dict(as_map(trig))
    f.triggers = sorted(triggers)
    priv, prlike = set(triggers) & PRIV, set(triggers) & PRLIKE
    jobs = as_map(doc.get("jobs"))
    wperm = doc.get("permissions")
    wenv = env_taint(doc.get("env"), triggers)
    trig_line = getattr(doc, "lines", {}).get("on", 1)
    locked = lock.get("workflows", {}).get(f.repo_path) if lock else None

    for t in ("pull_request_target", "workflow_run", "issue_comment"):
        if t in triggers:
            f.add("dangerous-trigger", "low", getattr(trig, "lines", {}).get(t, trig_line),
                  f"{t} runs with the repository's secrets and a token that can write, on events that outsiders cause.")
    tags = as_map(triggers.get("push")).get("tags")
    releasing = "release" in triggers or bool(tags)
    if lock is not None and locked is None and any("uses" in s for j in jobs.values() for s in steps_of(as_map(j).get("steps"))):
        f.add("lockfile-gap", "low", trig_line, "The repository has a workflow lockfile, but this workflow is not in it: its tags are not locked.")

    gates = {}

    def gated(name, seen):
        """Does a check of who is asking, or an approval, stand before this job? Jobs it needs count too."""
        job = as_map(jobs.get(name))
        if name in gates or name in seen or not job:
            return gates.get(name, False)
        seen.add(name)
        needs = [job["needs"]] if isinstance(job.get("needs"), str) else as_list(job.get("needs"))
        gates[name] = bool("environment" in job or ACTOR_GUARD.search(text_of(job)) or any(gated(str(n), seen) for n in needs))
        return gates[name]

    unset = []
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        jline = jobs.lines.get(jname, 0)
        perm = job.get("permissions", wperm)
        if "permissions" not in job and wperm is None:
            unset.append(jname)
        if isinstance(perm, str) and perm.strip() in ("write-all", "read-all"):
            f.add("excessive-permissions", "low" if perm.strip() == "read-all" else "high" if priv else "medium", perm,
                  f"Job `{jname}` gets every permission ({perm.strip()}).")
        perm = perm.strip() if isinstance(perm, str) else perm
        body, cond = text_of(job), str(job.get("if", ""))
        secrets = {s for s in re.findall(r"(?<![\w.-])secrets\.([\w-]+)", expressions(job) + " ; " + cond) if s.upper() != "GITHUB_TOKEN"}
        if isinstance(job.get("secrets"), str) and job["secrets"].strip() == "inherit":
            secrets.add("all, inherited")
        oidc = isinstance(perm, dict) and str(perm.get("id-token", "")).lower() == "write"
        info = {"reach": describe(perm, secrets, oidc), "gated": gated(jname, set())}
        jenv = env_taint(job.get("env"), triggers, wenv)
        if "${{" in text_of(as_map(job.get("strategy")).get("matrix")):
            jenv["matrix.*"] = "medium" if priv else "low"  # the matrix is worked out while the workflow runs: its values are not in the file

        for rx, sev, how in ((ALL_SECRETS, "high", "serialises the whole secrets context"), (ANY_SECRET, "medium", "picks a secret by a computed name")):
            where = next((s for s in scalars(job) if rx.search(" ; ".join(EXPR.findall(s)) or (s if s is job.get("if") else ""))), None)
            if where is not None:
                f.add("all-secrets-exposed", sev, where, f"Job `{jname}` {how}, so the runner receives every secret the repository has.")
        for s in [job.get("if")] + [st.get("if") for st in steps_of(job.get("steps"))]:
            check_condition(f, s, priv)

        runner = job.get("runs-on")
        labels = text_of(runner).lower() if not isinstance(runner, dict) else text_of(runner.get("labels", "")).lower() + " " + str(runner.get("group", ""))
        if re.search(r"\bself-hosted\b", labels) and (priv or prlike - {"workflow_call"}):
            pr = set(triggers) & {"pull_request", "pull_request_target"}
            f.add("self-hosted-runner", "high" if pr else "medium", runner,
                  f"Job `{jname}` runs on a self-hosted runner for {', '.join(sorted(pr or priv))}. Code from an outsider can stay on the machine after the job.")
        for img in [job.get("container")] + list(as_map(job.get("services")).values()):
            image = img.get("image") if isinstance(img, dict) else img
            m = re.fullmatch(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}", image.strip()) if isinstance(image, str) else None
            mat = as_map(as_map(job.get("strategy")).get("matrix"))
            for value in ([v for v in as_list(mat.get(m.group(1))) + [as_map(e).get(m.group(1)) for e in as_list(mat.get("include"))]
                           if isinstance(v, str)] if m else [image] if isinstance(image, str) else []):
                check_image(f, image, value.strip())
            pw = as_map(as_map(img).get("credentials")).get("password")
            if isinstance(pw, str) and pw.strip() and "${{" not in pw:
                f.add("hardcoded-credentials", "high", pw, "A registry password is written in the file.")

        if isinstance(job.get("uses"), str):  # the job calls a reusable workflow
            u = job["uses"]
            m = USES.fullmatch(u.strip())
            inherit = "all, inherited" in secrets
            if inherit:
                f.add("secrets-inherit", "low" if u.startswith(("./", "$/")) else "medium", job["secrets"], f"Job `{jname}` passes every secret to {u.strip()}.")
            if m and not SHA.fullmatch(m.group(4)):
                same = m.group(1).lower() == (owner or "").lower()
                slsa = f"{m.group(1)}/{m.group(2)}".lower() == "slsa-framework/slsa-github-generator" and re.fullmatch(r"v\d+\.\d+\.\d+", m.group(4))
                f.add("unpinned-workflow", "low" if same or slsa else "high" if secrets else "medium", u,
                      f"{u.strip()} is a reusable workflow named by a tag or branch, which its owner can move"
                      + (", and it receives secrets." if secrets else ".")
                      + (" This builder has to be named by a full version tag: its provenance check rejects a hash." if slsa else ""))
            continue

        steps = steps_of(job.get("steps"))
        guard = FORK_GUARD.search(cond)
        got_pr = got_artifact = None  # the step that brought untrusted content into the job
        publishes = cache = None
        tokens_on_disk = None
        for k, step in enumerate(steps):
            senv = env_taint(step.get("env"), triggers, jenv)
            u, run, with_ = step.get("uses"), step.get("run"), {a.lower(): b for a, b in as_map(step.get("with")).items()}
            name = check_uses(f, step, locked, owner, info["reach"]) or ""
            check_run(f, step, triggers, senv)
            if name in AI_ACTIONS:
                check_ai(f, step, name, info, triggers, senv)
            ref = USES.fullmatch(u.strip()).group(4) if name else ""
            if locked is not None and name and not SHA.fullmatch(ref) and f"{name}@{ref}".lower() not in locked:
                f.add("lockfile-gap", "medium", u, f"{u.strip()} is not in the lockfile entry of this workflow. Run `gh actions-lock`.")

            # untrusted pull request code
            ref, repo = str(with_.get("ref", "")), str(with_.get("repository", ""))
            unsafe, rest = None, ""
            if name == "actions/checkout" and (PR_REF.search(ref) or PR_REPO.search(repo)):
                v7 = (checkout_version(f, u) or 0) >= 7 and not on(with_.get("allow-unsafe-pr-checkout", ""))
                if not (v7 and "issue_comment" not in triggers):  # checkout v7 refuses this by itself
                    unsafe = (u, f"`ref: {ref.strip() or repo.strip()}`"
                              + (" with allow-unsafe-pr-checkout" if on(with_.get("allow-unsafe-pr-checkout", "")) else ""), 0)
            elif name == "actions/checkout" and COMPUTED_REF.search(ref):
                unsafe = (u, f"`ref: {ref.strip()}`, worked out while the job runs", 1)
            elif isinstance(run, str):
                m = RUN_CHECKOUT.search(run) or (RUN_FETCH.search(run) and RUN_SWITCH.search(run, RUN_FETCH.search(run).end()))
                if m:
                    unsafe, rest = (line_at(run, m.start()), f"`{m.group(0).strip()[:60]}`", 0), run[m.end():]
            if name == "actions/checkout" and on(with_.get("allow-unsafe-pr-checkout", "")) and not set(triggers) & {"pull_request_target", "workflow_run", "issue_comment"}:
                f.add("pwn-request", "low", with_["allow-unsafe-pr-checkout"], f"Job `{jname}` switches off the check that stops actions/checkout from "
                      "fetching a fork's pull request. Whoever starts this workflow decides whose code it runs.")
            if unsafe and set(triggers) & {"pull_request_target", "workflow_run", "issue_comment"} and not guard and got_pr is None:
                got_pr = k
                runs = next((s for s in steps[k + 1:] if (isinstance(s.get("run"), str) and EXEC.search(s["run"])) or str(s.get("uses", "")).startswith("./")
                             or str(s.get("uses", "")).lower().startswith(BUILD_ACTIONS)), None)
                later = runs or (step if EXEC.search(rest) else None) or next((s for s in steps[k + 1:] if "run" in s), None)
                sev = bump("critical" if runs or EXEC.search(rest) else "high" if later else "medium", -unsafe[2])
                # an approval covers the commit that was looked at: a branch or pull request number can move after it
                fixed = bool(re.search(r"sha\b", unsafe[1], re.I))
                sev = bump(SEVERITIES[max(RANK[sev], 0 if info["reach"] else 2)], -1 if info["gated"] and fixed else 0)
                trigs = ", ".join(sorted(set(triggers) & {"pull_request_target", "workflow_run", "issue_comment"}))
                f.add("pwn-request", sev, unsafe[0],
                      f"Job `{jname}` runs on {trigs} and checks out the pull request's code ({unsafe[1]})"
                      + (f", then runs it (line {later.line})" if runs or EXEC.search(rest) else f", and later steps run in that workspace (line {later.line})" if later else "")
                      + (f". The job {info['reach']}." if info["reach"] else ". The job has a read-only token and no secrets: what is left to take "
                         "is the cache and the artifacts that later jobs trust.")
                      + ("" if not info["gated"] else " A check of who is asking, or an approval, stands before it, and the checkout names the commit."
                         if fixed else " The check or approval before it does not help: the checkout names a branch or a pull request number, "
                         "so a push after the approval is what runs. Check out `github.event.pull_request.head.sha`."))
            if "workflow_run" in triggers and (name in ("dawidd6/action-download-artifact", "actions/download-artifact") and
                                               ("run-id" in with_ or "run_id" in with_ or name.startswith("dawidd6"))
                                               or re.search(r"\bgh\s+run\s+download\b|downloadArtifact|listWorkflowRunArtifacts", text_of(step))):
                got_artifact = k
                f.add("artifact-poisoning", "medium", u or run, f"Job `{jname}` downloads an artifact that the triggering run produced. "
                      "A pull request from a fork can put anything in it.")
            shell = {a: b for a, b in senv.items() if b in ("critical", "medium")}  # shell variables that hold an outsider's text
            for m in re.finditer(r"^\s*(?:export\s+)?(\w+)=(.*)$", run if isinstance(run, str) else "", re.M):
                rhs = re.sub(r"\$\((?!\s*(?:echo|printf)\b)[^()]*\)?", "", m.group(2))  # what another program prints is not the text it was given
                src = next((shell[v.lower()] for v in re.findall(r"\$\{?(\w+)", rhs) if v.lower() in shell), None)
                if src:
                    shell[m.group(1).lower()] = src
            for m in ENV_FILE.finditer(run if isinstance(run, str) else ""):
                ln = run[run.rfind("\n", 0, m.start()) + 1:m.end()]
                var = next((v for v in re.findall(r"\$\{?(\w+)", ln) if v.lower() in shell), None)
                target = f"GITHUB_{(m.group(1) or m.group(2)).upper()}"
                if var:
                    f.add("github-env-write", "high" if shell[var.lower()] == "critical" else "medium", line_at(run, m.start()),
                          f"Job `{jname}` writes ${var}, which holds text from an outsider, to {target}. A line break in it sets any variable for the later steps.")
                elif (got_pr is not None or got_artifact is not None) and re.search(r"\$\(|`|\bcat\b", ln):
                    f.add("github-env-write", "medium", line_at(run, m.start()),
                          f"Job `{jname}` writes the output of a command to {target} after it took in files from an outsider.")

            # tokens and caches
            if name == "actions/checkout" and not tokens_on_disk and str(with_.get("persist-credentials", "")).strip().lower() != "false" \
                    and (checkout_version(f, u) or 0) < 6:
                tokens_on_disk = u
            if name == "actions/upload-artifact" and tokens_on_disk and re.fullmatch(
                    r"\.|\./|\*\*?|\*\*/\*|\$\{\{\s*github\.workspace\s*\}\}/?", str(with_.get("path", "")).strip()):
                f.add("credential-persistence", "high", with_.get("path"),
                      f"Job `{jname}` uploads the whole checkout as an artifact, including .git/config, which holds the job token.")
                tokens_on_disk = "reported"
            if name.startswith(CACHE_ACTIONS) or (name in SETUP_CACHE and str(with_.get("cache", "")).strip() not in ("", "false")) \
                    or (name == "actions/setup-go" and str(with_.get("cache", "")).strip().lower() != "false") \
                    or (name == "astral-sh/setup-uv" and str(with_.get("enable-cache", "")).strip().lower() != "false") \
                    or (name == "actions/setup-node" and (version(USES.fullmatch(u.strip()).group(4), f.comment(u.line)) or (0,))[0] >= 5
                        and str(with_.get("package-manager-cache", "")).strip().lower() != "false") \
                    or (name == "pyo3/maturin-action" and str(with_.get("sccache", "")).strip().lower() not in ("", "false")) \
                    or (name == "ruby/setup-ruby" and on(with_.get("bundler-cache", ""))) or "type=gha" in str(with_.get("cache-from", "")):
                cache = cache or u
            if (name.startswith(PUBLISH_ACTIONS) and not (name.startswith("goreleaser/") and re.search(r"\b(?:check|build)\b|--snapshot", str(with_.get("args", ""))))) \
                    or (name == "docker/build-push-action" and on(with_.get("push", ""))) or (isinstance(run, str) and PUBLISH.search(run)):
                publishes = publishes or (u if isinstance(u, str) and not isinstance(run, str) else run)
            if name in ("actions/create-github-app-token", "tibdex/github-app-token") and not any(a.startswith("permission") for a in with_):
                f.add("unscoped-app-token", "medium", u, f"Job `{jname}` creates a GitHub App token without `permission-*` inputs: "
                      "it gets every permission the app was installed with" + ("" if "repositories" in with_ or "owner" not in with_ else ", for every repository of the owner") + ".")
            if name == "pypa/gh-action-pypi-publish" and "password" in with_:
                f.add("long-lived-publish-token", "low", with_["password"], "PyPI accepts trusted publishing: this password is not needed.")
        if cache is not None and (publishes is not None or releasing):
            f.add("cache-poisoning", "medium", cache, f"Job `{jname}` " + ("publishes and restores a cache first. " if publishes is not None else
                                                                           "restores a cache in a workflow that runs for releases. ")
                  + "What a less trusted run wrote to the cache ends up in what is published.")
        if isinstance(tokens_on_disk, S) and info["reach"]:
            f.add("credential-persistence", "low", tokens_on_disk, f"Job `{jname}` keeps the job token in .git/config after the checkout, "
                  "where every later step and tool can read it.")
        for rx, tok, registry in TOKEN_PUBLISH:
            if re.search(rx, body) and re.search(tok, "\n".join(f.raw[jline - 1:getattr(steps[-1] if steps else job, "line", jline) + 60])):
                f.add("long-lived-publish-token", "low", jline, f"Job `{jname}` publishes to {registry} with a stored token. {registry} accepts trusted publishing.")

    for node in [doc] + list(jobs.values()):
        check_env(f, as_map(node).get("env"))
    if unset:
        f.add("excessive-permissions", "medium" if priv else "low", doc.lines.get("jobs", 1),
              f"No `permissions:` for {len(unset)} of {len(jobs)} job(s) ({', '.join(map(str, unset[:3]))}{', ...' if len(unset) > 3 else ''}): "
              "they get the repository's default token, which can write in older repositories and organisations.")
    elif isinstance(wperm, dict) and len(jobs) > 1 and any(str(v).lower() == "write" for v in wperm.values()) \
            and any("permissions" not in as_map(j) for j in jobs.values()):
        f.add("excessive-permissions", "low", wperm, "Write permissions are granted to every job of the workflow. Grant them to the job that needs them.")
    check_file(f, doc)


def check_condition(f, cond, priv):
    if not isinstance(cond, str):
        return
    if "${{" in cond and not re.fullmatch(r"\$\{\{(?:(?!\$\{\{).)*\}\}", cond, re.S):
        why = "it ends with a line break, so GitHub reads it as text" if cond.strip() != cond and cond.count("${{") == 1 else \
            "there is text outside ${{ }}, so GitHub reads it as text"
        f.add("always-true-condition", "high" if priv else "medium", cond, f"`if: {cond.strip()[:60]}` is always true: {why}, and text is never false.")
    m = BOT_CHECK.search(cond)
    if m:
        f.add("spoofable-bot-check", "high" if priv else "low", cond,
              f"`{m.group(0)[:60]}` is true for anyone who gets the bot to cause the latest event on their own pull request.")
    m = re.search(r"contains\(\s*'[^']*'\s*,\s*(?:github|env|inputs)\.[\w.]+", cond)
    if m:
        f.add("unsound-contains", "low", cond, f"`{m.group(0)[:70]})` is true for any value that is part of that text.")


def check_file(f, doc):
    """Checks that read the file as text, whatever kind it is."""
    text = "\n".join(f.raw)
    for s in scalars(doc):
        for label, rx in SECRETS:
            m = rx.search(s)
            if m:
                f.add("hardcoded-credentials", "high", line_at(s, m.start()), f"A {label} is written in the file ({m.group(0)[:6]}...).")
    for m in HIDDEN.finditer(text):
        f.add("hidden-unicode", "high", text.count("\n", 0, m.start()) + 1, f"The line holds the invisible character U+{ord(m.group(0)):04X}.")


def scan_action(f, doc, owner=None):
    """An action file (action.yml): what it runs is checked for whoever uses it."""
    runs = as_map(doc.get("runs"))
    using = str(runs.get("using", "")).strip().lower()
    if using in ("node12", "node16", "node20"):
        f.add("deprecated-runtime", "low" if using == "node20" else "medium", runs.get("using"),
              f"`using: {using}`: " + ("Node.js 20 reached end of life in April 2026." if using == "node20" else "GitHub no longer ships this Node.js version."))
    if using == "docker" and isinstance(runs.get("image"), str) and runs["image"].startswith("docker://"):
        check_image(f, runs["image"], runs["image"][9:])
    for step in steps_of(runs.get("steps")):
        check_uses(f, step, None, owner, "")
        check_run(f, step, "local" if "/.github/" in "/" + f.repo_path else None, {})
    check_file(f, doc)


def scan_lock(f, doc):
    out = {"workflows": {}, "dependencies": as_map(as_map(doc).get("dependencies"))}
    for path, deps in as_map(as_map(doc).get("workflows")).items():
        out["workflows"][path] = {str(d).strip().lower() for d in as_list(deps)}
    for dep, entry in out["dependencies"].items():
        commit = str(as_map(entry).get("commit", ""))
        if not re.fullmatch(r"(?:sha1-[0-9a-f]{40}|sha256-[0-9a-f]{64})", commit):
            f.add("lockfile-gap", "high", getattr(entry, "line", 1), f"The lockfile entry {dep} has no full commit hash (`{commit[:50]}`).")
    return out


def scan_text(path, text, kind, lock=None, owner=None, repo_path=None):
    f = File(path, "" if text == OVERSIZE else text, kind)
    f.repo_path = repo_path or path
    longest = max(map(len, f.raw))
    if text == OVERSIZE or len(text) > MAX_FILE or longest > MAX_LINE:
        f.add("parse-error", "high", 1, "Nothing in this file was checked: " + (f"it has a line of {longest:,} characters." if longest > MAX_LINE else
                                                                                f"it is larger than {MAX_FILE // 1_000_000} MB."))
        return f
    try:
        doc = load(text)
    except (YamlError, RecursionError, IndexError) as e:
        # high, so that it fails by default: a file that is not read is a file nobody checked, and a way to hide one
        f.add("parse-error", "high", int(re.search(r"\d+", str(e) + " 1").group(0)), f"Nothing in this file was checked: {e}")
        return f
    try:
        if kind == "lock":
            f.lock = scan_lock(f, doc)
        elif not isinstance(doc, dict):
            f.kind = "skipped"
        elif kind == "action" or ("runs" in doc and "jobs" not in doc):
            f.kind = "action"
            scan_action(f, doc, owner)
        elif "jobs" in doc:
            scan_workflow(f, doc, lock, owner)
        else:
            f.kind = "skipped"
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError) as e:  # a shape no rule expected
        f.add("parse-error", "high", 1, f"The checks stopped in this file ({type(e).__name__}: {e}). Read it by hand, and please report the file.")
    return f


# ---------- finding the files ----------

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}


def wanted(path):
    """workflow, action, lock or None for a path inside a repository."""
    p = "/" + path.replace(os.sep, "/")
    if re.search(r"/\.github/workflows/[^/]+\.ya?ml$", p):
        return "workflow"
    if p.endswith("/.github/workflows/actions.lock"):
        return "lock"
    return "action" if re.search(r"/action\.ya?ml$", p) else None


def origin_owner(root):
    try:
        m = re.search(r"url\s*=\s*\S*github\.com[:/]([\w.-]+)/", (Path(root) / ".git" / "config").read_text(encoding="utf-8", errors="replace"))
        return m.group(1) if m else None
    except OSError:
        return (os.environ.get("GITHUB_REPOSITORY") or "/").split("/")[0] or None


def scan_tree(files, label, owner=None):
    """files: {path inside the repository: text}. Returns the scanned File objects."""
    locks, out = {}, []
    for path in sorted(files):
        if wanted(path) == "lock":
            f = scan_text(label(path), files[path], "lock")
            locks[path.rsplit(".github/workflows/", 1)[0]] = f.lock if hasattr(f, "lock") else None
            out.append(f)
    for path in sorted(files):
        kind = wanted(path) or "workflow"
        if kind == "lock":
            continue
        root, _, inner = path.rpartition(".github/workflows/")
        f = scan_text(label(path), files[path], kind, locks.get(root) if inner else None, owner, ".github/workflows/" + inner if inner else path)
        if f.kind != "skipped":
            out.append(f)
    return out


def scan_local(paths):
    out = []
    for arg in paths:
        base, files = Path(arg), {}
        if base.is_file():
            files[base.name if not wanted(str(base)) else str(base)] = base
            if wanted(str(base)) == "workflow" and (base.parent / "actions.lock").is_file():  # its lockfile decides which tags are pinned
                files[str(base.parent / "actions.lock")] = base.parent / "actions.lock"
        elif base.is_dir():
            for dirpath, dirs, names in os.walk(base):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for n in names:
                    p = Path(dirpath) / n
                    if wanted(str(p.relative_to(base))):
                        files[str(p.relative_to(base)).replace(os.sep, "/")] = p
        else:
            die(f"{arg} does not exist")
        texts, top = {}, (base if base.is_dir() else base.parent).resolve()
        for rel, p in files.items():
            try:
                if p.is_symlink() and top not in p.resolve().parents:  # a link out of the folder: not this repository's file
                    print(f"warning: {p} is a link to a file outside {top}: not read", file=sys.stderr)
                    continue
                texts[rel] = p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size <= MAX_FILE else OVERSIZE
            except OSError as e:
                print(f"warning: {p}: {e}", file=sys.stderr)
        prefix = "" if base.is_file() or str(base) in (".", "") else str(base).rstrip("/") + "/"
        out += scan_tree(texts, lambda rel, prefix=prefix: prefix + rel, origin_owner(base if base.is_dir() else base.parent))
    return out


# ---------- GitHub ----------

def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(2)


NET = {"calls": 0, "down": ""}  # why lookups stopped, if they did
_CACHE = {}


def http(url):
    """(status, body text) for a GET. Tests replace this function."""
    if NET["down"]:
        return 0, ""
    req = urllib.request.Request(url, headers={"User-Agent": "actions-security-audit", "Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", "Bearer " + token)
    NET["calls"] += 1
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code in (403, 429) and e.headers.get("x-ratelimit-remaining") == "0":
            NET["down"] = "the GitHub API rate limit is used up" + ("" if token else " (set GITHUB_TOKEN for 5,000 requests an hour)")
        return e.code, ""
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        NET["down"] = f"GitHub cannot be reached ({e})"
        return 0, ""


def api(path):
    """(status, parsed JSON or None) for a GitHub API path, remembered for the run."""
    if path not in _CACHE:
        status, body = http("https://api.github.com" + path)
        try:
            _CACHE[path] = (status, json.loads(body) if body else None)
        except ValueError:
            _CACHE[path] = (status, None)
    return _CACHE[path]


def q(part):
    """A tag, branch or name as one piece of a URL path: what a workflow file says must not steer the request elsewhere."""
    return urllib.parse.quote(str(part), safe="")


def raw_file(slug, ref, path):
    if ".." in f"{ref}/{path}".split("/"):
        return None
    status, body = http(f"https://raw.githubusercontent.com/{slug}/{urllib.parse.quote(ref, safe='/')}/{urllib.parse.quote(path, safe='/')}")
    return body if status == 200 else None


def load_advisories():
    """Replace the built-in snapshot with today's advisories."""
    status, data = api("/advisories?ecosystem=actions&per_page=100")
    if status != 200 or not isinstance(data, list):
        return
    rows = []
    for a in data:
        for v in a.get("vulnerabilities", []):
            name = (v.get("package", {}).get("name") or "").lower()
            if name.count("/") and not a.get("withdrawn_at"):
                rows.append(("/".join(name.split("/")[:2]), v.get("vulnerable_version_range") or "", v.get("first_patched_version") or "",
                             a.get("ghsa_id", ""), a.get("severity") if a.get("severity") in RANK else "high",
                             re.sub(r"\s+", " ", a.get("summary", "")).strip()[:110]))
    known = {r[:4] for r in rows}
    ADVISORIES[:] = rows + [r for r in ADVISORIES if r[:4] not in known]


def commit_in_repo(slug, sha, info):
    """True if a tag, the default branch or a branch head of the repository holds the commit. None if unknown."""
    status, tags = api(f"/repos/{slug}/tags?per_page=100")
    if status == 200 and any(t["commit"]["sha"] == sha for t in tags):
        return True
    status, cmp_ = api(f"/repos/{slug}/compare/{q(info.get('default_branch', 'main'))}...{sha}")
    if status == 200 and cmp_.get("status") in ("behind", "identical"):
        return True
    if status == 404:
        return False
    status, heads = api(f"/repos/{slug}/commits/{sha}/branches-where-head")
    if status == 200 and heads:
        return True
    return False if status == 200 else None


def look_up(files):
    """--online: what GitHub knows about the actions these files use."""
    for f in files:
        for u in f.uses:
            slug = f"{u['owner']}/{u['repo']}"
            status, info = api(f"/repos/{slug}")
            if NET["down"]:
                return
            if status == 404:
                f.add("missing-action", "high", u["line"], f"{slug} does not exist. Whoever registers that name decides what this step runs.")
                continue
            if status != 200:
                continue
            if info["full_name"].lower() != slug.lower():
                f.add("renamed-action", "medium", u["line"], f"{slug} is now {info['full_name']}. The redirect ends when someone registers the old name.")
            if info.get("archived"):
                f.add("archived-action", "medium", u["line"], f"{slug} is archived: it gets no fixes.")
            real = info["full_name"]
            if SHA.fullmatch(u["ref"]):
                inside = commit_in_repo(real, u["ref"], info)
                if inside is False:
                    f.add("impostor-commit", "high", u["line"], f"{u['ref'][:12]} is not on a tag, the default branch or a branch head of {slug}: "
                          "it may come from a fork.")
                _, tags = api(f"/repos/{real}/tags?per_page=100")
                names = [t["name"] for t in tags or [] if t["commit"]["sha"] == u["ref"]]
                said = re.search(r"(?<![\w.])v?\d+(?:\.\d+){0,2}(?![\w.])", f.comment(u["line"]))
                if names and said and not any(n.lstrip("v") == said.group(0).lstrip("v") or n.lstrip("v").startswith(said.group(0).lstrip("v") + ".")
                                              for n in names):
                    f.add("version-mismatch", "medium", u["line"], f"The comment says {said.group(0)}, but the commit is {', '.join(names[:3])}.")
                if names and not u["version"]:
                    ver = next((version(n) for n in names if version(n)), None)
                    for row in ADVISORIES if ver else ():
                        if row[0] == real.lower() and affected(ver, row[1], row[2]):
                            f.add("known-vulnerable-action", row[4], u["line"], f"{slug}@{names[0]}: {row[5]} ({row[3]})."
                                  + (f" Fixed in {row[2]}." if row[2] else ""))
            else:
                status, rel = api(f"/repos/{real}/releases/tags/{q(u['ref'])}")
                if status == 200 and rel.get("immutable"):
                    for g in f.findings:
                        if g["rule"] == "unpinned-action" and g["line"] == u["line"]:
                            g["severity"], g["message"] = "low", g["message"] + " The release is immutable, so this tag cannot be moved; a hash is still the stronger pin."


def fetch_repo(slug, ref, want=wanted):
    """({path: text}, commit, repository info) for the files of a repository that the scanner reads."""
    status, info = api(f"/repos/{slug}")
    if status != 200:
        die(f"cannot read {slug} ({NET['down'] or 'HTTP ' + str(status)})")
    status, commit = api(f"/repos/{slug}/commits/{q(ref or info['default_branch'])}")
    if status != 200:
        die(f"{slug} has no ref {ref} ({NET['down'] or 'HTTP ' + str(status)})")
    status, tree = api(f"/repos/{slug}/git/trees/{commit['sha']}?recursive=1")
    if status != 200:
        die(f"cannot list the files of {slug} ({NET['down'] or 'HTTP ' + str(status)})")
    files = {}
    for t in tree.get("tree", []):
        if t.get("type") == "blob" and want(t["path"]):
            text = OVERSIZE if t.get("size", 0) > MAX_FILE else raw_file(info["full_name"], commit["sha"], t["path"])
            if text is not None:
                files[t["path"]] = text
    return files, commit, info


def evaluate_action(spec):
    """Everything about one action: what it runs in your job, and how well its publisher protects it."""
    m = re.fullmatch(r"([\w.-]+)/([\w.-]+)((?:/[^@\s]+)?)(?:@(\S+))?", spec)
    if not m:
        die("name the action as OWNER/REPO[/DIR][@REF]")
    slug, sub, ref = f"{m.group(1)}/{m.group(2)}", m.group(3).strip("/"), m.group(4)
    if not ref:
        status, rel = api(f"/repos/{slug}/releases/latest")
        ref = rel["tag_name"] if status == 200 else None
    files, commit, info = fetch_repo(slug, ref)
    sha, real = commit["sha"], info["full_name"]
    prefix = sub + "/" if sub else ""
    mine = {p: t for p, t in files.items() if p in (prefix + "action.yml", prefix + "action.yaml")}
    if not mine:
        die(f"{spec} has no action.yml" + (f" in {sub}" if sub else ""))
    out = scan_tree(mine, lambda p: f"{real}/{p}", info["owner"]["login"])
    seen, queue = {real.lower() + "/" + sub}, [(u, 1) for f in out for u in f.uses]
    while queue and len(seen) < 25:  # ponytail: the actions this action uses, and theirs, up to 3 levels and 25 actions
        u, depth = queue.pop(0)
        key = f"{u['owner']}/{u['repo']}/{u['path']}".lower()
        if key in seen or depth > 3:
            continue
        seen.add(key)
        for name in ("action.yml", "action.yaml"):
            text = raw_file(f"{u['owner']}/{u['repo']}", u["ref"], (u["path"] + "/" if u["path"] else "") + name)
            if text:
                f = scan_text(f"{u['owner']}/{u['repo']}{'/' + u['path'] if u['path'] else ''}@{u['ref'][:12]} (used by the action)", text, "action")
                out.append(f)
                queue += [(v, depth + 1) for v in f.uses]
                break
    look_up(out)
    for f in out:
        f.part = "runs"
    theirs = scan_tree({p: t for p, t in files.items() if wanted(p) in ("workflow", "lock")}, lambda p: f"{real}/{p}", info["owner"]["login"])
    for f in theirs:
        f.part = "publisher"
    out += theirs

    meta = File(f"{real} (the repository)", "", "repository")
    meta.part = "published"
    _, tags = api(f"/repos/{real}/tags?per_page=100")
    names = [t["name"] for t in tags or [] if t["commit"]["sha"] == sha]
    tag = ref if ref in names else next(iter(sorted(names, key=len, reverse=True)), None)
    if info.get("archived"):
        meta.add("archived-action", "high", 0, "The repository is archived: the action gets no security fixes.")
    status, rel = api(f"/repos/{real}/releases/tags/{q(tag)}") if tag else (0, None)
    immutable = bool(status == 200 and rel.get("immutable"))
    if not immutable:
        meta.add("mutable-release", "low", 0, (f"The release {tag} is not immutable" if tag else "This commit has no release tag")
                 + ": whoever controls the repository can point its tags at other code.")
    ver = version(tag or "")
    for row in ADVISORIES:
        if ver and row[0] == real.lower() and affected(ver, row[1], row[2]):
            meta.add("known-vulnerable-action", row[4], 0, f"{tag}: {row[5]} ({row[3]})." + (f" Fixed in {row[2]}." if row[2] else ""))
    years = (int(commit["commit"]["committer"]["date"][:4]), int((info.get("pushed_at") or "0000")[:4]))
    if years[1] and years[1] <= int(ADVISORIES_DATE[:4] or 0) - 3:
        meta.add("unmaintained-action", "low", 0, f"The last push to the repository was in {years[1]}.")
    out.append(meta)
    past = sorted({r[3] for r in ADVISORIES if r[0] == real.lower()})
    bad = any(g["rule"] == "known-vulnerable-action" for g in meta.findings)
    facts = {"action": f"{real}{'/' + sub if sub else ''}", "ref": ref or info["default_branch"], "commit": sha, "tag": tag,
             "immutable_release": immutable, "archived": bool(info.get("archived")), "advisories_ever": past, "uses": len(seen) - 1,
             "pin": None if bad else f"uses: {real}{'/' + sub if sub else ''}@{sha}" + (f"  # {tag}" if tag else "")}
    return out, facts


# ---------- report ----------

_COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}
PARTS = {"runs": "what runs in your job", "published": "how it is published", "publisher": "the publisher's own workflows"}


def paint(sev, text=None):
    text = (text or sev.upper()).ljust(8) if text is None else text
    return f"\033[{_COLOR[sev]}m{text}\033[0m" if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else text


def clean(s):
    """Printable on one line: file content must not be able to draw on the terminal or the CI log."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(s))


def summarise(files, target, fail_on, min_score, facts=None):
    scored = [f for f in files if f.kind != "lock" or f.findings]
    findings = [dict(g, file=f.path) for f in files for g in f.findings]
    counts = {s: sum(1 for g in findings if g["severity"] == s) for s in SEVERITIES}
    points = min((f.score for f in scored), default=None)  # None: nothing was found to score
    failed = any(counts[s] for s in SEVERITIES if RANK[s] <= RANK[fail_on]) or (points is not None and points < min_score)
    out = {"tool": "actions-security-audit", "version": VERSION, "target": target,
           "summary": {"score": points, "grade": grade(points) if scored else None, "files": len(scored), "findings": len(findings), "by_severity": counts,
                       "ignored": sum(f.ignored for f in files), "fail_on": fail_on, "min_score": min_score, "failed": failed,
                       "advisories_date": ADVISORIES_DATE, "online": NET["calls"] > 0, "online_stopped": NET["down"]},
           "files": [{"path": f.path, "kind": f.kind, "part": f.part, "score": f.score, "grade": grade(f.score), "triggers": f.triggers or [],
                      "findings": sorted(f.findings, key=lambda g: (RANK[g["severity"]], g["line"]))}
                     for f in sorted(scored, key=lambda f: (f.score, f.path))],  # the worst file first
           "rules": {r: {"title": RULES[r][0], "fix": RULES[r][1]} for r in sorted({g["rule"] for g in findings})}}
    if facts:
        out["action"] = dict(facts, parts={part: min((f.score for f in scored if f.part == part), default=100) for part in PARTS},
                             files={part: sum(1 for f in scored if f.part == part) for part in PARTS})
    return out


def print_text(rep):
    s = rep["summary"]
    for f in sorted(rep["files"], key=lambda f: (f["score"], f["path"])):
        if not f["findings"]:
            continue
        trig = f"   on: {', '.join(f['triggers'])}" if f["triggers"] else ""
        part = f"   ({PARTS[f['part']]})" if f["part"] in ("runs", "publisher") else ""
        print(f"\n{clean(f['path'])}   {f['score']}/100 {f['grade']}{clean(trig)}{part}")
        for g in f["findings"]:
            where = f"line {g['line']}" if g["line"] else ""
            print(f"  {paint(g['severity'])} {g['rule']}  {where}\n           {clean(g['message'])}")
    good = [f for f in rep["files"] if not f["findings"]]
    if good:
        print(f"\nNo findings in {len(good)} file(s): " + ", ".join(clean(f["path"]) for f in good[:6]) + (", ..." if len(good) > 6 else ""))
    if rep["rules"]:
        print("\nWhat to do")
        for r, d in rep["rules"].items():
            print(f"  {r}: {d['title']}. {d['fix']}")
    if rep.get("action"):
        a = rep["action"]
        print(f"\n{a['action']} at {a['ref']} is commit {a['commit']}" + (f" ({a['tag']})" if a["tag"] else ""))
        notes = {"runs": f"the action file and {a['files']['runs'] - 1} of the {a['uses']} action(s) it uses" if a["uses"] else "the action file; it uses no other action",
                 "published": f"release immutable: {'yes' if a['immutable_release'] else 'no'}, archived: {'yes' if a['archived'] else 'no'}, "
                              f"advisories in its history: {len(a['advisories_ever'])}",
                 "publisher": f"{a['files']['publisher']} workflow file(s): the way in for whoever wants to change the action"}
        for part, label in PARTS.items():
            print(f"  {label:30} {a['parts'][part]:3}/100 {grade(a['parts'][part])}   {notes[part]}")
        print(f"  pin it like this:   {a['pin']}" if a["pin"] else "  do not use this version: it has a published advisory. Evaluate the fixed version instead.")
    by = ", ".join(f"{s['by_severity'][k]} {k}" for k in SEVERITIES if s["by_severity"][k]) or "none"
    if not s["files"]:
        print("No workflows or action files found: nothing to score.")
        return
    print(f"\n{s['files']} file(s), {s['findings']} finding(s): {by}." + (f" {s['ignored']} ignored by comment." if s["ignored"] else ""))
    print(f"Score {s['score']}/100, grade {s['grade']}" + (" (the lowest of the three)." if rep.get("action") else
                                                           " (the score of the worst file)." if s["files"] > 1 else "."))
    if s["online_stopped"]:
        print(f"Lookups stopped early: {s['online_stopped']}.")


def sarif(rep):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    sec = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
    worst = {}
    for f in rep["files"]:
        for g in f["findings"]:
            if g["rule"] not in worst or RANK[g["severity"]] < RANK[worst[g["rule"]]]:
                worst[g["rule"]] = g["severity"]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "actions-security-audit", "version": VERSION,
                            "informationUri": "https://github.com/sbabicz-labs/actions-security-audit",
                            "rules": [{"id": r, "name": r, "shortDescription": {"text": d["title"]}, "fullDescription": {"text": d["fix"]},
                                       "help": {"text": d["fix"]}, "properties": {"security-severity": sec[worst[r]], "tags": ["security"]}}
                                      for r, d in rep["rules"].items()]}},
        "results": [{"ruleId": g["rule"], "level": level[g["severity"]], "message": {"text": clean(g["message"])},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"].split(" (")[0]},
                                                         "region": {"startLine": max(1, g["line"])}}}]}
                    for f in rep["files"] for g in f["findings"]]}]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=VERSION)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 if a finding at or above this severity exists (default: high)")
    common.add_argument("--min-score", type=int, default=0, metavar="N", help="exit 1 if the score is below N")
    common.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    common.add_argument("--output", metavar="FILE", help="write the report to FILE instead of standard output")
    common.add_argument("--sarif", metavar="FILE", help="also write a SARIF 2.1.0 report to FILE, for GitHub code scanning")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("local", parents=[common], help="scan directories or files on this machine")
    p.add_argument("paths", nargs="*", default=["."])
    p.add_argument("--online", action="store_true", help="also look up the actions the workflows use (GitHub API)")
    p = sub.add_parser("repo", parents=[common], help="scan a repository on GitHub without cloning it")
    p.add_argument("repo", metavar="OWNER/REPO[@REF]")
    p.add_argument("--online", action="store_true", help="also look up the actions the workflows use")
    p = sub.add_parser("action", parents=[common], help="evaluate one action: what it runs, and how it is published")
    p.add_argument("action", metavar="OWNER/REPO[/DIR][@REF]")
    a = ap.parse_args(argv)

    facts = None
    if a.cmd == "local":
        if a.online:
            load_advisories()
        files, target = scan_local(a.paths), " ".join(a.paths)
    elif a.cmd == "repo":
        slug, _, ref = a.repo.partition("@")
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", slug):
            die("name the repository as OWNER/REPO[@REF]")
        load_advisories()
        texts, commit, info = fetch_repo(slug, ref or None)
        files, target = scan_tree(texts, lambda p: p, info["owner"]["login"]), f"{info['full_name']}@{commit['sha'][:12]}"
    else:
        load_advisories()
        (files, facts), target = evaluate_action(a.action), a.action
    if getattr(a, "online", False):
        look_up(files)
    rep = summarise(files, target, a.fail_on, a.min_score, facts)
    stream = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    if a.format == "text":
        sys.stdout = stream
        print_text(rep)
        sys.stdout = sys.__stdout__
    else:
        json.dump(sarif(rep) if a.format == "sarif" else rep, stream, indent=2)
        stream.write("\n")
        if NET["down"]:
            print(f"warning: lookups stopped early: {NET['down']}", file=sys.stderr)
    if a.sarif:
        with open(a.sarif, "w", encoding="utf-8") as out:
            json.dump(sarif(rep), out, indent=2)
    if a.output:
        stream.close()
        print(f"Score {rep['summary']['score']}, grade {rep['summary']['grade']}, {rep['summary']['findings']} finding(s). Report: {a.output}",
              file=sys.stderr)
    return 1 if rep["summary"]["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
