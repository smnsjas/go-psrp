"""Check committed data without printing file names, input, or matching text."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata
from urllib.parse import unquote


class Blocked(Exception):
    """Only constant, non-sensitive reasons may be shown to the user."""


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], stderr=subprocess.DEVNULL
    )


# Allow the synthetic accounts used by the file transfer tests and docs.
HOME = re.compile(
    r"(?:[a-z]:)?/(?:users|home)/"
    r"(?!(?:admin|user|public|test|example|krb5|\.\.)(?:/|\b(?![.-])))"
    r"[\w.-]+"
)
NETWORK = re.compile(r"\b[\w-]{1,63}\.(?:edu|corp)\b(?!\.[a-z0-9-])")
REPORT = re.compile(
    r"^(?:psrp-tests \d+|winrm-test(?: v\d+)?)\s*\||"
    r"\b(?:psrp-delivery|winrm-(?:live|test))-\d+\.txt\b", re.M
)
ARTIFACT = re.compile(
    r"(?:^|/)(?:\.env(?:\..*)?|\.beads|\.ssh|\.aws|krb5cc[^/]*|"
    r"psrp-tests(?:-v\d+)?|winrm-test(?:-v\d+)?)(?:/|$)|"
    r"\.(?:exe|dll|dylib|so|test|out|log|zip|gz|tar|7z|pfx|p12|key|"
    r"keytab|ccache|kirbi|pcap|pcapng|sarif|bin|dump)$"
)
KEY = re.compile(r"-----begin (?:[a-z0-9 ]+ )?private key-----")
LIMIT = 4 * 1024 * 1024


def normalize(raw):
    if len(raw) > LIMIT or b"\0" in raw:
        raise Blocked("binary or oversized input")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Blocked("non-UTF-8 input") from None
    text = unicodedata.normalize("NFKC", unquote(text)).casefold()
    return re.sub(r"[\\/]+", "/", text)


def check(raw, *, path=False):
    text = normalize(raw)
    if path and ARTIFACT.search(text):
        raise Blocked("local artifact")
    if HOME.search(text) or NETWORK.search(text):
        raise Blocked("personal path or internal domain")
    if REPORT.search(text) or KEY.search(text):
        raise Blocked("test report or private key")
    return text


def tree(commit):
    for entry in git("ls-tree", "-rz", commit).split(b"\0"):
        if entry:
            info, name = entry.split(b"\t", 1)
            mode, _, oid = info.split()
            yield name, mode, oid


def scan_file(name, mode, oid, inspect=check):
    inspect(name, path=True)
    if mode not in (b"100644", b"100755", b"120000"):
        raise Blocked("unscannable Git entry")
    if int(git("cat-file", "-s", oid)) > LIMIT:
        raise Blocked("oversized Git object")
    inspect(git("cat-file", "blob", oid))


def history(base, head, inspect=check):
    """Compare every commit with an existing trusted tree, including merge results."""
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise Blocked("incomplete history")
    for rev in (head, base) if base is not None else (head,):
        if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", rev):
            raise Blocked("invalid revision")
    seen = set(tree(base)) if base is not None else set()
    commits = git("rev-list", head, *(["^" + base] if base else [])).splitlines()
    # Also inspect the tip if a branch points back at an older commit.
    for commit in commits or [head]:
        inspect(git("cat-file", "commit", commit))
        for entry in tree(commit):
            if entry not in seen:
                scan_file(*entry, inspect=inspect)
                seen.add(entry)


def github():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    name = os.environ["GITHUB_EVENT_NAME"]
    if name == "pull_request":
        pr = event["pull_request"]
        for value in (pr["title"], pr.get("body"), pr["head"]["ref"]):
            check((value or "").encode())
        base, head = pr["base"]["sha"], pr["head"]["sha"]
    elif name == "merge_group":
        group = event["merge_group"]
        base, head = group["base_sha"], group["head_sha"]
    elif name == "push":
        if event.get("deleted"):
            return
        check(event["ref"].encode())
        base, head = event["before"], event["after"]
        if not base.strip("0"):
            branch = event["repository"]["default_branch"]
            base = git("rev-parse", "--verify", "refs/remotes/origin/" + branch).decode().strip()
            if event["ref"] == "refs/heads/" + branch:
                base = None  # First push to the default branch.
    else:
        raise Blocked("unsupported event")
    history(base, head)


if __name__ == "__main__":
    try:
        github()
    except Blocked as exc:
        sys.exit(f"Privacy check blocked publication ({exc}). Inspect changes locally.")
    except Exception:
        sys.exit("Privacy check could not finish. Verify the event and full Git history.")
    print("Privacy check passed.")
