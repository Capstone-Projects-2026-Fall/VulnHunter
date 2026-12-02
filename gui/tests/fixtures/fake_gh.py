"""Stands in for the GitHub CLI in tests.

pr view <n|url> --json ...  prints the pull request, on branch FAKE_PR_BRANCH, in state FAKE_PR_STATE.
pr checkout <n>             runs git checkout FAKE_PR_BRANCH in the current folder.
"""
import json
import os
import subprocess
import sys

args = sys.argv[1:]
branch = os.environ.get("FAKE_PR_BRANCH", "vulnfix/injection-hardening")
if args[:2] == ["pr", "view"]:
    number = int(args[2].rstrip("/").rsplit("/", 1)[-1])
    print(json.dumps({"number": number, "url": f"https://github.com/me/toy-app/pull/{number}",
                      "headRefName": branch, "state": os.environ.get("FAKE_PR_STATE", "OPEN")}))
elif args[:2] == ["pr", "checkout"]:
    sys.exit(subprocess.run(["git", "checkout", "-q", branch]).returncode)
else:
    sys.exit(1)
