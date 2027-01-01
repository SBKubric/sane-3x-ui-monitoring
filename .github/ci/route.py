"""One stack per parent issue. No time-, path- or run-number exceptions."""
import os
import re
import sys


def is_stack(ref):
    return ref == "feat-multiple-routes" or bool(re.fullmatch(r"stack/issue-[1-9][0-9]*", ref))


def mode(base, head, same_repo):
    if is_stack(base) and head and head not in ("main", "feat-multiple-routes") and not head.startswith("stack/"):
        return "stack"
    if base == "main" and same_repo and is_stack(head):
        return "full"
    raise ValueError("Expected work -> stack/issue-nnn -> main (Wayfinder #278: feat-multiple-routes)")


if __name__ == "__main__":
    try:
        selected = mode(os.environ["GITHUB_BASE_REF"], os.environ["GITHUB_HEAD_REF"],
                        os.environ["HEAD_REPO"] == os.environ["GITHUB_REPOSITORY"])
    except ValueError as exc:
        sys.exit(str(exc))
    reason = "aggregate PR into main" if selected == "full" else "working PR into issue stack"
    print(f"CI: {selected} ({reason})")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"mode={selected}", file=out)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(f"**CI: {selected}** — {reason}.", file=summary)
