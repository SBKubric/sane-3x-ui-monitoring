"""Short, uncached package tests for a GitHub pull_request merge checkout."""
from pathlib import Path
import subprocess
import sys


SMOKE = {"panel": "./config", "monitor": "./internal/panel", "fleet": "./cmd/fleet"}


def packages(module, changes):
    selected = {SMOKE[module]}
    for name in changes:
        if module == "panel":
            if name.startswith("fleet/contracts/"):
                selected.update(("./managed/profile", "./managed/assignment"))
            if name.startswith("tests/fleet/fairshare/"):
                selected.add("./managed/fairshare")
            if name.startswith(("web/html/", "web/assets/", "web/translation/")):
                selected.add("./web")
            if name.startswith("tests/fleet/"):
                continue  # Tagged cross-module handoffs have separate runners.
        if name.startswith("fleet/") != (module == "fleet"):
            continue
        package = Path(name).parent
        if "testdata" in package.parts or "..." in name:
            continue
        if not any(package.glob("*.go")) or (package == Path(".") and not name.endswith(".go")):
            continue
        if module == "fleet":
            package = package.relative_to("fleet")
        selected.add("./" + package.as_posix())
    return sorted(selected)


if __name__ == "__main__":
    role = sys.argv[1]
    diff = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD", "--"])
    targets = packages(role, diff.decode().split("\0")[:-1])
    flags = ["-tags=fleet_feed_lab"] if role == "fleet" else []
    subprocess.run(["go", "test", "-mod=readonly", "-short", "-count=1", *flags, *targets],
                   cwd="fleet" if role == "fleet" else ".", check=True)
