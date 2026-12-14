#!/usr/bin/env python3
"""Test this module against a real Ghost release in disposable Podman containers.

Usage: python3 scripts/verify-ghost.py x.y.z
No customer data and no mail. Needs Podman and loopback port 24443.
"""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
PODMAN = ["podman"]
if os.environ.get("PODMAN_CONNECTION"):
    PODMAN += ["--connection", os.environ["PODMAN_CONNECTION"]]


def podman(*args, **options):
    return subprocess.run(PODMAN + list(args), check=True, stdout=subprocess.PIPE, text=True, **options).stdout.strip()


def go_test(name, **env):
    subprocess.run(["go", "test", "-race", ".", "-run", f"^{name}$", "-count=1", "-v"], cwd=ROOT, env=dict(os.environ, **env), check=True)


def check_runtime(release, image):
    """Ghost's own token, member and filter code, checked by this module's reader."""
    output = podman("run", "--rm", "-i", "--network", "none", "--read-only", "-e", "logging__transports=[]",
                    "-e", f"EXPECTED_GHOST_RELEASE={release}", "--entrypoint", "node", image,
                    input=(ROOT / "scripts" / "runtime-fixture.cjs").read_text())
    with tempfile.TemporaryDirectory() as directory:
        fixture = Path(directory) / "runtime.json"
        fixture.write_text(output)
        go_test("TestGhostRuntimeFixtures", GHOST_RUNTIME_FIXTURE=str(fixture), GHOST_RUNTIME_RELEASE=release)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def wait_until_ready(upstream):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            opener.open(upstream + "/ghost/api/admin/site/", timeout=2).close()
            return
        except urllib.error.HTTPError as error:
            if error.code in (301, 302):  # Ghost redirects plain HTTP to its HTTPS URL once it has booted.
                return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit("Ghost did not start within 90 seconds")


def check_installed(release, image):
    """A fresh Ghost: keys, member reads, sign-in proof and key rotation."""
    name = "go-ghost-members-" + secrets.token_hex(6)
    podman("run", "--rm", "-d", "--name", name, "-p", "127.0.0.1::2368",
           "-e", "NODE_ENV=development", "-e", "url=https://127.0.0.1:24443",
           "-e", "database__client=sqlite3", "-e", "database__connection__filename=/tmp/ghost.db",
           "-e", "server__host=0.0.0.0", "-e", 'logging__transports=["stdout"]',
           "-e", "mail__transport=SMTP", "-e", "mail__options__host=127.0.0.1", "-e", "mail__options__port=9", image)
    try:
        upstream = "http://127.0.0.1:" + podman("port", name, "2368").rsplit(":", 1)[1]
        wait_until_ready(upstream)
        go_test("TestInstalledGhost", GHOST_TEST_UPSTREAM=upstream, GHOST_TEST_RELEASE=release, GHOST_TEST_CONTAINER=name)
    finally:
        subprocess.run(PODMAN + ["stop", "--time", "5", name], stdout=subprocess.DEVNULL)


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r"\d+\.\d+\.\d+", sys.argv[1]):
        raise SystemExit(__doc__)
    release = sys.argv[1]
    image = f"docker.io/library/ghost:{release}"
    podman("pull", "--quiet", image)
    digests = json.loads(podman("image", "inspect", image, "--format", "{{json .RepoDigests}}"))
    print("Image:", " ".join(digests), flush=True)
    check_runtime(release, image)
    check_installed(release, image)
    print(f"Ghost {release} passed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"Failed: {' '.join(map(str, error.cmd[:4]))} (exit {error.returncode})")
