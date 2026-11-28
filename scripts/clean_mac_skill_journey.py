"""Manual hosted acceptance for a published Apple Silicon CLI and OpenCode."""
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

REPOSITORY = "https://github.com/Kapital-Labs/kitrove"
ARCHIVE = "kitrove-cli-aarch64-apple-darwin.tar.xz"
OPENCODE_VERSION = "1.19.6"
OPENCODE_ARCHIVE = (
    f"https://github.com/anomalyco/opencode/releases/download/v{OPENCODE_VERSION}/"
    "opencode-darwin-arm64.zip"
)
OPENCODE_SHA256 = "c0be3f34dde2fdcb31b25120f303c6ed5b69b828f16e5e0fbecff21a882adda1"
NAME = "migration-notes"
MARKER = "kitrove-clean-mac-acceptance-content"
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
NETWORK_DENIED = ("/usr/bin/sandbox-exec", "-p", "(version 1) (allow default) (deny network*)")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url, dest, maximum):
    subprocess.run(
        ["/usr/bin/curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--max-time", "120",
         "--max-filesize", str(maximum), "--output", str(dest), url],
        check=True, timeout=125, env={"PATH": SYSTEM_PATH},
    )
    assert 0 < dest.stat().st_size <= maximum, "download outside the size bound"


def install_application(verifier, root, tag, source, archive_sha256, env):
    archive = root / ARCHIVE
    attestations = root / "public-attestations.json"
    bundle = root / "kitrove.bundle.json"
    destination = root / "bin"
    destination.mkdir(mode=0o700)
    download(f"{REPOSITORY}/releases/download/{tag}/{ARCHIVE}", archive, 30_000_000)
    assert sha256(archive) == archive_sha256, "unexpected Kitrove archive digest"
    download(
        "https://api.github.com/repos/Kapital-Labs/kitrove/attestations/"
        f"sha256:{archive_sha256}", attestations, 1_000_000,
    )
    [row] = json.loads(attestations.read_text())["attestations"]
    bundle.write_text(json.dumps(row["bundle"]) + "\n")
    subprocess.run(
        [str(verifier), "install", "--archive", str(archive), "--bundle", str(bundle),
         "--tag", tag, "--commit", source, "--sha256", archive_sha256,
         "--destination", str(destination), "--no-state-roots"],
        env=env, cwd=root, check=True, timeout=90,
    )
    return destination / "kitrove"


def prepare_opencode(root):
    archive = root / "opencode.zip"
    download(OPENCODE_ARCHIVE, archive, 90_000_000)
    assert sha256(archive) == OPENCODE_SHA256, "unexpected OpenCode archive digest"
    binary = root / "opencode"
    with zipfile.ZipFile(archive) as source:
        assert source.namelist() == ["opencode"]
        with source.open("opencode") as executable, binary.open("xb") as target:
            shutil.copyfileobj(executable, target)
    binary.chmod(0o700)
    return binary


def call(binary, args, root, env):
    # Some Bun releases truncate their stdout on process exit when it is a pipe.
    with tempfile.TemporaryFile(dir=root) as output:
        subprocess.run(
            [*NETWORK_DENIED, str(binary), *args], env=env, cwd=root,
            stdout=output, check=True, timeout=40,
        )
        output.seek(0)
        return output.read().decode()


def guided(binary, command, steps, root, env):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [*NETWORK_DENIED, str(binary), command], stdin=slave, stdout=slave, stderr=slave,
        cwd=root, env=env, start_new_session=True,
    )
    os.close(slave)
    transcript = bytearray()
    cursor = 0

    def read_available(deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
            return False
        try:
            chunk = os.read(master, 65536)
        except OSError as error:
            if error.errno == errno.EIO:
                return False
            raise
        transcript.extend(chunk)
        return bool(chunk)

    try:
        for prompt, reply in steps:
            marker = prompt.encode()
            deadline = time.monotonic() + 35
            while transcript.find(marker, cursor) < 0 and read_available(deadline):
                pass
            offset = transcript.find(marker, cursor)
            if offset < 0:
                raise AssertionError(f"did not reach {prompt!r}\n{transcript[-3500:].decode(errors='replace')}")
            cursor = offset + len(marker)
            os.write(master, reply.encode())
        deadline = time.monotonic() + 35
        while read_available(deadline):
            pass
        assert proc.wait(timeout=5) == 0, transcript[-3500:].decode(errors="replace")
        return transcript.decode()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)


def check_opencode(binary, location, root, env):
    items = json.loads(call(binary, ["debug", "skill"], root, env))
    matches = [item for item in items if item["name"] == NAME]
    if location is None:
        assert not matches, "OpenCode found the fixture before placement"
        return
    [skill] = matches
    assert Path(skill["location"]).resolve(strict=True) == location
    assert MARKER in skill["content"], "OpenCode returned different skill content"


def journey(kitrove, opencode, root, home, env):
    check_opencode(opencode, None, root, env)
    original = home / ".claude" / "skills" / NAME / "SKILL.md"
    original.parent.mkdir(mode=0o700, parents=True)
    original.write_text(
        f"---\nname: {NAME}\ndescription: Distill reviewed migration notes.\n---\n\n{MARKER}\n"
    )
    source_digest = sha256(original)
    check_opencode(opencode, original, root, env)
    tool_steps = [
        ("Which AI tools should receive these items?", "4\n"),
        ("Where should these items be available?", "1\n"),
    ]
    shared = guided(kitrove, "init", [
        ("How would you like to start?", "1\n"),
        ("Where should your portable collection live?", "\n"),
        ("Name this computer", "acceptance-mac\n"),
        ("[y] Continue", "y\n"),
        ("Choose skills to collect", "\n"),
        ("Collect these skills?", "y\n"),
        ("Next: add the collected skills to a tool?", "a\n"),
        *tool_steps,
        ("What would you like to add?", "j\n"),
        ("Add the previewed items?", "n\n"),
        ("What would you like to do?", "\n"),
    ], root, env)
    assert "1 skill name · 1 source copy selected · 1 ready to collect" in shared
    assert "Adopted 1 skills" in shared
    assert shared.index("OpenCode may already discover Claude") < shared.index("Add the previewed items?")
    destination = home / ".config" / "opencode" / "skills" / NAME / "SKILL.md"
    assert not destination.exists(), "skipping created an OpenCode copy"
    check_opencode(opencode, original, root, env)

    hidden = root / "original.SKILL.md"
    original.rename(hidden)
    try:
        check_opencode(opencode, None, root, env)
        guided(kitrove, "apply", [
            ("Existing collection path", "\n"),
            *tool_steps,
            ("What would you like to add?", "r\n"),
            ("Add the previewed items?", "y\n"),
        ], root, env)
        check_opencode(opencode, destination, root, env)
    finally:
        hidden.rename(original)
    assert sha256(original) == source_digest, "the original skill changed"


def main():
    assert __debug__, "acceptance requires assertions"
    assert sys.platform == "darwin" and platform.machine() == "arm64" and os.getuid() != 0
    assert shutil.which("kitrove") is None, "the acceptance runner already has Kitrove on PATH"
    tag = os.environ["KITROVE_ACCEPTANCE_TAG"]
    source = os.environ["KITROVE_ACCEPTANCE_SOURCE"]
    archive_sha256 = os.environ["KITROVE_ACCEPTANCE_ARCHIVE"]
    assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc(?:\.[0-9]+)+)?", tag)
    assert re.fullmatch(r"[0-9a-f]{40}", source)
    assert re.fullmatch(r"[0-9a-f]{64}", archive_sha256)
    verifier = Path(sys.argv[1]).resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix=".kitrove-acceptance-", dir=Path.home()) as scratch:
        root = Path(scratch).resolve(strict=True)
        # A synthetic Git root bounds setup's project scan to the fixture.
        (root / ".git").mkdir(mode=0o700)
        home = root / "home"
        home.mkdir(mode=0o700)
        temp = root / "tmp"
        temp.mkdir(mode=0o700)
        env = {
            "PATH": SYSTEM_PATH, "HOME": str(home), "TMPDIR": str(temp) + "/",
            "LC_ALL": "en_US.UTF-8", "NO_COLOR": "1", "TERM": "dumb",
            "KITROVE_STATE_HOME": str(home / "KitroveState"),
            "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_CACHE_HOME": str(home / ".cache"), "XDG_STATE_HOME": str(home / ".local/state"),
        }
        kitrove = install_application(verifier, root, tag, source, archive_sha256, env)
        assert call(kitrove, ["--version"], root, env).strip() == f"kitrove {tag[1:]}"
        opencode = prepare_opencode(root)
        assert call(opencode, ["--version"], root, env).strip() == OPENCODE_VERSION
        journey(kitrove, opencode, root, home, env)
        print(json.dumps({
            "result": "passed", "tag": tag, "source": source,
            "target": "aarch64-apple-darwin", "macos": platform.mac_ver()[0],
            "archive_sha256": archive_sha256, "cli_sha256": sha256(kitrove),
            "opencode_version": OPENCODE_VERSION, "opencode_sha256": sha256(opencode),
            "shared_skill_collected_once": True, "real_opencode_discovery": True,
            "managed_copy_discovered_without_shared_source": True,
        }))


if __name__ == "__main__":
    main()
