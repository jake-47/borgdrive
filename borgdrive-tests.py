#!/usr/bin/python3
# borgdrive-tests
#
# Real-borg, root / bind-mount integration test suite for borgdrive (Python 3.11+).
# Runs borgdrive as an unprivileged user against real borg 1.4+, real kernel
# bind mounts (rw and ro), real PTYs, optional real GPG, optional real loopback
# block devices, and optional strace passphrase-isolation checks.
#
# Usage:
#   sudo python3 borgdrive-tests.py
#   sudo python3 borgdrive-tests.py --script /path/to/borgdrive.py
#   sudo python3 borgdrive-tests.py -k clone

import atexit
import fcntl
import json
import os
import pty
import pwd
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

if sys.version_info < (3, 11):
    sys.stderr.write("borgdrive-tests needs Python 3.11 or newer\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))


def _parse_args(argv):
    script = None
    rest = [argv[0]]
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--script":
            if i + 1 >= len(argv):
                sys.stderr.write("--script needs a path\n")
                sys.exit(2)
            script = argv[i + 1]
            i += 2
        elif a.startswith("--script="):
            script = a.split("=", 1)[1]
            i += 1
        else:
            rest.append(a)
            i += 1
    return script, rest


def _resolve_target(explicit=None):
    chosen = explicit or os.environ.get("BORGDRIVE")
    if chosen:
        return os.path.abspath(chosen)
    plain = os.path.join(HERE, "borgdrive.py")
    if os.path.isfile(plain):
        return plain
    sys.stderr.write("cannot find borgdrive.py beside %s; pass --script PATH\n" % __file__)
    sys.exit(2)


def _pick_unpriv_user():
    suid = os.environ.get("SUDO_UID", "").strip()
    sgid = os.environ.get("SUDO_GID", "").strip()
    if suid.isdigit() and int(suid) != 0:
        uid = int(suid)
        gid = int(sgid) if sgid.isdigit() else pwd.getpwuid(uid).pw_gid
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = str(uid)
        return uid, gid, name
    pw = pwd.getpwnam("nobody")
    return pw.pw_uid, pw.pw_gid, pw.pw_name


def _borg_version():
    if not shutil.which("borg"):
        return None
    r = subprocess.run(["borg", "--version"], capture_output=True, text=True)
    m = re.search(r"([0-9]+)\.([0-9]+)(?:\.([0-9]+))?", r.stdout)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


_CLI_SCRIPT, _UNITTEST_ARGV = _parse_args(sys.argv)
SOURCE_TARGET = _resolve_target(_CLI_SCRIPT)
if not os.path.isfile(SOURCE_TARGET):
    sys.stderr.write("script not found: %s\n" % SOURCE_TARGET)
    sys.exit(2)

# Global safety cleanup in case of abrupt exit / signal
_ACTIVE_MOUNTS = []
_ACTIVE_LOOPS = []
_SUITE_TMP = None


def _emergency_cleanup():
    for mnt in reversed(list(_ACTIVE_MOUNTS)):
        subprocess.run(["umount", "-l", mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _ACTIVE_MOUNTS.clear()
    for dev in reversed(list(_ACTIVE_LOOPS)):
        subprocess.run(["losetup", "-d", dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _ACTIVE_LOOPS.clear()
    if _SUITE_TMP and os.path.isdir(_SUITE_TMP):
        shutil.rmtree(_SUITE_TMP, ignore_errors=True)


atexit.register(_emergency_cleanup)


def _prepare_runner_copy():
    """Copy target script into a world-traversable dir so unprivileged child can always exec it."""
    global _SUITE_TMP
    _SUITE_TMP = tempfile.mkdtemp(prefix="bd-int-bin-")
    os.chmod(_SUITE_TMP, 0o755)
    dst = os.path.join(_SUITE_TMP, "borgdrive")
    shutil.copy2(SOURCE_TARGET, dst)
    os.chmod(dst, 0o755)
    return dst


def _expected_identity(path):
    with open(path, encoding="utf-8") as f:
        f.readline()
        return f.readline().rstrip("\n").removeprefix("#").removeprefix(" ")


RUN_TARGET = None
TEST_UID, TEST_GID, TEST_USER = _pick_unpriv_user()
BORG_VER = _borg_version()
HAS_GPG = bool(shutil.which("gpg"))
HAS_STRACE = bool(shutil.which("strace"))
PYTHON = sys.executable or "/usr/bin/python3"


def _run_target_cmd(*args):
    cmd = [PYTHON, "-I"]
    if sys.dont_write_bytecode:
        cmd.append("-B")
    for w in sys.warnoptions:
        cmd.extend(["-W", w])
    cmd.append(RUN_TARGET)
    cmd.extend(args)
    return cmd


def _require_borg(testcase):
    if BORG_VER is None:
        testcase.skipTest("borg not installed (install borgbackup 1.4+ for real-borg integration tests)")
    if not (BORG_VER[0] == 1 and BORG_VER[1] >= 4):
        testcase.skipTest("borg %d.%d.%d is outside supported 1.4.x range" % BORG_VER)


class IntegrationCase(unittest.TestCase):
    def setUp(self):
        self._mounts = []
        self._loops = []
        self._gpg_homes = []
        self.root = tempfile.mkdtemp(prefix="bd-int-")
        os.chmod(self.root, 0o755)
        self.home = os.path.join(self.root, "home")
        self.media = os.path.join(self.root, "media")
        self.backing = os.path.join(self.root, "backing")
        self.restore = os.path.join(self.home, "Downloads")
        self.borg_base = os.path.join(self.root, "borg-base")
        for d in (self.home, self.media, self.backing, self.restore, self.borg_base):
            os.makedirs(d, exist_ok=True)
            self._own(d)
        self.cfg_path = os.path.join(self.home, ".borg-config")
        self.pass_path = os.path.join(self.home, ".borg-pass")

    def tearDown(self):
        for gh in self._gpg_homes:
            subprocess.run(
                ["gpgconf", "--homedir", gh, "--kill", "gpg-agent"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                user=TEST_UID, group=TEST_GID,
            )
        for mnt in reversed(self._mounts):
            r = subprocess.run(["umount", mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode != 0:
                subprocess.run(["umount", "-l", mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if mnt in _ACTIVE_MOUNTS:
                _ACTIVE_MOUNTS.remove(mnt)
        for dev in reversed(self._loops):
            subprocess.run(["losetup", "-d", dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if dev in _ACTIVE_LOOPS:
                _ACTIVE_LOOPS.remove(dev)
        shutil.rmtree(self.root, ignore_errors=True)

    def _own(self, path, recursive=False):
        os.chown(path, TEST_UID, TEST_GID)
        if recursive and os.path.isdir(path):
            for dp, dns, fns in os.walk(path):
                os.chown(dp, TEST_UID, TEST_GID)
                for n in dns + fns:
                    p = os.path.join(dp, n)
                    if not os.path.islink(p):
                        os.chown(p, TEST_UID, TEST_GID)

    def mount_drive(self, label, ro=False):
        src = os.path.join(self.backing, label)
        dst = os.path.join(self.media, label)
        os.makedirs(src, exist_ok=True)
        os.makedirs(dst, exist_ok=True)
        self._own(src)
        self._own(dst)
        subprocess.run(["mount", "--bind", src, dst], check=True)
        self._mounts.append(dst)
        _ACTIVE_MOUNTS.append(dst)
        if ro:
            subprocess.run(["mount", "-o", "remount,ro,bind", dst], check=True)
        return dst

    def remount_drive(self, label, ro=True):
        dst = os.path.join(self.media, label)
        opt = "remount,ro,bind" if ro else "remount,rw,bind"
        subprocess.run(["mount", "-o", opt, dst], check=True)

    def unmount_drive(self, label):
        dst = os.path.join(self.media, label)
        subprocess.run(["umount", dst], check=True)
        if dst in self._mounts:
            self._mounts.remove(dst)
        if dst in _ACTIVE_MOUNTS:
            _ACTIVE_MOUNTS.remove(dst)

    def write_file(self, path, content, mode=0o644, binary=False):
        parent = os.path.dirname(path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
            self._own(parent)
        if binary:
            with open(path, "wb") as f:
                f.write(content)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        os.chmod(path, mode)
        self._own(path)
        return path

    def write_cfg(self, text, name=".borg-config", mode=0o600):
        return self.write_file(os.path.join(self.home, name), textwrap.dedent(text).lstrip("\n"), mode=mode)

    def write_pass(self, text, name=".borg-pass", mode=0o600):
        return self.write_file(os.path.join(self.home, name), textwrap.dedent(text).lstrip("\n"), mode=mode)

    def make_src(self, rel, files):
        base = os.path.join(self.home, rel)
        os.makedirs(base, exist_ok=True)
        self._own(base)
        for name, data in files.items():
            p = os.path.join(base, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            self._own(os.path.dirname(p))
            self.write_file(p, data, binary=isinstance(data, bytes))
        self._own(base, recursive=True)
        return base

    def base_env(self, extra=None):
        env = {
            "HOME": self.home,
            "USER": TEST_USER,
            "LOGNAME": TEST_USER,
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "BORG_BASE_DIR": self.borg_base,
            "NO_COLOR": "1",
        }
        if extra:
            for k, v in extra.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return env

    def run_bs(self, args, env_extra=None, cwd=None, timeout=180):
        return subprocess.run(
            _run_target_cmd(*args),
            env=self.base_env(env_extra),
            cwd=cwd or self.home,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="surrogateescape",
            timeout=timeout,
            user=TEST_UID,
            group=TEST_GID,
        )

    def run_bs_pty(self, args, interactions, env_extra=None, cwd=None, timeout=120):
        """Run borgdrive attached to a real PTY, replying to prompt substrings in order."""
        master, slave = pty.openpty()
        os.chown(os.ttyname(slave), TEST_UID, TEST_GID)
        p = subprocess.Popen(
            _run_target_cmd(*args),
            env=self.base_env(env_extra),
            cwd=cwd or self.home,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
            start_new_session=True,
            user=TEST_UID,
            group=TEST_GID,
        )
        os.close(slave)
        buf = bytearray()
        idx = 0
        deadline = time.monotonic() + timeout
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    p.kill()
                    raise TimeoutError("PTY command timed out; output so far:\n" + buf.decode("utf-8", "replace"))
                rlist, _, _ = select.select([master], [], [], min(0.2, rem))
                if rlist:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        break
                    buf.extend(chunk)
                    text = buf.decode("utf-8", "replace")
                    while idx < len(interactions):
                        needle, reply = interactions[idx]
                        if needle in text:
                            os.write(master, reply.encode("utf-8"))
                            idx += 1
                        else:
                            break
                elif p.poll() is not None:
                    # Drain any remaining bytes
                    while True:
                        r2, _, _ = select.select([master], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            chunk = os.read(master, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf.extend(chunk)
                    break
            p.wait(timeout=10)
        finally:
            os.close(master)
        return p.returncode, buf.decode("utf-8", "replace")


class TestCliConfigAndEdit(IntegrationCase):
    def test_version_help_selfcheck_and_usage_errors(self):
        expected = _expected_identity(SOURCE_TARGET)
        r_ver = self.run_bs(["--version"])
        self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
        self.assertEqual(r_ver.stdout.strip(), expected)

        r_sc = self.run_bs(["_selfcheck"])
        self.assertEqual(r_sc.returncode, 0, r_sc.stderr)
        self.assertIn("selfcheck ok", r_sc.stdout)

        r_help = self.run_bs(["--help"])
        self.assertEqual(r_help.returncode, 0)
        self.assertIn("status --line", r_help.stdout)

        r_bad = self.run_bs(["--no-such-flag"])
        self.assertEqual(r_bad.returncode, 2)

        r_empty = self.run_bs([""])
        self.assertEqual(r_empty.returncode, 2)

    def test_config_mode_enforcement_and_gnu_bc_coexistence(self):
        # GNU bc ~/.bc dotfile must not interfere with borgdrive
        self.write_cfg("scale=4\n", name=".bc")
        r = self.run_bs(["status"])
        self.assertEqual(r.returncode, 0, r.stderr)

        # ~/.borg-config with mode 0644 -> auto-tightened to 0600
        self.write_cfg(f'MOUNT_BASE="{self.media}"\n', mode=0o644)
        r2 = self.run_bs(["status"])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(os.stat(self.cfg_path).st_mode & 0o777, 0o600)

        # Mode 0666 (group/other writable) -> refused!
        os.chmod(self.cfg_path, 0o666)
        r3 = self.run_bs(["status"])
        self.assertEqual(r3.returncode, 1)
        self.assertIn("writable by group or other", r3.stderr)

    def test_edit_via_real_pty_fresh_mount_base_invalid_discard_and_lock_conflict(self):
        # 1. Fresh machine: MOUNT_BASE does not exist yet -> edit saves cleanly (mode 600)
        future_media = os.path.join(self.root, "not-mounted-yet")
        ed = os.path.join(self.root, "fake-editor")
        good_cfg = f'MOUNT_BASE="{future_media}"\nrepo_name docs\nbackup_data ~/Docs\nbackup_drives d1\n'
        self.write_file(ed, f"#!/usr/bin/python3\nimport sys\nwith open(sys.argv[1], 'w', encoding='utf-8') as f:\n    f.write({good_cfg!r})\n", mode=0o755)

        rc, out = self.run_bs_pty(["edit"], [], env_extra={"EDITOR": ed, "VISUAL": ""})
        self.assertEqual(rc, 0, out)
        self.assertIn("saved ", out)
        self.assertEqual(os.stat(self.cfg_path).st_mode & 0o777, 0o600)
        with open(self.cfg_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), good_cfg)

        # 2. Invalid edit -> prompts [e/d], user chooses 'd', original untouched
        bad_cfg = f'MOUNT_BASE="{future_media}"\nrepo_name broken\n'
        self.write_file(ed, f"#!/usr/bin/python3\nimport sys\nwith open(sys.argv[1], 'w', encoding='utf-8') as f:\n    f.write({bad_cfg!r})\n", mode=0o755)
        rc2, out2 = self.run_bs_pty(["edit"], [("not saved; [e]dit again or [d]iscard?", "d\n")],
                                    env_extra={"EDITOR": ed, "VISUAL": ""})
        self.assertEqual(rc2, 1, out2)
        self.assertIn("has no backup_drives line", out2)
        with open(self.cfg_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), good_cfg)

        # 3. Backup lock held while editor closes -> refuses overwrite and keeps chmod 600 draft
        updated_cfg = f'MOUNT_BASE="{future_media}"\nrepo_name docs\nbackup_data ~/Docs\nbackup_drives d1 d2\n'
        self.write_file(ed, f"#!/usr/bin/python3\nimport sys\nwith open(sys.argv[1], 'w', encoding='utf-8') as f:\n    f.write({updated_cfg!r})\n", mode=0o755)
        lock_path = self.cfg_path + ".lock"
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        self._own(lock_path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rc3, out3 = self.run_bs_pty(["edit"], [], env_extra={"EDITOR": ed, "VISUAL": ""})
        finally:
            os.close(fd)
        self.assertEqual(rc3, 1, out3)
        self.assertIn("another backup operation is in progress", out3)
        self.assertIn("your edited draft was kept at", out3)
        drafts = [n for n in os.listdir(self.home) if ".edit." in n]
        self.assertEqual(len(drafts), 1)
        self.assertEqual(os.stat(os.path.join(self.home, drafts[0])).st_mode & 0o777, 0o600)


class TestRealBindMountEjectAndClaim(IntegrationCase):
    def test_eject_refuses_real_bind_mount_without_touching_udisksctl(self):
        self.mount_drive("d1")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1
        """)
        # Put a spy udisksctl on PATH that MUST NEVER be invoked on a bind mount!
        spy_bin = os.path.join(self.root, "spybin")
        spy_log = os.path.join(spy_bin, "udisks.log")
        os.makedirs(spy_bin, exist_ok=True)
        self._own(spy_bin)
        self.write_file(
            os.path.join(spy_bin, "udisksctl"),
            f"#!/usr/bin/python3\nimport sys\nwith open({spy_log!r}, 'a', encoding='utf-8') as f:\n    f.write(' '.join(sys.argv[1:]) + '\\n')\n",
            mode=0o755,
        )
        r = self.run_bs(["eject", "d1"], env_extra={"PATH": spy_bin + ":" + os.environ.get("PATH", "")})
        self.assertEqual(r.returncode, 1, f"OUT:\n{r.stdout}\nERR:\n{r.stderr}")
        self.assertTrue(
            "is a bind mount" in r.stderr or "is also mounted at" in r.stderr or "not a /dev/ block device" in r.stderr,
            f"unexpected stderr: {r.stderr}",
        )
        self.assertFalse(os.path.exists(spy_log), "udisksctl was called on a bind mount!")

    def test_eject_refuses_unconfigured_drive_and_respects_real_flock(self):
        self.mount_drive("d1")
        self.mount_drive("other")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1
        """)
        r_unconf = self.run_bs(["eject", "other"])
        self.assertEqual(r_unconf.returncode, 1)
        self.assertIn("not a configured backup drive", r_unconf.stderr)

        lock_path = self.cfg_path + ".lock"
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        self._own(lock_path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r_busy = self.run_bs(["eject", "d1"])
        finally:
            os.close(fd)
        self.assertEqual(r_busy.returncode, 1)
        self.assertIn("another backup operation is in progress", r_busy.stderr)

    def test_eject_holds_real_flock_on_loopback_ext4_device(self):
        if not (shutil.which("losetup") and shutil.which("mkfs.ext4")):
            self.skipTest("losetup or mkfs.ext4 not installed")
        img = os.path.join(self.root, "usb.img")
        with open(img, "wb") as f:
            f.truncate(16 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", "-F", img], check=True)
        r_lo = subprocess.run(["losetup", "--find", "--show", img], capture_output=True, text=True)
        if r_lo.returncode != 0:
            self.skipTest("no loop devices available in this environment: %s" % r_lo.stderr.strip())
        loopdev = r_lo.stdout.strip()
        self._loops.append(loopdev)
        _ACTIVE_LOOPS.append(loopdev)
        mnt = os.path.join(self.media, "d1")
        os.makedirs(mnt, exist_ok=True)
        subprocess.run(["mount", loopdev, mnt], check=True)
        self._mounts.append(mnt)
        _ACTIVE_MOUNTS.append(mnt)
        self._own(mnt)

        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1
        """)
        spy_bin = os.path.join(self.root, "spybin")
        spy_log = os.path.join(spy_bin, "udisks.jsonl")
        os.makedirs(spy_bin, exist_ok=True)
        self._own(spy_bin)
        lock_path = self.cfg_path + ".lock"
        self.write_file(
            os.path.join(spy_bin, "udisksctl"),
            textwrap.dedent(f"""\
                #!/usr/bin/python3
                import fcntl, json, os, sys
                fd = os.open({lock_path!r}, os.O_RDONLY)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = False
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except BlockingIOError:
                    locked = True
                finally:
                    os.close(fd)
                with open({spy_log!r}, "a") as f:
                    f.write(json.dumps({{"args": sys.argv[1:], "locked": locked}}) + "\\n")
            """),
            mode=0o755,
        )
        r = self.run_bs(["eject", "d1"], env_extra={"PATH": spy_bin + ":" + os.environ.get("PATH", "")})
        self.assertEqual(r.returncode, 0, f"OUT:\n{r.stdout}\nERR:\n{r.stderr}")
        self.assertIn(f"ejected d1 ({loopdev})", r.stdout)
        with open(spy_log, encoding="utf-8") as f:
            calls = [json.loads(line) for line in f]
        self.assertEqual([c["args"] for c in calls], [["unmount", "-b", loopdev], ["power-off", "-b", loopdev]])
        self.assertEqual([c["locked"] for c in calls], [True, True])
        # Lock must be released after cmd_eject exits
        fd = os.open(lock_path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


    def test_eject_btrfs_subvolume_shared_and_bind_mount_on_loopback(self):
        if not (shutil.which("losetup") and shutil.which("mkfs.btrfs") and shutil.which("btrfs")):
            self.skipTest("losetup, mkfs.btrfs, or btrfs not installed")
        img = os.path.join(self.root, "usb-btrfs.img")
        with open(img, "wb") as f:
            f.truncate(128 * 1024 * 1024)
        subprocess.run(["mkfs.btrfs", "-q", "-f", img], check=True)
        r_lo = subprocess.run(["losetup", "--find", "--show", img], capture_output=True, text=True)
        if r_lo.returncode != 0:
            self.skipTest("no loop devices available in this environment: %s" % r_lo.stderr.strip())
        loopdev = r_lo.stdout.strip()
        self._loops.append(loopdev)
        _ACTIVE_LOOPS.append(loopdev)

        # Create subvolumes @ and @extra plus a subdir @/sub
        top_mnt = os.path.join(self.root, "btrfs-top")
        os.makedirs(top_mnt, exist_ok=True)
        subprocess.run(["mount", loopdev, top_mnt], check=True)
        try:
            subprocess.run(["btrfs", "subvolume", "create", os.path.join(top_mnt, "@")],
                           stdout=subprocess.DEVNULL, check=True)
            subprocess.run(["btrfs", "subvolume", "create", os.path.join(top_mnt, "@extra")],
                           stdout=subprocess.DEVNULL, check=True)
            os.makedirs(os.path.join(top_mnt, "@", "sub"), exist_ok=True)
        finally:
            subprocess.run(["umount", top_mnt], check=True)

        d1 = os.path.join(self.media, "d1")
        d2 = os.path.join(self.media, "d2")
        os.makedirs(d1, exist_ok=True)
        os.makedirs(d2, exist_ok=True)
        subprocess.run(["mount", "-o", "subvol=/@", loopdev, d1], check=True)
        self._mounts.append(d1)
        _ACTIVE_MOUNTS.append(d1)
        self._own(d1)

        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1 d2"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        spy_bin = os.path.join(self.root, "spybin-btrfs")
        spy_log = os.path.join(spy_bin, "udisks.jsonl")
        os.makedirs(spy_bin, exist_ok=True)
        self._own(spy_bin)
        self.write_file(
            os.path.join(spy_bin, "udisksctl"),
            f"#!/usr/bin/python3\nimport json, sys\nwith open({spy_log!r}, 'a', encoding='utf-8') as f:\n    f.write(json.dumps(sys.argv[1:]) + '\\n')\n",
            mode=0o755,
        )
        spy_env = {"PATH": spy_bin + ":" + os.environ.get("PATH", "")}

        # 1. Standalone btrfs subvolume mount (@) -> ALLOWED!
        r_ok = self.run_bs(["eject", "d1"], env_extra=spy_env)
        self.assertEqual(r_ok.returncode, 0, f"OUT:\n{r_ok.stdout}\nERR:\n{r_ok.stderr}")
        self.assertIn(f"ejected d1 ({loopdev})", r_ok.stdout)
        os.unlink(spy_log)

        # 2. Two subvolumes mounted simultaneously (@ at d1, @extra at d2) -> REFUSED naming d2!
        subprocess.run(["mount", "-o", "subvol=/@extra", loopdev, d2], check=True)
        self._mounts.append(d2)
        _ACTIVE_MOUNTS.append(d2)
        r_shared = self.run_bs(["eject", "d1"], env_extra=spy_env)
        self.assertEqual(r_shared.returncode, 1)
        self.assertIn("is also mounted at", r_shared.stderr)
        self.assertFalse(os.path.exists(spy_log), "udisksctl called on shared btrfs device!")
        subprocess.run(["umount", d2], check=True)
        self._mounts.remove(d2)
        _ACTIVE_MOUNTS.remove(d2)

        # 3. Subdirectory bind mount of @/sub at d2 with d1 unmounted (unique source!) -> REFUSED as bind mount!
        subprocess.run(["mount", "--bind", os.path.join(d1, "sub"), d2], check=True)
        self._mounts.append(d2)
        _ACTIVE_MOUNTS.append(d2)
        subprocess.run(["umount", d1], check=True)
        self._mounts.remove(d1)
        _ACTIVE_MOUNTS.remove(d1)
        r_bind = self.run_bs(["eject", "d2"], env_extra=spy_env)
        self.assertEqual(r_bind.returncode, 1)
        self.assertIn("is a bind mount", r_bind.stderr)
        self.assertFalse(os.path.exists(spy_log), "udisksctl called on btrfs subdirectory bind mount!")

    def test_claim_refuses_unmounted_ro_and_non_tty(self):
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nALL_DRIVES="d1"\n')
        r1 = self.run_bs(["claim", "d1"])
        self.assertEqual(r1.returncode, 1)
        if shutil.which("sudo"):
            self.assertIn("not mounted", r1.stderr)
        else:
            self.assertIn("sudo not found", r1.stderr)

        self.mount_drive("d1", ro=True)
        r2 = self.run_bs(["claim", "d1"])
        self.assertEqual(r2.returncode, 1)
        if shutil.which("sudo"):
            self.assertIn("mounted read-only", r2.stderr)

        self.remount_drive("d1", ro=False)
        r3 = self.run_bs(["claim", "d1"])
        self.assertEqual(r3.returncode, 1)
        if shutil.which("sudo"):
            self.assertIn("needs sudo and a terminal", r3.stderr)


class TestRealBorgEndToEnd(IntegrationCase):
    def setUp(self):
        super().setUp()
        _require_borg(self)

    def _setup_two_drive_repo(self, repo="docs", extra_cfg="", extra_top="", files=None):
        self.mount_drive("d1")
        self.mount_drive("d2")
        src = self.make_src("Docs", files or {"hello.txt": "v1 content\n", "sub/keep.md": "# note\n"})
        self.write_pass(f"set_pass {repo} 'TestPass-99!'\n")
        self.write_cfg(f"""
            {extra_top}
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            ALL_DRIVES="d1 d2"
            repo_name {repo}
            backup_data "{src}"
            backup_drives d1 d2
            {extra_cfg}
        """)
        r = self.run_bs(["init", repo])
        self.assertEqual(r.returncode, 0, f"init failed:\nOUT:{r.stdout}\nERR:{r.stderr}")
        return src

    def test_export_borg_base_dir_reaches_real_borg(self):
        custom_base = os.path.join(self.root, "exported-borg-base")
        os.makedirs(custom_base, exist_ok=True)
        self._own(custom_base)
        self._setup_two_drive_repo(extra_top=f'export BORG_BASE_DIR="{custom_base}"')
        r = self.run_bs([], env_extra={"BORG_BASE_DIR": None})
        self.assertEqual(r.returncode, 0, f"OUT:\n{r.stdout}\nERR:\n{r.stderr}")
        self.assertNotIn("not a setting this tool reads", r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(custom_base, ".config", "borg"))
                        or os.path.isdir(os.path.join(custom_base, ".cache", "borg")),
                        f"expected borg state under {custom_base}, found {os.listdir(custom_base)}")

    def test_init_archive_verify_prune_compact_vertical_summary_and_status(self):
        src = self._setup_two_drive_repo(extra_cfg="keep last=1")
        # Spaces and accented folder name alongside Docs
        accent = self.make_src("Música & Notes", {"canción.txt": "hola\n"})
        with open(self.cfg_path, "a", encoding="utf-8") as f:
            f.write(f'backup_data "{accent}"\n')

        # Confirm 50 MiB max_segment_size set by init
        with open(os.path.join(self.media, "d1", "docs", "config"), encoding="utf-8") as f:
            self.assertIn("max_segment_size = 52428800", f.read())

        # Run 1: clean backup to d1 and d2
        r1 = self.run_bs([])
        self.assertEqual(r1.returncode, 0, f"OUT:\n{r1.stdout}\nERR:\n{r1.stderr}")
        self.assertIn("\nsummary\n", r1.stdout)
        self.assertIn("d1    ok", r1.stdout)
        self.assertIn("d2    ok", r1.stdout)
        self.assertIn("backed up and verified 1 repo (docs)", r1.stdout)

        # Offline status + status --line
        rs = self.run_bs(["status"])
        self.assertEqual(rs.returncode, 0, rs.stderr)
        self.assertIn("docs", rs.stdout)
        rl = self.run_bs(["status", "--line"])
        self.assertEqual(rl.returncode, 0, rl.stderr)
        self.assertEqual(rl.stdout.strip(), "ok (d1, d2)")

        # Run 2 (after 1.1s so archive timestamp differs): modifies file -> prunes 1 archive
        time.sleep(1.1)
        self.write_file(os.path.join(src, "hello.txt"), "v2 content\n")
        r2 = self.run_bs([])
        self.assertEqual(r2.returncode, 0, f"OUT:\n{r2.stdout}\nERR:\n{r2.stderr}")
        self.assertIn("1 pruned", r2.stdout)

        # Partial run with d2 unmounted -> exit 1, NOT a real error in status --line
        self.unmount_drive("d2")
        time.sleep(1.1)
        self.write_file(os.path.join(src, "hello.txt"), "v3 content\n")
        r3 = self.run_bs([])
        self.assertEqual(r3.returncode, 1)
        self.assertIn("- unmounted", r3.stdout)
        rl3 = self.run_bs(["status", "--line"])
        self.assertEqual(rl3.stdout.strip(), "ok (d1)")

        # Unmount d1 too -> unplugged status shows ok 0d; running archive does NOT flip status to error
        self.unmount_drive("d1")
        r_unplugged = self.run_bs([])
        self.assertEqual(r_unplugged.returncode, 1)
        self.assertIn("no drives mounted", r_unplugged.stderr)
        rl4 = self.run_bs(["status", "--line"])
        self.assertEqual(rl4.stdout.strip(), "ok 0d")

    def test_filters_exclude_include_only_and_inert_refusal(self):
        self.mount_drive("d1")
        src = self.make_src("My [Work]/proj", {
            "keep.md": "keep\n",
            "drop.tmp": "tmp\n",
            "cache/junk.md": "junk\n",
        })
        self.write_pass("set_pass work 'WorkPass-1!'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            repo_name work
            backup_data "{src}"
            backup_drives d1
            exclude '**/cache/**'
            include_only '*.md'
        """)
        self.assertEqual(self.run_bs(["init", "work"]).returncode, 0)
        r = self.run_bs(["work"])
        self.assertEqual(r.returncode, 0, f"OUT:\n{r.stdout}\nERR:\n{r.stderr}")

        # Extract and verify ONLY keep.md landed (cache/junk.md excluded, drop.tmp dropped by allowlist)
        rx = self.run_bs(["extract", "work", "-y"])
        self.assertEqual(rx.returncode, 0, rx.stderr)
        restored = os.path.join(self.restore, "proj")
        self.assertTrue(os.path.isfile(os.path.join(restored, "keep.md")))
        self.assertFalse(os.path.exists(os.path.join(restored, "drop.tmp")))
        self.assertFalse(os.path.exists(os.path.join(restored, "cache", "junk.md")))

        # Empty allowlist (matches nothing) must be refused by _assert_filter_bites
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            repo_name work
            backup_data "{src}"
            backup_drives d1
            include_only '*.doesnotexist'
        """)
        time.sleep(1.1)
        r_empty = self.run_bs(["work"])
        self.assertEqual(r_empty.returncode, 1)
        self.assertIn("kept nothing", r_empty.stderr)

    def test_extract_ranking_partial_path_inplace_ro_bypass_and_rescue_mode(self):
        src = self._setup_two_drive_repo()
        self.assertEqual(self.run_bs([]).returncode, 0)

        # Advance ONLY d2 with v2 content so d2 has a newer archive than d1
        self.unmount_drive("d1")
        time.sleep(1.1)
        self.write_file(os.path.join(src, "hello.txt"), "newer on d2\n")
        r_d2 = self.run_bs([])
        self.assertEqual(r_d2.returncode, 1)  # d1 unmounted
        self.mount_drive("d1")

        # Extract without specifying drive -> must pick d2 (newer timestamp)!
        rx = self.run_bs(["extract", "docs", "-y"])
        self.assertEqual(rx.returncode, 0, rx.stderr)
        with open(os.path.join(self.restore, "Docs", "hello.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "newer on d2\n")

        # Extract -2 d2 -> gets v1 content
        shutil.rmtree(os.path.join(self.restore, "Docs"))
        rx2 = self.run_bs(["extract", "docs", "-2", "d2", "-y"])
        self.assertEqual(rx2.returncode, 0, rx2.stderr)
        with open(os.path.join(self.restore, "Docs", "hello.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "v1 content\n")

        # --path single file extract
        shutil.rmtree(os.path.join(self.restore, "Docs"))
        rxp = self.run_bs(["extract", "docs", "d2", "--path", "Docs/sub/keep.md", "-y"])
        self.assertEqual(rxp.returncode, 0, rxp.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.restore, "Docs", "sub", "keep.md")))
        self.assertFalse(os.path.exists(os.path.join(self.restore, "Docs", "hello.txt")))

        # Read-only bind mount: list and extract work with --bypass-lock; check reports not checked
        self.remount_drive("d2", ro=True)
        rl_ro = self.run_bs(["list", "docs", "d2", "--short"])
        self.assertEqual(rl_ro.returncode, 0, rl_ro.stderr)
        self.assertIn("bypassed", rl_ro.stderr)
        rc_ro = self.run_bs(["check", "docs", "d2"])
        self.assertEqual(rc_ro.returncode, 1)
        self.assertIn("not checked", rc_ro.stderr)
        self.assertIn("mounted read-only", rc_ro.stderr)
        self.remount_drive("d2", ro=False)

        # In-place restore overwrites modified live file
        self.write_file(os.path.join(src, "hello.txt"), "corrupted locally\n")
        ri = self.run_bs(["extract", "docs", "-i", "-y"])
        self.assertEqual(ri.returncode, 0, ri.stderr)
        with open(os.path.join(src, "hello.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "newer on d2\n")

        # Whole-suite extract requires explicit --all
        r_bare_ex = self.run_bs(["extract"])
        self.assertEqual(r_bare_ex.returncode, 2)
        self.assertIn("--all", r_bare_ex.stderr)
        shutil.rmtree(os.path.join(self.restore, "Docs"), ignore_errors=True)
        r_all_ex = self.run_bs(["extract", "--all", "-y"])
        self.assertEqual(r_all_ex.returncode, 0, r_all_ex.stderr)
        with open(os.path.join(self.restore, "docs", "Docs", "hello.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "newer on d2\n")

        # Rescue path mode works even when ~/.borg-config is malformed
        self.write_cfg('repo_name broken "unclosed\n')
        self.assertEqual(self.run_bs(["status"]).returncode, 1)
        rescue_dir = os.path.join(self.root, "rescue")
        os.makedirs(rescue_dir, exist_ok=True)
        self._own(rescue_dir)
        rr = self.run_bs(
            ["extract", os.path.join(self.media, "d2", "docs")],
            cwd=rescue_dir,
            env_extra={"BORG_PASSPHRASE": "TestPass-99!"},
        )
        self.assertEqual(rr.returncode, 0, rr.stderr)
        with open(os.path.join(rescue_dir, "Docs", "hello.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "newer on d2\n")

    def test_cp_a_cloned_drive_triggers_clone_hint(self):
        """Real-borg cp -a clone test: expects exit 63/64 clone hint, never rm -rf."""
        self.mount_drive("d1")
        self.mount_drive("d2")
        src = self.make_src("Docs", {"a.txt": "initial\n"})
        self.write_pass("set_pass docs 'ClonePass-1!'\n")
        # Initialize ONLY on d1 first, then clone d1/docs -> d2/docs with cp -a
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            ALL_DRIVES="d1 d2"
            repo_name docs
            backup_data "{src}"
            backup_drives d1
        """)
        self.assertEqual(self.run_bs(["init", "docs"]).returncode, 0)
        self.assertEqual(self.run_bs(["docs"]).returncode, 0)

        subprocess.run(
            ["cp", "-a", os.path.join(self.media, "d1", "docs"), os.path.join(self.media, "d2", "docs")],
            check=True,
        )
        self._own(os.path.join(self.media, "d2", "docs"), recursive=True)

        # Now configure both d1 and d2 and run a second backup: d1 advances state,
        # then borg hits the cloned d2 with identical repo id and older timestamp -> exit 64!
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            ALL_DRIVES="d1 d2"
            repo_name docs
            backup_data "{src}"
            backup_drives d1 d2
        """)
        time.sleep(1.1)
        self.write_file(os.path.join(src, "a.txt"), "updated after clone\n")
        r = self.run_bs(["docs"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("one repository cloned", r.stderr)
        self.assertIn("reusing a key and nonce breaks encryption", r.stderr)
        self.assertNotIn("rm -rf", r.stderr)

    def test_check_detects_real_corruption(self):
        self._setup_two_drive_repo()
        self.assertEqual(self.run_bs([]).returncode, 0)
        self.assertEqual(self.run_bs(["check", "docs", "d1"]).returncode, 0)

        # Corrupt middle bytes of the largest real data segment on d1
        data_dir = os.path.join(self.media, "d1", "docs", "data", "0")
        segs = [os.path.join(data_dir, n) for n in os.listdir(data_dir)
                if os.path.isfile(os.path.join(data_dir, n))]
        self.assertTrue(segs)
        seg = max(segs, key=os.path.getsize)
        with open(seg, "r+b") as f:
            b = f.read()
            mid = max(0, len(b) // 2 - 8)
            f.seek(mid)
            f.write(bytes(x ^ 0xFF for x in b[mid:mid + 16]))

        rc = self.run_bs(["check", "docs", "d1"])
        self.assertEqual(rc.returncode, 1)
        self.assertIn("FAILED check", rc.stderr)
        self.assertIn(".damaged", rc.stderr)

    def test_rename_and_pass_change_end_to_end(self):
        self._setup_two_drive_repo()
        self.assertEqual(self.run_bs([]).returncode, 0)

        # Rename docs -> papers across both drives, config, and passphrase file
        rr = self.run_bs(["rename", "docs", "papers"])
        self.assertEqual(rr.returncode, 0, f"OUT:\n{rr.stdout}\nERR:\n{rr.stderr}")
        self.assertTrue(os.path.isdir(os.path.join(self.media, "d1", "papers")))
        self.assertTrue(os.path.isdir(os.path.join(self.media, "d2", "papers")))
        self.assertEqual(self.run_bs(["list", "papers", "d1"]).returncode, 0)

        # Rotate passphrase via real PTY
        rc, out = self.run_bs_pty(
            ["pass-change", "papers"],
            [("new passphrase:", "RotatedPass-2!\n"), ("confirm new passphrase:", "RotatedPass-2!\n")],
        )
        self.assertEqual(rc, 0, out)
        self.assertIn("passphrase file updated", out)
        self.assertEqual(self.run_bs(["list", "papers", "d1"]).returncode, 0)
        self.assertEqual(self.run_bs(["list", "papers", "d2"]).returncode, 0)

    def test_gpg_encrypted_passphrase_file_end_to_end(self):
        if not HAS_GPG:
            self.skipTest("gpg not installed")
        gnupg = os.path.join(self.root, "gnupg")
        os.makedirs(gnupg, mode=0o700)
        self._own(gnupg)
        self._gpg_homes.append(gnupg)
        env_gpg = self.base_env({"GNUPGHOME": gnupg})

        batch = textwrap.dedent("""\
            Key-Type: RSA
            Key-Length: 2048
            Name-Real: Borgdrive Test
            Name-Email: borg-test@example.invalid
            Expire-Date: 0
            %no-protection
            %commit
        """)
        rg = subprocess.run(
            ["gpg", "--batch", "--gen-key"],
            input=batch, env=env_gpg, capture_output=True, text=True,
            user=TEST_UID, group=TEST_GID,
        )
        if rg.returncode != 0:
            self.skipTest("could not generate ephemeral gpg test key: %s" % rg.stderr.strip())

        pass_gpg = os.path.join(self.home, ".borg-pass.gpg")
        re_enc = subprocess.run(
            ["gpg", "--batch", "--yes", "--trust-model", "always",
             "--encrypt", "-r", "borg-test@example.invalid", "-o", pass_gpg],
            input="set_pass docs 'GpgSecret-42!'\n",
            env=env_gpg, capture_output=True, text=True,
            user=TEST_UID, group=TEST_GID,
        )
        self.assertEqual(re_enc.returncode, 0, re_enc.stderr)
        os.chmod(pass_gpg, 0o600)

        self.mount_drive("d1")
        src = self.make_src("Docs", {"g.txt": "gpg test\n"})
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pass_gpg}"
            repo_name docs
            backup_data "{src}"
            backup_drives d1
        """)
        ri = self.run_bs(["init", "docs"], env_extra={"GNUPGHOME": gnupg})
        self.assertEqual(ri.returncode, 0, f"OUT:\n{ri.stdout}\nERR:\n{ri.stderr}")
        ra = self.run_bs([], env_extra={"GNUPGHOME": gnupg})
        self.assertEqual(ra.returncode, 0, f"OUT:\n{ra.stdout}\nERR:\n{ra.stderr}")
        self.assertIn("backed up and verified 1 repo (docs)", ra.stdout)

    def test_strace_passphrase_never_in_execve_argv_or_env(self):
        if not HAS_STRACE:
            self.skipTest("strace not installed")
        secret = "StraceUniqueSecret-987654321!"
        self.mount_drive("d1")
        src = self.make_src("Docs", {"s.txt": "secret test\n"})
        self.write_pass(f"set_pass docs '{secret}'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{self.pass_path}"
            repo_name docs
            backup_data "{src}"
            backup_drives d1
        """)
        self.assertEqual(self.run_bs(["init", "docs"]).returncode, 0)

        trace = os.path.join(self.home, "execve.trace")
        r = subprocess.run(
            ["strace", "-f", "-s", "4096", "-e", "trace=execve", "-v", "-o", trace]
            + _run_target_cmd("docs"),
            env=self.base_env(),
            cwd=self.home,
            capture_output=True,
            text=True,
            user=TEST_UID,
            group=TEST_GID,
        )
        self.assertEqual(r.returncode, 0, f"OUT:\n{r.stdout}\nERR:\n{r.stderr}")
        with open(trace, encoding="utf-8", errors="replace") as f:
            traced = f.read()
        self.assertNotIn(secret, traced)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.stderr.write("borgdrive-tests must run as root (for real bind mounts): sudo python3 %s\n" % __file__)
        sys.exit(2)
    RUN_TARGET = _prepare_runner_copy()
    unittest.main(argv=_UNITTEST_ARGV, verbosity=2)
