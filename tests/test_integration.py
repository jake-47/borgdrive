#!/usr/bin/python3 -IB
# SPDX-License-Identifier: AGPL-3.0-or-later

import os
import sys

sys.dont_write_bytecode = True
if (
    not sys.flags.isolated
    and sys.executable
    and sys.argv
    and sys.argv[0]
    and os.path.isfile(sys.argv[0])
):
    os.execv(sys.executable, [sys.executable, "-I", "-B", *sys.argv])

if sys.version_info < (3, 11):
    sys.stderr.write("borgdrive tests require Python 3.11 or newer\n")
    raise SystemExit(1)

import fcntl
from pathlib import Path
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BORGDRIVE = REPO_ROOT / "borgdrive"
PY_BIN = sys.executable or "/usr/bin/python3"


def _detect_real_borg_14() -> tuple[str, str]:
    cand = shutil.which("borg")
    if not cand and os.path.isfile("/usr/local/bin/borg"):
        if os.access("/usr/local/bin/borg", os.X_OK):
            cand = "/usr/local/bin/borg"
    if not cand:
        return "", "borg executable not found on PATH"
    try:
        res = subprocess.run(
            [cand, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except OSError as exc:
        return "", f"cannot execute {cand}: {exc}"
    out = (res.stdout or res.stderr or "").strip()
    match = re.search(r"\b([0-9]+)\.([0-9]+)(?:\.([0-9]+))?", out)
    if not match:
        return "", f"unparseable borg version from {cand}: {out!r}"
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
    ver_s = f"{ver[0]}.{ver[1]}.{ver[2]}"
    if ver[0] != 1 or ver[1] < 4:
        return "", f"Borg {ver_s} at {cand} is not 1.4.x"
    return cand, ver_s


class TestRealBorgIntegration(unittest.TestCase):
    borg_bin: str = ""
    borg_ver: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        strict = os.environ.get("BORGDRIVE_STRICT_TESTS", "") == "1"
        b_bin, detail = _detect_real_borg_14()
        if not b_bin:
            if strict:
                raise AssertionError(f"BORGDRIVE_STRICT_TESTS=1: {detail}")
            raise unittest.SkipTest(f"skipping real Borg 1.4.x integration: {detail}")
        cls.borg_bin = b_bin
        cls.borg_ver = detail

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="bd-int-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.docs = self.home / "Documents"
        self.docs.mkdir(mode=0o700)
        self.notes = self.home / "Notes"
        self.notes.mkdir(mode=0o700)
        self.media = self.root / "media"
        self.media.mkdir(mode=0o755)
        self.restore = self.root / "restore"
        self.mountinfo = self.root / "mountinfo"
        self.mountinfo.write_text("", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def set_mounts(self, specs: list[tuple[str, bool]]) -> dict[str, Path]:
        rows: list[str] = []
        paths: dict[str, Path] = {}
        for idx, (label, is_ro) in enumerate(specs, 1):
            mp = self.media / label
            mp.mkdir(parents=True, exist_ok=True)
            opts = "ro,relatime" if is_ro else "rw,relatime"
            rows.append(
                f"{30 + idx} 20 8:{16 + idx} / {mp} {opts} - ext4 /dev/sdx{idx} {opts}\n"
            )
            paths[label] = mp
        self.mountinfo.write_text("".join(rows), encoding="utf-8")
        return paths

    def base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "HOME": str(self.home),
            "USER": "inttester",
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "BORGDRIVE_MOUNTINFO": str(self.mountinfo),
            "BORGDRIVE_MOUNT_BASE": str(self.media),
            "LC_ALL": "C.UTF-8",
        }
        if extra:
            env.update(extra)
        return env

    def run_bd(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        timeout: float = 60.0,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), *args],
            cwd=str(cwd or self.root),
            env=self.base_env(extra_env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run_bd_pty_secret(
        self,
        args: list[str],
        secret: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        master_fd, slave_fd = pty.openpty()

        def _ctty() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), *args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(self.root),
            env=self.base_env(extra_env),
            preexec_fn=_ctty,
            close_fds=True,
        )
        os.close(slave_fd)
        buf = bytearray()
        sent = 0
        try:
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master_fd], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    txt = buf.decode("utf-8", errors="replace")
                    if sent == 0 and "passphrase for " in txt:
                        os.write(master_fd, (secret + "\n").encode("utf-8"))
                        sent = 1
                    elif sent == 1 and "confirm " in txt:
                        os.write(master_fd, (secret + "\n").encode("utf-8"))
                        sent = 2
                elif proc.poll() is not None:
                    break
            rc = proc.wait(timeout=30.0)
        finally:
            os.close(master_fd)
        return rc, buf.decode("utf-8", errors="replace")

    def test_real_borg_end_to_end_lifecycle(self) -> None:
        mps = self.set_mounts([("d1", False), ("d2", False)])
        (self.docs / "report[v1]*?.txt").write_text("alpha-v1\n", encoding="utf-8")
        (self.docs / "ignore.tmp").write_text("scratch\n", encoding="utf-8")
        (self.notes / "todo.md").write_text("ship v0.2.0\n", encoding="utf-8")
        r_sc = self.run_bd(["_selfcheck"])
        self.assertEqual(r_sc.returncode, 0, r_sc.stderr)
        self.assertIn("selfcheck ok", r_sc.stdout)
        rc_init, out_init = self.run_bd_pty_secret(
            ["init", "docs", str(self.docs), str(self.notes), "--targets", "d1,d2"],
            "correct-horse-battery-1",
        )
        self.assertEqual(rc_init, 0, out_init)
        cfg_dir = self.home / ".config" / "borgdrive"
        cfg_p = cfg_dir / "config.toml"
        pass_p = cfg_dir / "pass.toml"
        self.assertEqual(stat.S_IMODE(cfg_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(pass_p.lstat().st_mode), 0o600)
        repo_cfg_txt = (mps["d1"] / "docs" / "config").read_text(encoding="utf-8")
        self.assertIn("max_segment_size = 52428800", repo_cfg_txt)
        cfg_body = (
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}", "{self.notes}"]\n'
            'targets = ["d1", "d2"]\n'
            "keep = { last = 1 }\n"
            'exclude = ["*.tmp"]\n'
            'compression = "lz4"\n'
        )
        cfg_p.write_text(cfg_body, encoding="utf-8")
        r_bk1 = self.run_bd([])
        self.assertEqual(r_bk1.returncode, 0, r_bk1.stderr)
        t_pat = r"ok \([^,]+, \+[0-9.]+ [A-Za-z]+, repo [0-9.]+ [A-Za-z]+, [0-9hms]+\)"
        self.assertRegex(r_bk1.stdout, r"  \+ d1: " + t_pat)
        self.assertRegex(r_bk1.stdout, r"  \+ d2: " + t_pat)
        time.sleep(1.1)
        (self.docs / "report[v1]*?.txt").write_text("alpha-v2\n", encoding="utf-8")
        r_bk2 = self.run_bd([])
        self.assertEqual(r_bk2.returncode, 0, r_bk2.stderr)
        r_st = self.run_bd(["status", "--line"])
        self.assertEqual(r_st.returncode, 0)
        self.assertEqual(r_st.stdout.strip(), "ok (d1,d2)")
        r_ls = self.run_bd(["list"])
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        self.assertIn("1 archive(s)", r_ls.stdout)
        r_chk = self.run_bd(["check", "--verify-data"])
        self.assertEqual(r_chk.returncode, 0, r_chk.stderr)
        r_ex = self.run_bd(["extract", "docs"])
        self.assertEqual(r_ex.returncode, 0, r_ex.stderr)
        staged_dirs = list(self.restore.iterdir())
        self.assertEqual(len(staged_dirs), 1)
        restored_root = staged_dirs[0]
        self.assertEqual(
            (restored_root / "Documents" / "report[v1]*?.txt").read_text(encoding="utf-8"),
            "alpha-v2\n",
        )
        self.assertFalse((restored_root / "Documents" / "ignore.tmp").exists())
        shutil.rmtree(restored_root)
        r_pp = self.run_bd([
            "extract",
            "docs",
            "--path",
            "Documents/report[v1]*?.txt",
        ])
        self.assertEqual(r_pp.returncode, 0, r_pp.stderr)
        staged_pp = list(self.restore.iterdir())[0]
        self.assertTrue((staged_pp / "Documents" / "report[v1]*?.txt").is_file())
        self.assertFalse((staged_pp / "Notes").exists())
        (self.notes / "todo.md").unlink()
        r_ip = self.run_bd(["extract", "docs", "-i", "-y"])
        self.assertEqual(r_ip.returncode, 0, r_ip.stderr)
        self.assertEqual((self.notes / "todo.md").read_text(encoding="utf-8"), "ship v0.2.0\n")
        self.set_mounts([("d1", True), ("d2", False)])
        rescue_dir = self.root / "rescue"
        rescue_dir.mkdir(mode=0o700)
        r_res = self.run_bd(
            ["extract", str(mps["d1"] / "docs")],
            extra_env={
                "BORGDRIVE_CONFIG": str(self.root / "missing.toml"),
                "BORG_PASSPHRASE": "correct-horse-battery-1",
            },
            cwd=rescue_dir,
        )
        self.assertEqual(r_res.returncode, 0, r_res.stderr)
        self.assertEqual(
            (rescue_dir / "Documents" / "report[v1]*?.txt").read_text(encoding="utf-8"),
            "alpha-v2\n",
        )

    def test_real_borg_pass_change_ro_init_clone_and_plain_repo(self) -> None:
        mps = self.set_mounts([("d1", False), ("d2", False)])
        (self.docs / "f.txt").write_text("payload\n", encoding="utf-8")
        rc_i, out_i = self.run_bd_pty_secret(
            ["init", "docs", str(self.docs), "--targets", "d1,d2"],
            "initial-pass-99",
        )
        self.assertEqual(rc_i, 0, out_i)
        cfg_p = self.home / ".config" / "borgdrive" / "config.toml"
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2", "d3"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}"]\n'
            'targets = ["d1", "d2"]\n',
            encoding="utf-8",
        )
        self.assertEqual(self.run_bd([]).returncode, 0)
        rc_rot, out_rot = self.run_bd_pty_secret(["pass-change", "docs"], "rotated-pass-77")
        self.assertEqual(rc_rot, 0, out_rot)
        raw_old = subprocess.run(
            [self.borg_bin, "list", str(mps["d1"] / "docs")],
            env={**self.base_env(), "BORG_PASSPHRASE": "initial-pass-99"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(raw_old.returncode, 0)
        raw_new = subprocess.run(
            [self.borg_bin, "list", str(mps["d2"] / "docs")],
            env={**self.base_env(), "BORG_PASSPHRASE": "rotated-pass-77"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(raw_new.returncode, 0, raw_new.stderr)
        d1_cfg = mps["d1"] / "docs" / "config"
        d1_cfg.write_text(
            d1_cfg.read_text(encoding="utf-8").replace("52428800", "104857600"),
            encoding="utf-8",
        )
        self.set_mounts([("d1", True), ("d2", False)])
        r_ro_init = self.run_bd(["init"])
        self.assertEqual(r_ro_init.returncode, 0, r_ro_init.stderr)
        self.assertIn("104857600", d1_cfg.read_text(encoding="utf-8"))
        mps3 = self.set_mounts([("d1", False), ("d2", False), ("d3", False)])
        shutil.copytree(mps3["d1"] / "docs", mps3["d3"] / "docs")
        r_clone = self.run_bd([])
        self.assertEqual(r_clone.returncode, 1)
        self.assertIn("cloned Borg repository ID", r_clone.stderr)
        shutil.rmtree(mps3["d3"] / "docs")
        plain_repo = mps3["d3"] / "plainrepo"
        raw_plain = subprocess.run(
            [self.borg_bin, "init", "--encryption=none", str(plain_repo)],
            env=self.base_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(raw_plain.returncode, 0, raw_plain.stderr)
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d3"]\n'
            'passphrase_file = ""\n'
            "[repos.plainrepo]\n"
            f'paths = ["{self.docs}"]\n'
            'targets = ["d3"]\n',
            encoding="utf-8",
        )
        r_pwrite = self.run_bd(["plainrepo"])
        self.assertEqual(r_pwrite.returncode, 1)
        self.assertIn("refusing unencrypted Borg repository", r_pwrite.stderr)
        r_plist = self.run_bd(["list", "plainrepo"])
        self.assertEqual(r_plist.returncode, 0, r_plist.stderr)
        self.assertIn("encryption=none", r_plist.stderr)

    def test_real_borg_gpg_upgrade_when_gpg_available(self) -> None:
        gpg_bin = shutil.which("gpg")
        if not gpg_bin:
            if os.environ.get("BORGDRIVE_STRICT_GPG", "") == "1":
                self.fail("gpg missing under BORGDRIVE_STRICT_GPG=1")
            self.skipTest("gpg executable not installed")
        gnupg_home = self.root / "gnupg"
        gnupg_home.mkdir(mode=0o700)
        gen = subprocess.run(
            [
                gpg_bin,
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Borgdrive Test <test@example.invalid>",
                "default",
                "default",
                "never",
            ],
            env={**self.base_env(), "GNUPGHOME": str(gnupg_home)},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)
        self.set_mounts([("d1", False)])
        (self.docs / "g.txt").write_text("gpg-guarded\n", encoding="utf-8")
        rc_i, out_i = self.run_bd_pty_secret(
            ["init", "docs", str(self.docs), "--targets", "d1"],
            "gpg-vault-pass",
            extra_env={"GNUPGHOME": str(gnupg_home)},
        )
        self.assertEqual(rc_i, 0, out_i)
        r_upg = self.run_bd(
            ["init", "--gpg", "test@example.invalid"],
            extra_env={"GNUPGHOME": str(gnupg_home)},
        )
        self.assertEqual(r_upg.returncode, 0, r_upg.stderr)
        cfg_dir = self.home / ".config" / "borgdrive"
        (cfg_dir / "pass.toml").unlink()
        self.assertTrue((cfg_dir / "pass.toml.gpg").is_file())
        r_bk = self.run_bd([], extra_env={"GNUPGHOME": str(gnupg_home)})
        self.assertEqual(r_bk.returncode, 0, r_bk.stderr)

    def test_real_borg_include_only_and_inplace_fallback(self) -> None:
        mps = self.set_mounts([("d1", False), ("d2", False)])
        (self.docs / "draft.txt").write_text("plain-doc\n", encoding="utf-8")
        blob_txt = os.urandom(24576).hex() + "\n"
        (self.notes / "keep.md").write_text(blob_txt, encoding="utf-8")
        rc_init, out_init = self.run_bd_pty_secret(
            ["init", "docs", str(self.docs), str(self.notes), "--targets", "d1,d2"],
            "real-inc-pass-42",
        )
        self.assertEqual(rc_init, 0, out_init)
        cfg_p = self.home / ".config" / "borgdrive" / "config.toml"
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}", "{self.notes}"]\n'
            'targets = ["d1", "d2"]\n'
            'include_only = ["*.pdf"]\n',
            encoding="utf-8",
        )
        r_zero = self.run_bd([])
        self.assertEqual(r_zero.returncode, 1)
        self.assertIn("kept 0 files", r_zero.stderr)
        r_ls0 = self.run_bd(["list"])
        self.assertEqual(r_ls0.returncode, 0, r_ls0.stderr)
        self.assertIn("0 archives", r_ls0.stdout)
        d1_cfg = mps["d1"] / "docs" / "config"
        d1_cfg.write_text(
            d1_cfg.read_text(encoding="utf-8").replace("52428800", "4096"),
            encoding="utf-8",
        )
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}", "{self.notes}"]\n'
            'targets = ["d2"]\n'
            'include_only = ["*.md"]\n',
            encoding="utf-8",
        )
        r_d2 = self.run_bd([])
        self.assertEqual(r_d2.returncode, 0, r_d2.stderr)
        time.sleep(1.1)
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}", "{self.notes}"]\n'
            'targets = ["d1"]\n'
            'include_only = ["*.md"]\n',
            encoding="utf-8",
        )
        r_d1 = self.run_bd([])
        self.assertEqual(r_d1.returncode, 0, r_d1.stderr)
        cfg_p.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            f'restore_path = "{self.restore}"\n\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs}", "{self.notes}"]\n'
            'targets = ["d1", "d2"]\n'
            'include_only = ["*.md"]\n',
            encoding="utf-8",
        )
        r_ex = self.run_bd(["extract", "docs"])
        self.assertEqual(r_ex.returncode, 0, r_ex.stderr)
        staged = list(self.restore.iterdir())[0]
        self.assertEqual(
            (staged / "Notes" / "keep.md").read_text(encoding="utf-8"),
            blob_txt,
        )
        self.assertFalse((staged / "Documents" / "draft.txt").exists())
        seg_dir = mps["d1"] / "docs" / "data" / "0"
        seg_files = sorted(seg_dir.iterdir(), key=lambda p: int(p.name))
        data_segs = [p for p in seg_files[:-1] if p.stat().st_size > 16384]
        self.assertTrue(data_segs, "expected dedicated data segment on d1")
        data_segs[0].unlink()
        (self.notes / "keep.md").unlink()
        r_fb = self.run_bd(["extract", "docs", "-i", "-y"])
        self.assertEqual(r_fb.returncode, 1, r_fb.stderr)
        self.assertIn("primary d1::", r_fb.stderr)
        self.assertIn("restored fallback d2::", r_fb.stderr)
        self.assertIn("extracted docs (d2::", r_fb.stdout)
        self.assertEqual(
            (self.notes / "keep.md").read_text(encoding="utf-8"),
            blob_txt,
        )


if __name__ == "__main__":
    unittest.main()
