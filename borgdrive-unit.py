#!/usr/bin/python3
# borgdrive-unit
#
# Fast, zero-root stdlib unit test suite for borgdrive (Python 3.11+).
# Complements borgdrive-tests.py (the real-borg / root / bind-mount
# integration gate). Select the script under test with:
#   python3 borgdrive-unit.py --script /path/to/borgdrive.py
# or BORGDRIVE=/path/to/script; otherwise picks borgdrive.py beside this file.

import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

if sys.version_info < (3, 11):
    sys.stderr.write("borgdrive-unit needs Python 3.11 or newer\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))


def _parse_script_arg(argv):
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


_CLI_SCRIPT, _UNITTEST_ARGV = _parse_script_arg(sys.argv)
TARGET = _resolve_target(_CLI_SCRIPT)


def _target_cmd(*args):
    cmd = [sys.executable, "-I"]
    if sys.dont_write_bytecode:
        cmd.append("-B")
    for w in sys.warnoptions:
        cmd.extend(["-W", w])
    cmd.append(TARGET)
    cmd.extend(args)
    return cmd


def _expected_identity(path):
    with open(path, encoding="utf-8") as f:
        f.readline()
        return f.readline().rstrip("\n").removeprefix("#").removeprefix(" ")


def _load_fresh(home):
    """Import a fresh copy of borgdrive with isolated HOME and TARGET as argv[0]."""
    os.environ["HOME"] = home
    spec = importlib.util.spec_from_loader(
        "borgdrive_mod",
        importlib.machinery.SourceFileLoader("borgdrive_mod", TARGET),
    )
    mod = importlib.util.module_from_spec(spec)
    with mock.patch("os.execv", return_value=None), mock.patch.object(sys, "argv", [TARGET]):
        spec.loader.exec_module(mod)
    return mod


class BorgDriveCase(unittest.TestCase):
    def setUp(self):
        self._orig_env = os.environ.copy()
        self._tmp = tempfile.TemporaryDirectory(prefix="bd-unit-")
        self.td = self._tmp.name
        self.home = os.path.join(self.td, "home")
        self.media = os.path.join(self.td, "media")
        self.restore = os.path.join(self.home, "Downloads")
        os.makedirs(self.home)
        os.makedirs(self.media)
        os.makedirs(self.restore)
        for v in (
            "BORG_PASSPHRASE",
            "BORG_NEW_PASSPHRASE",
            "BORG_PASSCOMMAND",
            "BORG_PASSPHRASE_FD",
            "BORG_BASE_DIR",
            "XDG_STATE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "NO_COLOR",
        ):
            os.environ.pop(v, None)
        self.reload_bs()

    def close_lock(self):
        if getattr(self, "bs", None) is not None and getattr(self.bs.St, "lock_fd", None) is not None:
            try:
                os.close(self.bs.St.lock_fd)
            except OSError:
                pass
            self.bs.St.lock_fd = None

    def reload_bs(self):
        self.close_lock()
        self.bs = _load_fresh(self.home)
        self.bs.MOUNT_BASE = self.media
        self.bs.RESTORE_PATH = self.restore

    def tearDown(self):
        self.close_lock()
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def write_cfg(self, text, name=".borg-config", mode=0o600):
        path = os.path.join(self.home, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text).lstrip("\n"))
        os.chmod(path, mode)
        return path

    def write_pass(self, text, name=".borg-pass", mode=0o600):
        path = os.path.join(self.home, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text).lstrip("\n"))
        os.chmod(path, mode)
        return path

    def make_drive(self, label, fstype="ext4", opts="rw,relatime", source="/dev/sdb1"):
        p = os.path.join(self.media, label)
        os.makedirs(p, exist_ok=True)
        return (os.path.realpath(p), fstype, opts, source)

    def make_repo_dir(self, drive, repo, repo_id=None, max_segment_size=52428800, stub=False):
        p = os.path.join(self.media, drive, repo)
        os.makedirs(os.path.join(p, "data", "0"), exist_ok=True)
        cfg_lines = ["[repository]", "version = 1"]
        if repo_id:
            cfg_lines.append("id = " + repo_id)
        if not stub:
            cfg_lines.append("key = fakekeydata")
        if max_segment_size is not None:
            cfg_lines.append("max_segment_size = %d" % max_segment_size)
        with open(os.path.join(p, "config"), "w", encoding="utf-8") as f:
            f.write("\n".join(cfg_lines) + "\n")
        if not stub:
            with open(os.path.join(p, "data", "0", "0"), "wb") as f:
                f.write(b"seg")
        return p

    def make_fake_borg(self, version="1.4.5", log_file=None):
        fakebin = os.path.join(self.td, "fakebin")
        os.makedirs(fakebin, exist_ok=True)
        log_path = log_file or os.path.join(self.td, "borg_calls.jsonl")
        fake_borg = os.path.join(fakebin, "borg")
        with open(fake_borg, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(f"""\
                #!/usr/bin/python3
                import json, os, sys
                args = sys.argv[1:]
                if args == ["--version"]:
                    print("borg {version}")
                    sys.exit(0)
                with open({log_path!r}, "a", encoding="utf-8") as lf:
                    lf.write(json.dumps({{
                        "args": args,
                        "repo": os.environ.get("BORG_REPO"),
                        "reloc": os.environ.get("BORG_RELOCATED_REPO_ACCESS_IS_OK"),
                        "exit_codes": os.environ.get("BORG_EXIT_CODES"),
                        "passcmd": os.environ.get("BORG_PASSCOMMAND"),
                        "base_dir": os.environ.get("BORG_BASE_DIR"),
                    }}) + "\\n")
                cmd = args[0] if args else ""
                if cmd == "create":
                    print(json.dumps({{
                        "archive": {{"name": "2026-12-11T12:00:00", "stats": {{"deduplicated_size": 2048, "nfiles": 1}}}},
                        "cache": {{"stats": {{"unique_csize": 4096}}}},
                    }}))
                    sys.exit(0)
                if cmd == "list":
                    if "--json" in args:
                        print(json.dumps({{"archives": [{{"name": "2026-12-11T12:00:00", "start": "2026-12-11T12:00:00.000000"}}]}}))
                    else:
                        print("2026-12-11T12:00:00")
                    sys.exit(0)
                if cmd == "extract":
                    cwd = os.getcwd()
                    os.makedirs(os.path.join(cwd, "Docs"), exist_ok=True)
                    sys.exit(0)
                if cmd == "check":
                    sys.exit(0)
                if cmd == "prune":
                    sys.stderr.write("Pruning archive 2026-01-01T00:00:00\\n")
                    sys.exit(0)
                if cmd == "compact":
                    sys.exit(0)
                sys.exit(0)
            """))
        os.chmod(fake_borg, 0o755)
        os.environ["PATH"] = fakebin + ":" + os.environ.get("PATH", "")
        return log_path

    def capture(self, fn, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        code = None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                fn(*args, **kwargs)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        return code, out.getvalue(), err.getvalue()


class MetaAndCli(BorgDriveCase):
    def test_version_header_and_relocation_env(self):
        expected = _expected_identity(TARGET)
        self.assertEqual(self.bs._identity(), expected)
        # Kept intentionally so unattended cron survives rename / drive-label moves.
        self.assertEqual(os.environ.get("BORG_RELOCATED_REPO_ACCESS_IS_OK"), "yes")


    def test_header_lines_fit_80_columns(self):
        with open(TARGET, encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                line = line.rstrip("\n")
                if not line.startswith("#"):
                    break
                self.assertLessEqual(len(line), 80, f"header line {idx} is {len(line)} cols: {line}")
                self.assertNotIn(".bc", line)
                self.assertNotIn("TOML", line)

    def test_selfcheck_in_process_and_subprocess(self):
        code, out, err = self.capture(self.bs._selfcheck)
        self.assertIsNone(code)
        self.assertIn("selfcheck ok", out)
        self.assertEqual(err, "")

        r = subprocess.run(_target_cmd("_selfcheck"), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("selfcheck ok", r.stdout)

    def test_cli_version_help_and_usage_errors(self):
        expected = _expected_identity(TARGET)
        r_ver = subprocess.run(_target_cmd("--version"), capture_output=True, text=True)
        self.assertEqual(r_ver.returncode, 0)
        self.assertEqual(r_ver.stdout.strip(), expected)

        r_help = subprocess.run(_target_cmd("--help"), capture_output=True, text=True)
        self.assertEqual(r_help.returncode, 0)
        self.assertIn("commands", r_help.stdout)

        r_empty = subprocess.run(_target_cmd(""), capture_output=True, text=True)
        self.assertEqual(r_empty.returncode, 2)
        self.assertIn("empty repo name", r_empty.stderr)

        r_bad = subprocess.run(_target_cmd("--nope"), capture_output=True, text=True)
        self.assertEqual(r_bad.returncode, 2)
        self.assertIn("unknown option", r_bad.stderr)


class EnsureBorg(BorgDriveCase):
    def test_missing_borg_refuses_without_sudo_or_apt_on_tty_and_non_tty(self):
        for is_tty in (False, True):
            with self.subTest(is_tty=is_tty):
                called = []
                with mock.patch.object(self.bs.shutil, "which", return_value=None), \
                     mock.patch.object(self.bs.os, "access", return_value=False), \
                     mock.patch.object(self.bs, "_tty", return_value=is_tty), \
                     mock.patch.object(self.bs, "_run", side_effect=lambda *a, **k: called.append(a)):
                    code, _, err = self.capture(self.bs.ensure_borg)
                self.assertEqual(code, 1)
                self.assertEqual(called, [])
                self.assertIn("borg not found", err)
                self.assertIn("install borgbackup 1.4", err)

    def test_narrow_cron_path_finds_borg_in_usr_local_bin(self):
        os.environ["PATH"] = "/bin"

        def fake_which(cmd):
            return "/usr/local/bin/borg" if "/usr/local/bin" in os.environ.get("PATH", "") else None

        with mock.patch.object(self.bs.shutil, "which", side_effect=fake_which), \
             mock.patch.object(self.bs.os, "access", side_effect=lambda p, m: p == "/usr/local/bin/borg"), \
             mock.patch.object(
                 self.bs, "_run",
                 return_value=subprocess.CompletedProcess(["borg", "--version"], 0, "borg 1.4.5\n", ""),
             ):
            code, _, err = self.capture(self.bs.ensure_borg)
        self.assertIsNone(code, err)
        self.assertEqual(self.bs.St.borg_version, (1, 4, 5))
        self.assertTrue(os.environ["PATH"].startswith("/usr/local/bin:"))

    def test_version_bounds_and_patch_parsing(self):
        for out, expected in [
            ("borg 1.4.0\n", (1, 4, 0)),
            ("borg 1.4.1\n", (1, 4, 1)),
            ("borg 1.4.5\n", (1, 4, 5)),
            ("borg 1.4.6rc1\n", (1, 4, 6)),
            ("borg 1.4\n", (1, 4, 0)),
        ]:
            with self.subTest(version=out.strip()):
                self.bs.St.borg_version = None
                with mock.patch.object(
                    self.bs, "_run",
                    return_value=subprocess.CompletedProcess(["borg", "--version"], 0, out, ""),
                ):
                    code, _, err = self.capture(self.bs._require_borg_version)
                self.assertIsNone(code, err)
                self.assertEqual(self.bs.St.borg_version, expected)

        for bad_out, snippet in [
            ("borg 1.2.8\n", "too old"),
            ("borg 2.0.0b25\n", "too new"),
            ("", "printed nothing"),
            ("borg weird\n", "could not read a version number"),
        ]:
            with self.subTest(bad=bad_out.strip()):
                with mock.patch.object(
                    self.bs, "_run",
                    return_value=subprocess.CompletedProcess(["borg", "--version"], 0, bad_out, ""),
                ):
                    code, _, err = self.capture(self.bs._require_borg_version)
                self.assertEqual(code, 1)
                self.assertIn(snippet, err)


class ConfigAndExport(BorgDriveCase):
    def test_gnu_bc_dotfile_does_not_interfere_with_config(self):
        self.write_cfg("scale=4\n", name=".bc")
        code, _, err = self.capture(self.bs.parse_config)
        self.assertIsNone(code, err)
        self.assertEqual(err, "")

    def test_exported_variable_reaches_borg_without_spurious_warning(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("hi\n")
        custom_base = os.path.join(self.td, "custom-borg-base")
        mounts = [self.make_drive("d1")]
        self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        pf = self.write_pass("set_pass docs 'S3CR3T-exp'\n")
        self.write_cfg(f"""
            export BORG_BASE_DIR="{custom_base}"
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives d1
        """)
        log_path = self.make_fake_borg("1.4.5")
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, _, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 0, err)
        self.assertNotIn("not a setting this tool reads", err)
        with open(log_path, encoding="utf-8") as lf:
            calls = [json.loads(line) for line in lf]
        self.assertTrue(calls)
        self.assertTrue(all(c["base_dir"] == custom_base for c in calls))

    def test_export_borg_passphrase_still_refused(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            export BORG_PASSPHRASE="secret"
        """)
        code, _, err = self.capture(self.bs.parse_config)
        self.assertEqual(code, 1)
        self.assertIn("passphrases belong in the passphrase file", err)

    def test_padme_250_allows_extract_list_check_on_1_4_0_and_refuses_only_that_repo_on_archive(self):
        docs_dir = os.path.join(self.home, "Docs")
        notes_dir = os.path.join(self.home, "Notes")
        os.makedirs(docs_dir)
        os.makedirs(notes_dir)
        with open(os.path.join(docs_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("docs\n")
        with open(os.path.join(notes_dir, "b.txt"), "w", encoding="utf-8") as f:
            f.write("notes\n")

        mounts = [self.make_drive("d1")]
        self.make_repo_dir("d1", "padme", repo_id="1" * 64)
        self.make_repo_dir("d1", "plain", repo_id="2" * 64)
        pf = self.write_pass("set_pass padme 'S3CR3T-p1'\nset_pass plain 'S3CR3T-p2'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            repo_name padme
            backup_data "{docs_dir}"
            backup_drives d1
            compression obfuscate,250,auto,zstd,10
            repo_name plain
            backup_data "{notes_dir}"
            backup_drives d1
        """)
        log_path = self.make_fake_borg("1.4.0")

        # 1. extract on borg 1.4.0 must succeed
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_extract, ["padme", "-y"])
        self.assertEqual(code, 0, f"extract failed on 1.4.0:\nOUT:{out}\nERR:{err}")
        self.assertIn("restored padme", out)

        # 2. list on borg 1.4.0 must succeed
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_list, ["padme", "d1"])
        self.assertEqual(code, 0, f"list failed on 1.4.0:\nOUT:{out}\nERR:{err}")

        # 3. check on borg 1.4.0 must succeed
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_check, ["padme", "d1"])
        self.assertEqual(code, 0, f"check failed on 1.4.0:\nOUT:{out}\nERR:{err}")
        self.assertIn("padme on d1: ok", out)

        # 4. archive on borg 1.4.0 refuses only 'padme' with _note_issue, and still archives 'plain'
        self.reload_bs()
        open(log_path, "w", encoding="utf-8").close()
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 1)
        self.assertIn("needs borg 1.4.1 or newer (found 1.4.0)", err)
        self.assertIn("padme: compression 'obfuscate,250,auto,zstd,10' uses Padme obfuscation", out)
        self.assertIn("archived plain on d1", out)
        self.assertIn("1 failed (padme)", out)
        with open(log_path, encoding="utf-8") as lf:
            calls = [json.loads(line) for line in lf]
        self.assertFalse(any(c["repo"] and c["repo"].endswith("/padme") for c in calls))
        self.assertTrue(any(c["args"][0] == "create" and c["repo"].endswith("/plain") for c in calls))

        # 5. archive on borg 1.4.1 accepts 'padme' cleanly
        self.reload_bs()
        self.make_fake_borg("1.4.1", log_file=log_path)
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_archive, ["padme"])
        self.assertEqual(code, 0, f"archive on 1.4.1 failed:\nOUT:{out}\nERR:{err}")
        self.assertIn("archived padme on d1", out)


    def test_padme_250_skips_typed_passphrase_prompt_on_1_4_0(self):
        docs_dir = os.path.join(self.home, "Docs")
        notes_dir = os.path.join(self.home, "Notes")
        os.makedirs(docs_dir)
        os.makedirs(notes_dir)
        mounts = [self.make_drive("d1")]
        self.make_repo_dir("d1", "padme", repo_id="1" * 64)
        self.make_repo_dir("d1", "plain", repo_id="2" * 64)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name padme
            backup_data "{docs_dir}"
            backup_drives d1
            compression obfuscate,250,auto,zstd,10
            repo_name plain
            backup_data "{notes_dir}"
            backup_drives d1
        """)
        self.bs.St.borg_version = (1, 4, 0)
        self.bs.parse_config()

        asked_for = []
        def fake_ask_each(repos, **kw):
            asked_for.extend(repos)
            return []

        with mock.patch.object(self.bs, "_tty", return_value=True), \
             mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs, "_ask_each", side_effect=fake_ask_each):
            skipped = self.bs._archive_pass_preflight(["padme", "plain"])
        self.assertEqual(skipped, [])
        self.assertEqual(asked_for, ["plain"])

    def test_config_rejects_shell_code_orphan_directives_and_bad_restore_to(self):
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nX=$(id)\n')
        code, _, err = self.capture(self.bs.parse_config)
        self.assertEqual(code, 1)
        self.assertIn("shell code", err)

        self.reload_bs()
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name first
            backup_drives d1
            # repo_name second
            backup_data ~/Docs
        """)
        code, _, err = self.capture(self.bs.parse_config)
        self.assertEqual(code, 1)
        self.assertIn("below a commented-out repo_name", err)

        self.reload_bs()
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Documents/notes
            backup_drives d1
            restore_to ~/Documents/notes ~/Documents
        """)
        code, _, _ = self.capture(self.bs.parse_config)
        self.assertIsNone(code)
        code, _, err = self.capture(self.bs._require_repos_valid)
        self.assertEqual(code, 1)
        self.assertIn("on top of the live folder", err)

    def test_spaces_and_accents_in_backup_data_basename(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data "~/My Notes" "~/Música"
            backup_drives d1
        """)
        code, _, err = self.capture(self.bs.parse_config)
        self.assertIsNone(code, err)
        self.assertEqual(self.bs.REPOS["docs"].src, [f"{self.home}/My Notes", f"{self.home}/Música"])


class ReplayAndFailureHints(BorgDriveCase):
    def test_exit_63_64_detects_mounted_cloned_duplicate_repo_id(self):
        same_id = "a" * 64
        mounts = [self.make_drive("d1"), self.make_drive("d2")]
        d1_repo = self.make_repo_dir("d1", "docs", repo_id=same_id)
        self.make_repo_dir("d2", "docs", repo_id=same_id)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        self.bs.parse_config()

        for rc in (63, 64):
            with self.subTest(rc=rc):
                with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
                    _, _, err = self.capture(self.bs._borg_failure_hint, rc, "docs", d1_repo, "d1")
                self.assertIn("one repository cloned", err)
                self.assertIn("reusing a key and nonce breaks encryption", err)
                self.assertIn("init docs", err)
                self.assertNotIn("rm -rf", err)

    def test_exit_63_with_unmounted_sibling_leads_with_clone_and_suggests_mounting(self):
        mounts = [self.make_drive("d2")]  # d1 is unplugged
        d2_repo = self.make_repo_dir("d2", "docs", repo_id="a" * 64)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        self.bs.parse_config()

        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            _, _, err = self.capture(self.bs._borg_failure_hint, 63, "docs", d2_repo, "d2")
        self.assertIn("usually means d2 was cloned", err)
        self.assertIn("mount that one too and re-run to tell which", err)
        self.assertIn("d1", err)
        self.assertIn("do not delete borg's security directory", err)
        self.assertNotIn("possible rollback", err)
        self.assertNotIn("rm -rf", err)

    def test_exit_64_with_unmounted_sibling_notes_clone_before_rollback_warning(self):
        mounts = [self.make_drive("d2")]  # d1 is unplugged
        d2_repo = self.make_repo_dir("d2", "docs", repo_id="a" * 64)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        self.bs.parse_config()

        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            _, _, err = self.capture(self.bs._borg_failure_hint, 64, "docs", d2_repo, "d2")
        mount_pos = err.find("mount that one too and re-run to tell which")
        rollback_pos = err.find("possible rollback or tampered repository")
        self.assertGreaterEqual(mount_pos, 0)
        self.assertGreater(rollback_pos, mount_pos)
        self.assertIn("do not delete borg's security directory", err)
        self.assertNotIn("rm -rf", err)

    def test_exit_64_all_mounted_distinct_ids_warns_rollback_only(self):
        mounts = [self.make_drive("d1"), self.make_drive("d2")]
        d1_repo = self.make_repo_dir("d1", "docs", repo_id="a" * 64)
        self.make_repo_dir("d2", "docs", repo_id="b" * 64)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        self.bs.parse_config()

        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            _, _, err = self.capture(self.bs._borg_failure_hint, 64, "docs", d1_repo, "d1")
        self.assertIn("possible rollback or tampered repository", err)
        self.assertIn("do not delete borg's security directory", err)
        self.assertNotIn("mount that one too", err)
        self.assertNotIn("rm -rf", err)


class OutputBrokenPipe(BorgDriveCase):
    def test_broken_pipe_does_not_leak_file_descriptors(self):
        rfd, wfd = os.pipe()
        os.close(rfd)
        stream = os.fdopen(wfd, "w")
        try:
            fds_before = set(os.listdir("/proc/self/fd"))
            self.bs._out(stream, "hello\n")
            fds_after = set(os.listdir("/proc/self/fd"))
            self.assertEqual(fds_before, fds_after)
        finally:
            stream.close()

    def test_borg_collect_closes_pipes_without_fd_leak_or_resource_warning(self):
        import gc, warnings
        self.make_fake_borg("1.4.5")
        fds_before = set(os.listdir("/proc/self/fd"))
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            rc, out, err = self.bs._borg(["--version"], out=True, err=True)
            gc.collect()
        fds_after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(rc, 0)
        self.assertIn("borg 1.4.5", out)
        self.assertEqual(err, "")
        self.assertEqual(fds_before, fds_after)


class PassphraseParsingAndIsolation(BorgDriveCase):
    def test_pass_parse_isolation_and_edits(self):
        pf = self.write_pass("""
            # comment kept
            set_pass docs 'my s3cr3t'  # keep comment
            set_pass broken 'S3CR3T-unclosed
            set_pass dup 'S3CR3T-dup-alpha'
            set_pass dup 'S3CR3T-dup-beta'
            set_pass empty ''
        """)
        self.bs.PASSPHRASE_PATH = pf
        self.assertEqual(self.bs._pass_source_kind(), "plain")
        passes, bad, _, _ = self.bs._pass_parse(self.bs._pass_cleartext())
        self.assertEqual(passes, {"docs": "my s3cr3t"})
        self.assertIn("broken", bad)
        self.assertIn("dup", bad)
        self.assertIn("empty", bad)
        # Error messages must never echo secret values:
        for why in bad.values():
            self.assertNotIn("S3CR3T-unclosed", why)
            self.assertNotIn("S3CR3T-dup-alpha", why)
            self.assertNotIn("S3CR3T-dup-beta", why)

        edited = self.bs._pass_edit_value("docs", "new'pass")
        self.assertIn("set_pass docs 'new'\\''pass'  # keep comment", edited)
        relabelled = self.bs._pass_edit_label("docs", "papers")
        self.assertIn("set_pass papers 'my s3cr3t'  # keep comment", relabelled)

    def test_hidden_children_emit_pass_and_pass_names_via_subprocess(self):
        pf = self.write_pass("set_pass docs 'top$secret'\nset_pass photos 'pic-pass'\n")
        env = os.environ.copy()
        env["HOME"] = self.home
        r_names = subprocess.run(
            _target_cmd("_pass-names", pf, "docs", "missing"),
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(r_names.returncode, 0, r_names.stderr)
        self.assertEqual(r_names.stdout.strip(), "+docs")
        self.assertNotIn("top$secret", r_names.stdout)
        self.assertNotIn("pic-pass", r_names.stdout)

        r_emit = subprocess.run(
            _target_cmd("_emit-pass", pf, "docs"),
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(r_emit.returncode, 0, r_emit.stderr)
        self.assertEqual(r_emit.stdout, "top$secret")


class ArchiveAndFilters(BorgDriveCase):
    def test_patterns_order_and_bracket_escaping(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name work
            backup_data "~/My [Work]/proj"
            backup_drives d1
            exclude '**/node_modules/**'
            include_only_in "~/My [Work]/proj" 'src/**'
        """)
        self.bs.parse_config()
        all_p, allow_p = self.bs._patterns(self.bs.REPOS["work"])
        self.assertIn("?Work?", all_p[1])
        self.assertTrue(all_p[1].startswith("- sh:"))
        self.assertTrue(allow_p[1].startswith("+ sh:"))
        self.assertTrue(allow_p[-1].startswith("- sh:"))

    def test_end_to_end_archive_with_fake_borg(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "hello.txt"), "w", encoding="utf-8") as f:
            f.write("hello world\n")

        mounts = [self.make_drive("d1"), self.make_drive("d2")]
        self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        self.make_repo_dir("d2", "docs", repo_id="2" * 64)
        pf = self.write_pass("set_pass docs 'secret123'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives d1 d2
            keep daily=7
        """)
        log_file = self.make_fake_borg("1.4.5")

        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_archive, [])

        self.assertEqual(code, 0, f"OUT:\n{out}\nERR:\n{err}")
        self.assertIn("archived docs on d1 (+2KB, repo 4.1KB, 1 pruned)", out)
        self.assertIn("archived docs on d2 (+2KB, repo 4.1KB, 1 pruned)", out)
        self.assertIn("backed up and verified 1 repo (docs), +2KB", out)

        with open(log_file, encoding="utf-8") as lf:
            calls = [json.loads(line) for line in lf]
        cmds = [c["args"][0] for c in calls]
        self.assertEqual(cmds, ["create", "check", "prune", "compact", "create", "check", "prune", "compact"])
        self.assertTrue(all(c["reloc"] == "yes" for c in calls))
        self.assertTrue(all(c["exit_codes"] == "modern" for c in calls))
        self.assertIn("--glob-archives", calls[1]["args"])
        self.assertIn("2026-12-11T12:00:00", calls[1]["args"])

    def test_filter_bites_refuses_inert_and_empty_allowlist(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives d1
            include_only '*.md'
        """)
        self.bs.parse_config()
        _, aopts = self.bs._patterns(self.bs.REPOS["docs"])

        inert_json = '{"type": "file_status", "status": "-", "path": "a.txt"}\n'
        res = []
        with mock.patch.object(self.bs, "_borg", return_value=(0, "", inert_json)):
            self.capture(lambda: res.append(self.bs._assert_filter_bites(self.bs.REPOS["docs"], aopts, "/tmp/repo")))
        ok, why, _ = res.pop()
        self.assertFalse(ok)
        self.assertIn("dropped nothing", why)

        empty_json = '{"type": "file_status", "status": "x", "path": "a.txt"}\n'
        with mock.patch.object(self.bs, "_borg", return_value=(0, "", empty_json)):
            self.capture(lambda: res.append(self.bs._assert_filter_bites(self.bs.REPOS["docs"], aopts, "/tmp/repo")))
        ok, why, _ = res.pop()
        self.assertFalse(ok)
        self.assertIn("kept nothing", why)

        good_json = (
            '{"type": "file_status", "status": "-", "path": "a.md"}\n'
            '{"type": "file_status", "status": "x", "path": "b.txt"}\n'
            '{"type": "file_status", "status": "x", "path": "c.txt"}\n'
        )
        with mock.patch.object(self.bs, "_borg", return_value=(0, "", good_json)):
            ok, why, empty = self.bs._assert_filter_bites(self.bs.REPOS["docs"], aopts, "/tmp/repo")
        self.assertTrue(ok, why)
        self.assertEqual(empty, [])

    def test_cron_fatal_exit_writes_stdout_notice(self):
        self.write_cfg('MOUNT_BASE="/media//bad"\n')
        with mock.patch.object(self.bs, "_tty", return_value=False), \
             mock.patch.object(self.bs, "ensure_borg", return_value=None):
            code, out, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 1)
        self.assertIn("failed before it could report", out)
        self.assertIn("MOUNT_BASE", err)


class ExtractCheckRenameClaim(BorgDriveCase):
    def test_extract_plan_ranks_by_newest_start_timestamp(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        self.bs.parse_config()
        fake_res = {
            "d1": ("2026-12-10T10:00:00", "2026-12-10T10:00:00.000000"),
            "d2": ("2026-12-11T10:00:00", "2026-12-11T10:00:00.000000"),
        }
        with mock.patch.object(
            self.bs, "_archive_on_drive",
            side_effect=lambda repo, d, spec, tail="": fake_res[d],
        ):
            plan = self.bs._extract_plan("docs", "", ["d1", "d2"])
        self.assertEqual(plan, [("2026-12-11T10:00:00", "d2"), ("2026-12-10T10:00:00", "d1")])

    def test_rename_rolls_back_first_drive_on_second_drive_failure(self):
        mounts = [self.make_drive("d1"), self.make_drive("d2")]
        d1_old = self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        d2_old = self.make_repo_dir("d2", "docs", repo_id="2" * 64)
        cfg_path = self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        with open(cfg_path, encoding="utf-8") as _f:
            cfg_before = _f.read()

        real_rename = os.rename
        def flaky_rename(src, dst):
            if src == d2_old:
                raise OSError(13, "Permission denied")
            return real_rename(src, dst)

        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs.os, "rename", side_effect=flaky_rename):
            code, _, err = self.capture(self.bs.cmd_rename, ["docs", "papers"])
        self.assertEqual(code, 1)
        self.assertIn("renamed back on: d1", err)
        self.assertTrue(os.path.isdir(d1_old))
        self.assertTrue(os.path.isdir(d2_old))
        with open(cfg_path, encoding="utf-8") as _f:
            self.assertEqual(_f.read(), cfg_before)

    def test_claim_refuses_non_mountpoint_ro_and_vfat(self):
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/sudo"):
            _, _, err = self.capture(lambda: self.assertEqual(self.bs._claim_drive("d1"), "refused"))
            self.assertIn("not mounted", err)

        ro_mount = [self.make_drive("d1", opts="ro,relatime")]
        with mock.patch.object(self.bs, "_mountinfo", return_value=ro_mount), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/sudo"):
            _, _, err = self.capture(lambda: self.assertEqual(self.bs._claim_drive("d1"), "refused"))
            self.assertIn("mounted read-only", err)

        vfat_mount = [self.make_drive("d1", fstype="vfat", opts="rw")]
        with mock.patch.object(self.bs, "_mountinfo", return_value=vfat_mount), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/sudo"):
            _, _, err = self.capture(lambda: self.assertEqual(self.bs._claim_drive("d1"), "refused"))
            self.assertIn("stores no ownership", err)

    def test_path_mode_extract_bypasses_broken_config(self):
        self.write_cfg('repo_name broken "unclosed\n')
        repo_dir = os.path.join(self.td, "rescue_repo")
        os.makedirs(os.path.join(repo_dir, "data"), exist_ok=True)
        with open(os.path.join(repo_dir, "config"), "w", encoding="utf-8") as f:
            f.write("[repository]\nversion = 1\n")
        work_dir = os.path.join(self.td, "empty_dest")
        os.makedirs(work_dir)
        os.environ["BORG_PASSPHRASE"] = "testpass"

        with mock.patch.object(self.bs, "ensure_borg", return_value=None), \
             mock.patch.object(self.bs, "_cwd", return_value=work_dir), \
             mock.patch.object(self.bs, "_resolve_archive", return_value=("2026-12-11T12:00:00", "", "", 0)), \
             mock.patch.object(self.bs, "_borg_extract", return_value=(0, "")):
            code, out, err = self.capture(self.bs.cmd_extract, [repo_dir])
        self.assertEqual(code, 0, err)
        self.assertIn("restored ", out)
        self.assertNotIn("unbalanced quote", err)

    def test_extract_requires_all_flag_for_whole_suite_restore(self):
        self.make_fake_borg("1.4.5")
        for bad_args, snippet in [
            ([], "--all"),
            (["-i"], "--all"),
            (["-1"], "repo name first"),
            (["-2", "docs"], "name the repo first"),
            (["--all", "docs"], "cannot combine --all"),
            (["--all", "--path", "Docs"], "--all restores whole repos"),
            (["--all", "-1"], "drop it"),
        ]:
            with self.subTest(args=bad_args):
                self.reload_bs()
                code, _, err = self.capture(self.bs.cmd_extract, bad_args)
                self.assertEqual(code, 2, f"expected 2 for {bad_args}, got {code}: {err}")
                self.assertIn(snippet, err)

        # Whole-suite restore with explicit --all -y restores every configured repo
        self.reload_bs()
        self.make_fake_borg("1.4.5")
        mounts = [self.make_drive("d1")]
        self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        self.make_repo_dir("d1", "notes", repo_id="2" * 64)
        pf = self.write_pass("set_pass docs 'S3CR3T-1'\nset_pass notes 'S3CR3T-2'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            RESTORE_PATH="{self.restore}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1
            repo_name notes
            backup_data ~/Docs
            backup_drives d1
        """)
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, out, err = self.capture(self.bs.cmd_extract, ["--all", "-y"])
        self.assertEqual(code, 0, f"OUT:\n{out}\nERR:\n{err}")
        self.assertIn("restored under", out)
        self.assertTrue(os.path.isdir(os.path.join(self.restore, "docs", "Docs")))
        self.assertTrue(os.path.isdir(os.path.join(self.restore, "notes", "Docs")))

    def test_check_distinguishes_ok_not_checked_and_failed(self):
        mounts = [self.make_drive("d1")]
        d1_repo = self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1
        """)
        self.bs.parse_config()

        for borg_rc, expected_stream, expected_text in [
            (0, "out", "docs on d1: ok"),
            (52, "err", "docs on d1: not checked"),
            (70, "err", "docs on d1: not checked"),
            (1, "err", "docs on d1: FAILED check"),
        ]:
            with self.subTest(borg_rc=borg_rc):
                with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
                     mock.patch.object(self.bs, "_borg", return_value=(borg_rc, "", "")):
                    _, out, err = self.capture(self.bs._check_copy, "docs", "d1", d1_repo, {})
                haystack = out if expected_stream == "out" else err
                self.assertIn(expected_text, haystack)



class EditCommand(BorgDriveCase):
    def make_fake_editor(self, script_body):
        ed_dir = os.path.join(self.td, "edbin")
        os.makedirs(ed_dir, exist_ok=True)
        ed = os.path.join(ed_dir, "fake-ed")
        with open(ed, "w", encoding="utf-8") as f:
            f.write("#!/usr/bin/python3\n" + textwrap.dedent(script_body))
        os.chmod(ed, 0o755)
        os.environ["PATH"] = ed_dir + ":" + os.environ.get("PATH", "")
        os.environ["EDITOR"] = "fake-ed"
        os.environ.pop("VISUAL", None)
        return ed

    def _leftover_drafts(self):
        return [n for n in os.listdir(self.home) if ".edit." in n]

    def test_edit_is_reserved_repo_name_and_validates_args_and_tty(self):
        # Reserved repo name
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name edit\nbackup_drives d1\n')
        code, _, err = self.capture(self.bs.parse_config)
        self.assertEqual(code, 1)
        self.assertIn("reserved for the 'edit' command", err)

        # Extra args -> exit 2
        self.reload_bs()
        code, _, err = self.capture(self.bs.cmd_edit, ["extra"])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

        # Non-TTY -> exit 1
        with mock.patch.object(self.bs, "_tty", return_value=False):
            code, _, err = self.capture(self.bs.cmd_edit, [])
        self.assertEqual(code, 1)
        self.assertIn("needs a terminal", err)

    def test_edit_no_changes_and_valid_save_on_broken_config(self):
        # 1. Existing valid config, editor makes no changes
        cfg = self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n')
        self.make_fake_editor("import sys\nsys.exit(0)\n")
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("no changes; nothing written", out)
        self.assertEqual(self._leftover_drafts(), [])

        # 2. Existing BROKEN config -> edit opens it, fixes it, saves atomically (mode 600)
        self.reload_bs()
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_data "unclosed\n')
        fixed = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_data ~/Docs\nbackup_drives d1\n'
        self.make_fake_editor(f"""
            import sys
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({fixed!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("saved ", out)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), fixed)
        self.assertEqual(os.stat(cfg).st_mode & 0o777, 0o600)
        self.assertEqual(self._leftover_drafts(), [])

    def test_edit_invalid_reopen_then_fix_and_discard(self):
        cfg = self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n')
        with open(cfg, encoding="utf-8") as _f:
            orig = _f.read()
        counter_file = os.path.join(self.td, "ed_count")

        # Pass 1 writes invalid config (missing backup_drives on new repo); pass 2 fixes it
        bad = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\nrepo_name photos\n'
        good = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\nrepo_name photos\nbackup_drives d1\n'
        self.make_fake_editor(f"""
            import os, sys
            c = 1
            if os.path.exists({counter_file!r}):
                with open({counter_file!r}, encoding="utf-8") as cf:
                    c = int(cf.read()) + 1
            with open({counter_file!r}, "w", encoding="utf-8") as cf:
                cf.write(str(c))
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({bad!r} if c == 1 else {good!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True), \
             mock.patch.object(self.bs, "_ask", side_effect=["e"]):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("has no backup_drives line", err)
        self.assertIn("saved ", out)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), good)
        self.assertEqual(self._leftover_drafts(), [])

        # Discard path: leaves original untouched and cleans up draft
        self.reload_bs()
        self.write_cfg(orig)
        self.make_fake_editor(f"""
            import sys
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({bad!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True), \
             mock.patch.object(self.bs, "_ask", side_effect=["d"]):
            code, _, err = self.capture(self.bs.cmd_edit, [])
        self.assertEqual(code, 1)
        self.assertIn("discarded;", err)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), orig)
        self.assertEqual(self._leftover_drafts(), [])

    def test_edit_warning_prompts_and_allows_save_or_reedit(self):
        cfg = self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n')
        warn_cfg = f'MOUNT_BASE="{self.media}"\nALL_DRIVE="d1"\nrepo_name docs\nbackup_drives d1\n'
        self.make_fake_editor(f"""
            import sys
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({warn_cfg!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True), \
             mock.patch.object(self.bs, "_ask", side_effect=["s"]):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("ALL_DRIVE is not a setting", err)
        self.assertIn("saved ", out)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), warn_cfg)

    def test_edit_nonzero_editor_exit_and_concurrent_change_conflict(self):
        cfg = self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n')
        with open(cfg, encoding="utf-8") as _f:
            orig = _f.read()

        # Non-zero editor exit (:cq) aborts without touching config
        self.make_fake_editor("import sys\nsys.exit(1)\n")
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, _, err = self.capture(self.bs.cmd_edit, [])
        self.assertEqual(code, 1)
        self.assertIn("editor exited 1", err)
        self.assertEqual(self._leftover_drafts(), [])

        # Concurrent modification while editor is open: refuses overwrite and preserves draft
        self.reload_bs()
        new_draft = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1 d2\n'
        concurrent = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n# added by init\n'
        self.make_fake_editor(f"""
            import sys
            with open({cfg!r}, "w", encoding="utf-8") as cf:
                cf.write({concurrent!r})
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({new_draft!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, _, err = self.capture(self.bs.cmd_edit, [])
        self.assertEqual(code, 1)
        self.assertIn("changed while the editor was open", err)
        self.assertIn("your edited draft was kept at", err)
        # Concurrent write is untouched, and draft is kept mode 600
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), concurrent)
        drafts = self._leftover_drafts()
        self.assertEqual(len(drafts), 1)
        draft_path = os.path.join(self.home, drafts[0])
        self.assertEqual(os.stat(draft_path).st_mode & 0o777, 0o600)
        with open(draft_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), new_draft)

    def test_edit_creates_new_config_from_starter_and_visual_with_args(self):
        cfg = os.path.join(self.home, ".borg-config")
        self.assertFalse(os.path.exists(cfg))
        created = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n'
        ed = self.make_fake_editor(f"""
            import sys
            assert sys.argv[1] == "--wait"
            with open(sys.argv[2], encoding="utf-8") as rf:
                content = rf.read()
            assert "# borgdrive config" in content
            with open(sys.argv[2], "w", encoding="utf-8") as f:
                f.write({created!r})
        """)
        os.environ["VISUAL"] = f"{ed} --wait"
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("saved ", out)
        self.assertTrue(os.path.isfile(cfg))
        self.assertEqual(os.stat(cfg).st_mode & 0o777, 0o600)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), created)

    def test_edit_saves_when_mount_base_does_not_exist_yet(self):
        cfg = os.path.join(self.home, ".borg-config")
        missing_base = os.path.join(self.td, "future-media-dir")
        self.assertFalse(os.path.exists(missing_base))
        draft = f'MOUNT_BASE="{missing_base}"\nrepo_name docs\nbackup_data ~/Docs\nbackup_drives d1\n'
        self.make_fake_editor(f"""
            import sys
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({draft!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True):
            code, out, err = self.capture(self.bs.cmd_edit, [])
        self.assertIsNone(code, err)
        self.assertIn("saved ", out)
        with open(cfg, encoding="utf-8") as f:
            self.assertEqual(f.read(), draft)

        # Invalid MOUNT_BASE syntax (// or empty) is STILL refused by edit validation
        self.reload_bs()
        bad_draft = 'MOUNT_BASE="/media//bad"\nrepo_name docs\nbackup_drives d1\n'
        self.make_fake_editor(f"""
            import sys
            with open(sys.argv[1], "w", encoding="utf-8") as f:
                f.write({bad_draft!r})
        """)
        with mock.patch.object(self.bs, "_tty", return_value=True), \
             mock.patch.object(self.bs, "_ask", side_effect=["d"]):
            code, _, err = self.capture(self.bs.cmd_edit, [])
        self.assertEqual(code, 1)
        self.assertIn("MOUNT_BASE", err)


class SummaryHistoryAndStatus(BorgDriveCase):
    def test_archive_prints_vertical_summary_and_records_history_for_5_drives(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("data\n")

        # 5 configured drives: d1, d2, d4 mounted; d3, d5 unmounted
        mounts = [self.make_drive("d1"), self.make_drive("d2"), self.make_drive("d4")]
        for d in ("d1", "d2", "d4"):
            self.make_repo_dir(d, "docs", repo_id=d[-1] * 64)
        pf = self.write_pass("set_pass docs 'S3CR3T-5d'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            ALL_DRIVES="d1 d2 d3 d4 d5"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives all
            keep daily=7
            repo_name oldbox
            backup_data "{src_dir}"
            backup_drives d1
            archive no
        """)
        self.make_fake_borg("1.4.5")
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs, "_tty", return_value=False):
            code, out, err = self.capture(self.bs.cmd_archive, [])
        # Partial because d3 and d5 are unmounted -> exit 1, but has_real_error=False
        self.assertEqual(code, 1, err)
        self.assertIn("\nsummary\n", out)
        self.assertIn("  docs (+2KB,", out)
        self.assertIn("d1    ok (4.1KB, 1 pruned)", out)
        self.assertIn("d3    - unmounted", out)
        self.assertIn("d5    - unmounted", out)
        self.assertIn("oldbox", out)
        self.assertNotIn("\x1b[", out)  # non-TTY -> zero ANSI escapes

        hist_path = self.bs._history_path()
        self.assertTrue(os.path.isfile(hist_path))
        self.assertEqual(os.stat(hist_path).st_mode & 0o777, 0o600)
        rows = self.bs._read_history()
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["has_real_error"])
        self.assertTrue(rows[0]["repos"]["docs"]["drives"]["d1"]["verified"])
        self.assertFalse(rows[0]["repos"]["docs"]["drives"]["d3"]["verified"])

    def test_status_is_offline_and_highlights_stalest_repo_and_corrupt_history_lines(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1 d2 d3"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
            repo_name photos
            backup_data ~/Photos
            backup_drives d1 d3
            repo_name archived
            backup_data ~/Old
            backup_drives d1
            archive no
        """)
        now = int(self.bs.time.time())
        hist_path = self.bs._history_path()
        os.makedirs(os.path.dirname(hist_path), exist_ok=True)
        # docs backed up 2h ago on d1; photos backed up 19d ago on d3; plus a corrupt line
        with open(hist_path, "w", encoding="utf-8") as f:
            f.write("{corrupt json line\n")
            f.write(json.dumps({
                "ts": now - 19 * 86400, "rc": 0, "has_real_error": False, "dur": 12, "added": 100,
                "repos": {"photos": {"status": "ok", "drives": {"d3": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")
            f.write(json.dumps({
                "ts": now - 7200, "rc": 0, "has_real_error": False, "dur": 5, "added": 50,
                "repos": {"docs": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")

        mounts = [self.make_drive("d1")]
        # Verify status never calls borg or ensure_borg
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs, "ensure_borg", side_effect=AssertionError("status must not call borg")), \
             mock.patch.object(self.bs, "_borg", side_effect=AssertionError("status must not call borg")):
            code, out, err = self.capture(self.bs.cmd_status, [])
        self.assertIsNone(code, err)
        self.assertIn("offline status", out)
        self.assertIn("docs", out)
        self.assertIn("photos", out)
        self.assertIn("[overdue]", out)
        self.assertIn("archived", out)
        self.assertIn("d3", out)
        self.assertIn("plug in next", out)

        info = self.bs._compute_freshness(self.bs._read_history(), now=now)
        self.assertEqual(info["stalest_repo"], "photos")
        self.assertEqual(now - info["stalest_ts"], 19 * 86400)


class EjectCommand(BorgDriveCase):
    def test_eject_strictly_scoped_to_configured_block_drives_and_refuses_while_locked(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1 d2"
            repo_name docs
            backup_data ~/Docs
            backup_drives d1 d2
        """)
        # Unconfigured drive refused
        code, _, err = self.capture(self.bs.cmd_eject, ["other_usb"])
        self.assertEqual(code, 1)
        self.assertIn("not a configured backup drive", err)

        # 1. Ext4 subdirectory bind mount (root != "/") refused as bind mount; udisksctl never called!
        self.reload_bs()
        dev_bind = [(os.path.realpath(os.path.join(self.media, "d1")), "ext4", "rw", "/dev/nvme0n1p2", "/tmp/fake_d1")]
        os.makedirs(os.path.join(self.media, "d1"), exist_ok=True)
        with mock.patch.object(self.bs, "_mountinfo", return_value=dev_bind), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
             mock.patch.object(self.bs, "_run", side_effect=AssertionError("must not call udisksctl on bind mount")):
            code, _, err = self.capture(self.bs.cmd_eject, ["d1"])
        self.assertEqual(code, 1)
        self.assertIn("is a bind mount (/tmp/fake_d1)", err)

        # 2. Btrfs subdirectory bind mount (root="/@/sub" != subvol="/@", unique source) refused as bind mount!
        self.reload_bs()
        btrfs_bind = [(os.path.realpath(os.path.join(self.media, "d1")), "btrfs",
                       "rw,relatime,subvolid=256,subvol=/@", "/dev/sdc1", "/@/sub")]
        with mock.patch.object(self.bs, "_mountinfo", return_value=btrfs_bind), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
             mock.patch.object(self.bs, "_run", side_effect=AssertionError("must not call udisksctl on btrfs bind")):
            code, _, err = self.capture(self.bs.cmd_eject, ["d1"])
        self.assertEqual(code, 1)
        self.assertIn("is a bind mount (/@/sub)", err)

        # 3. Shared-source mounts (ext4 "/" or two btrfs subvolumes) refused naming the other mountpoint!
        for fstype, other_mnt, opts, mroot in (
            ("ext4", "/", "rw", "/"),
            ("btrfs", os.path.realpath(os.path.join(self.media, "d2")), "rw,subvolid=256,subvol=/@", "/@"),
        ):
            self.reload_bs()
            shared = [
                (other_mnt, fstype, "rw,subvolid=257,subvol=/@home" if fstype == "btrfs" else "rw",
                 "/dev/sdc1", "/@home" if fstype == "btrfs" else "/"),
                (os.path.realpath(os.path.join(self.media, "d1")), fstype, opts, "/dev/sdc1", mroot),
            ]
            with mock.patch.object(self.bs, "_mountinfo", return_value=shared), \
                 mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
                 mock.patch.object(self.bs, "_run", side_effect=AssertionError("must not call udisksctl on shared source")):
                code, _, err = self.capture(self.bs.cmd_eject, ["d1"])
            self.assertEqual(code, 1)
            self.assertIn("is also mounted at %s; unmount those first" % other_mnt, err)
            self.assertNotIn("bind mount", err)

        # 4. Standalone btrfs subvolume USB mount (root="/@" == subvol="/@", unique /dev/sdc1) is ALLOWED and holds lock
        self.reload_bs()
        btrfs_usb = [(os.path.realpath(os.path.join(self.media, "d1")), "btrfs",
                      "rw,relatime,subvolid=256,subvol=/@", "/dev/sdc1", "/@")]
        btrfs_calls = []
        def fake_btrfs_run(argv, **kw):
            btrfs_calls.append((argv, self.bs.St.lock_fd is not None))
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch.object(self.bs, "_mountinfo", return_value=btrfs_usb), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
             mock.patch.object(self.bs, "_run", side_effect=fake_btrfs_run), \
             mock.patch.object(self.bs.os, "sync", return_value=None):
            code, out, err = self.capture(self.bs.cmd_eject, ["d1"])
        self.assertEqual(code, 0, err)
        self.assertIn("ejected d1 (/dev/sdc1)", out)
        self.assertEqual(btrfs_calls, [
            (["udisksctl", "unmount", "-b", "/dev/sdc1"], True),
            (["udisksctl", "power-off", "-b", "/dev/sdc1"], True),
        ])
        self.assertIsNone(self.bs.St.lock_fd)

        # Non-/dev/ mount refused; udisksctl never called!
        self.reload_bs()
        bind_mount = [self.make_drive("d1", source="/home/user/dir")]
        with mock.patch.object(self.bs, "_mountinfo", return_value=bind_mount), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
             mock.patch.object(self.bs, "_run", side_effect=AssertionError("must not call udisksctl on non-/dev/ mount")):
            code, _, err = self.capture(self.bs.cmd_eject, ["d1"])
        self.assertEqual(code, 1)
        self.assertIn("not a /dev/ block device", err)

        # Real flock held by another fd -> cmd_eject refuses without running udisksctl
        self.reload_bs()
        lock_path = os.path.join(self.home, ".borg-config.lock")
        held_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(self.bs, "_mountinfo", return_value=[self.make_drive("d1", source="/dev/sdb1")]), \
                 mock.patch.object(self.bs, "_eject_drive", side_effect=AssertionError("must not eject while locked")):
                code, _, err = self.capture(self.bs.cmd_eject, ["d1"])
            self.assertEqual(code, 1)
            self.assertIn("another backup operation is in progress", err)
        finally:
            os.close(held_fd)

        # Uncontested cmd_eject acquires lock during udisksctl and releases after
        self.reload_bs()
        lock_during_udisks = []
        def fake_eject_run(argv, **kw):
            if argv and argv[0] == "udisksctl":
                lock_during_udisks.append(self.bs.St.lock_fd is not None)
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.run(argv, **kw)
        with mock.patch.object(self.bs, "_mountinfo", return_value=[self.make_drive("d1", source="/dev/sdb1")]), \
             mock.patch.object(self.bs.shutil, "which", return_value="/usr/bin/udisksctl"), \
             mock.patch.object(self.bs, "_run", side_effect=fake_eject_run), \
             mock.patch.object(self.bs.os, "sync", return_value=None):
            code, out, err = self.capture(self.bs.cmd_eject, ["d1"])
        self.assertEqual(code, 0, err)
        self.assertIn("ejected d1 (/dev/sdb1)", out)
        self.assertEqual(lock_during_udisks, [True, True])
        self.assertIsNone(self.bs.St.lock_fd)

    def test_archive_eject_holds_lock_skips_failed_drives_and_rejects_removed_flag(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("hello\n")

        # d1 has repo, d2 is mounted without repo (fails) -> --eject must eject d1 only, holding lock!
        mounts = [self.make_drive("d1", source="/dev/sdb1"), self.make_drive("d2", source="/dev/sdc1")]
        self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        pf = self.write_pass("set_pass docs 'S3CR3T-ej'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives d1 d2
        """)
        self.make_fake_borg("1.4.5")

        udisks_calls = []
        lock_state_at_eject = []

        def fake_run(argv, **kw):
            if argv and argv[0] == "udisksctl":
                lock_state_at_eject.append(self.bs.St.lock_fd)
                udisks_calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.run(argv, **kw)

        real_which = shutil.which
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs.shutil, "which", side_effect=lambda c: "/usr/bin/udisksctl" if c == "udisksctl" else real_which(c)), \
             mock.patch.object(self.bs, "_run", side_effect=fake_run), \
             mock.patch.object(self.bs.os, "sync", return_value=None):
            code, out, err = self.capture(self.bs.cmd_archive, ["--eject"])
        self.assertEqual(code, 1)  # d2 had no repo
        self.assertIn("ejected d1 (/dev/sdb1)", out)
        self.assertIn("not auto-ejecting d2", err)
        self.assertEqual(udisks_calls, [
            ["udisksctl", "unmount", "-b", "/dev/sdb1"],
            ["udisksctl", "power-off", "-b", "/dev/sdb1"],
        ])
        # Non-interactive --eject holds the lock through udisksctl, then releases it
        self.assertEqual([fd is not None for fd in lock_state_at_eject], [True, True])
        self.assertIsNone(self.bs.St.lock_fd)

        # Unknown eject option is rejected with usage exit 2
        self.reload_bs()
        flag = "--" + "ask-eject"
        code, _, err = self.capture(self.bs.main, [flag])
        self.assertEqual(code, 2)
        self.assertIn("unknown option:", err)


class StatusLineAndLockHistory(BorgDriveCase):
    def test_status_and_eject_reserved_names_and_panel_removed(self):
        for name in ("status", "eject"):
            with self.subTest(name=name):
                self.reload_bs()
                self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name {name}\nbackup_drives d1\n')
                code, _, err = self.capture(self.bs.parse_config)
                self.assertEqual(code, 1)
                self.assertIn("reserved for the '%s' command" % name, err)

        # `panel` was removed, so it is no longer a subcommand or reserved repo name
        self.reload_bs()
        self.assertNotIn("panel", self.bs.SUBCOMMANDS)
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name panel\nbackup_drives d1\n')
        code, _, err = self.capture(self.bs.parse_config)
        self.assertIsNone(code, err)
        self.assertIn("panel", self.bs.REPOS)

    def test_status_line_outputs_compact_states_for_bars_and_prompts(self):
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            ALL_DRIVES="d1 d2 d3"
            repo_name docs
            backup_data ~/Docs
            backup_drives all
            repo_name photos
            backup_data ~/Photos
            backup_drives all
        """)
        # Extra/bad flag -> usage exit 2
        code, _, err = self.capture(self.bs.cmd_status, ["--bad"])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

        # Never backed up, unplugged -> never (docs)
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            code, out, err = self.capture(self.bs.cmd_status, ["--line"])
        self.assertIsNone(code, err)
        self.assertEqual(out.strip(), "never (docs)")

        # Write history: docs 1h ago on d1, photos 6d ago on d1 -> stalest active repo is 6d
        now = int(self.bs.time.time())
        hist_path = self.bs._history_path()
        os.makedirs(os.path.dirname(hist_path), exist_ok=True)
        with open(hist_path, "w", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": now - 6 * 86400, "rc": 0, "has_real_error": False, "dur": 10, "added": 10,
                "repos": {"photos": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")
            f.write(json.dumps({
                "ts": now - 3600, "rc": 1, "has_real_error": False, "dur": 5, "added": 5,
                "repos": {"docs": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": ["docs on d2: not mounted"],
            }) + "\n")

        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            _, out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(out.strip(), "ok 6d")

        # Mounted d1 needs backup (photos is 6d old) -> ready (d1)
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[self.make_drive("d1")]):
            _, out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(out.strip(), "needs backup (d1)")

        # Fresh d1 (both repos verified 30m ago) -> ok (d1)
        with open(hist_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": now - 1800, "rc": 0, "has_real_error": False, "dur": 5, "added": 5,
                "repos": {"photos": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[self.make_drive("d1")]):
            _, out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(out.strip(), "ok (d1)")

        # Lock held -> running
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]), \
             mock.patch.object(self.bs, "_lock_held_elsewhere", return_value=True):
            _, out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(out.strip(), "running")

        # Overdue repo (20d ago) -> overdue 20d (photos)
        with open(hist_path, "w", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": now - 20 * 86400, "rc": 0, "has_real_error": False, "dur": 5, "added": 5,
                "repos": {"photos": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")
            f.write(json.dumps({
                "ts": now - 3600, "rc": 0, "has_real_error": False, "dur": 5, "added": 5,
                "repos": {"docs": {"status": "ok", "drives": {"d1": {"status": "ok", "verified": True}}}},
                "issues": [],
            }) + "\n")
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            _, out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(out.strip(), "overdue 20d (photos)")

    def test_early_failure_records_history_and_guardrails_skip_unplugged_busy_usage(self):
        src_dir = os.path.join(self.home, "Docs")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("data\n")
        mounts = [self.make_drive("d1")]
        self.make_repo_dir("d1", "docs", repo_id="1" * 64)
        pf = self.write_pass("set_pass docs 'S3CR3T'\n")
        self.write_cfg(f"""
            MOUNT_BASE="{self.media}"
            PASSPHRASE_PATH="{pf}"
            repo_name docs
            backup_data "{src_dir}"
            backup_drives d1
        """)
        self.make_fake_borg("1.4.5")

        # 1. Clean backup first -> history has 1 clean entry
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
            code, _, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.bs._read_history()), 1)

        # 2. Unplugged drives (cron tick while USB is on desk) -> MUST NOT record fake error!
        self.reload_bs()
        self.make_fake_borg("1.4.5")
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            code, _, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 1)
        self.assertIn("no drives mounted", err)
        rows = self.bs._read_history()
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[-1]["has_real_error"])

        # 3. Lock busy (cron overlapping manual run) -> MUST NOT record fake error!
        self.reload_bs()
        self.make_fake_borg("1.4.5")
        lock_path = os.path.join(self.home, ".borg-config.lock")
        held_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(self.bs, "_mountinfo", return_value=mounts):
                code, _, err = self.capture(self.bs.cmd_archive, [])
            self.assertEqual(code, 1)
            self.assertIn("another backup operation is in progress", err)
        finally:
            os.close(held_fd)
        self.assertEqual(len(self.bs._read_history()), 1)

        # 4. Usage error (rc == 2) -> MUST NOT record error!
        self.reload_bs()
        self.make_fake_borg("1.4.5")
        code, _, _ = self.capture(self.bs.cmd_archive, ["typo_repo"])
        self.assertEqual(code, 2)
        self.assertEqual(len(self.bs._read_history()), 1)

        # 5. Real early failure (unreadable passphrase file) -> MUST record has_real_error=True!
        self.reload_bs()
        self.make_fake_borg("1.4.5")
        with mock.patch.object(self.bs, "_mountinfo", return_value=mounts), \
             mock.patch.object(self.bs, "_load_pass_names",
                               side_effect=lambda *a: setattr(self.bs.St, "pass_names_unreadable", True)):
            code, _, err = self.capture(self.bs.cmd_archive, [])
        self.assertEqual(code, 1)
        self.assertIn("present but unreadable", err)
        rows = self.bs._read_history()
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[-1]["has_real_error"])
        self.assertIn("present but unreadable", rows[-1]["issues"][0])

        # status and status --line both surface the error
        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            _, line_out, _ = self.capture(self.bs.cmd_status, ["--line"])
        self.assertEqual(line_out.strip(), "error")

        self.reload_bs()
        with mock.patch.object(self.bs, "_mountinfo", return_value=[]):
            _, full_out, _ = self.capture(self.bs.cmd_status, [])
        self.assertIn("present but unreadable", full_out)

    def test_edit_preserves_draft_when_backup_holds_lock(self):
        self.write_cfg(f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1\n')
        new_cfg = f'MOUNT_BASE="{self.media}"\nrepo_name docs\nbackup_drives d1 d2\n'
        ed_dir = os.path.join(self.td, "edbin")
        os.makedirs(ed_dir, exist_ok=True)
        ed = os.path.join(ed_dir, "fake-ed")
        with open(ed, "w", encoding="utf-8") as f:
            f.write(f"#!/usr/bin/python3\nimport sys\nwith open(sys.argv[1], 'w', encoding='utf-8') as out:\n    out.write({new_cfg!r})\n")
        os.chmod(ed, 0o755)
        os.environ["PATH"] = ed_dir + ":" + os.environ.get("PATH", "")
        os.environ["EDITOR"] = "fake-ed"
        os.environ.pop("VISUAL", None)

        lock_path = os.path.join(self.home, ".borg-config.lock")
        held_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(self.bs, "_tty", return_value=True):
                code, _, err = self.capture(self.bs.cmd_edit, [])
        finally:
            os.close(held_fd)
        self.assertEqual(code, 1)
        self.assertIn("another backup operation is in progress", err)
        self.assertIn("your edited draft was kept at", err)
        drafts = [n for n in os.listdir(self.home) if ".edit." in n]
        self.assertEqual(len(drafts), 1)
        with open(os.path.join(self.home, drafts[0]), encoding="utf-8") as f:
            self.assertEqual(f.read(), new_cfg)

if __name__ == "__main__":
    unittest.main(argv=_UNITTEST_ARGV, verbosity=2)
