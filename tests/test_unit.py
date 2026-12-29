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

import ast
import fcntl
import hashlib
import json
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
import tokenize
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BORGDRIVE = REPO_ROOT / "borgdrive"
PY_BIN = sys.executable or "/usr/bin/python3"

BORG_SHIM_CODE = """#!/usr/bin/python3 -IB
import hashlib
import json
import os
import signal
import sys
import time

cfg_path = os.environ["BD_SHIM_CFG"]
log_path = os.environ["BD_SHIM_LOG"]
state_path = os.environ["BD_SHIM_STATE"]

with open(cfg_path, "r", encoding="utf-8") as cf:
    cfg = json.load(cf)

if os.path.exists(state_path):
    with open(state_path, "r", encoding="utf-8") as sf:
        state = json.load(sf)
else:
    state = {"keys": {}, "archives": {}}

args = sys.argv[1:]
secret_via = "none"
secret_val = ""
if "BORG_PASSPHRASE_FD" in os.environ:
    secret_via = "fd"
    fd_n = int(os.environ["BORG_PASSPHRASE_FD"])
    raw_s = os.read(fd_n, 8192)
    os.close(fd_n)
    if raw_s.endswith(b"\\n"):
        raw_s = raw_s[:-1]
    secret_val = raw_s.decode("utf-8", errors="replace")
elif "BORG_PASSPHRASE" in os.environ:
    secret_via = "env_pass"
    secret_val = os.environ["BORG_PASSPHRASE"]
elif "BORG_PASSCOMMAND" in os.environ:
    secret_via = "env_cmd"
    secret_val = os.environ["BORG_PASSCOMMAND"]

sub = args[0] if args else ""
rec = {
    "sub": sub,
    "args": args,
    "cwd": os.getcwd(),
    "pid": os.getpid(),
    "pgrp": os.getpgrp(),
    "own_pgrp": os.getpgrp() == os.getpid(),
    "secret_via": secret_via,
    "secret_val": secret_val,
    "new_pass": os.environ.get("BORG_NEW_PASSPHRASE"),
    "relocated_ok": os.environ.get("BORG_RELOCATED_REPO_ACCESS_IS_OK"),
    "borg_rsh": os.environ.get("BORG_RSH", ""),
}
with open(log_path, "a", encoding="utf-8") as lf:
    lf.write(json.dumps(rec) + "\\n")


def save_state():
    with open(state_path, "w", encoding="utf-8") as wf:
        json.dump(state, wf)


def target_url(items):
    for tok in items:
        if not tok.startswith("-") and "::" in tok:
            return tok.split("::", 1)[0]
    for tok in reversed(items):
        if tok.startswith("-"):
            continue
        if tok.startswith(("ssh://", "/")):
            return tok
    return ""


if sub == "--version":
    ver = cfg.get("borg_version", "1.4.5")
    sys.stdout.write(f"borg {ver}\\n")
    raise SystemExit(0)

url = target_url(args[1:])
enc_map = cfg.get("encryption_by_url", {})
enc_mode = enc_map.get(url, cfg.get("encryption", "repokey"))

if sub == "init":
    rc = int(cfg.get("init_rc_by_url", {}).get(url, cfg.get("init_rc", 0)))
    if rc != 0:
        sys.stderr.write(cfg.get("init_err", "init failure\\n"))
        raise SystemExit(rc)
    rid = cfg.get("init_rid_by_url", {}).get(url)
    if not rid:
        rid = hashlib.sha256((url + ":" + str(time.time_ns())).encode("utf-8")).hexdigest()
    if url.startswith("/"):
        os.makedirs(url, exist_ok=True)
        cfg_file = os.path.join(url, "config")
        with open(cfg_file, "w", encoding="utf-8") as rf:
            rf.write("[repository]\\n")
            rf.write(f"id = {rid}\\n")
            if enc_mode == "repokey":
                rf.write("key = simulated_repokey_data\\n")
    state["keys"][url] = secret_val
    save_state()
    raise SystemExit(0)

if sub == "config":
    repo_d = args[1]
    key_n = args[2]
    val_s = args[3]
    rc = int(cfg.get("config_rc", 0))
    if rc != 0:
        sys.stderr.write("borg config error\\n")
        raise SystemExit(rc)
    cfile = os.path.join(repo_d, "config")
    lines = []
    if os.path.isfile(cfile):
        with open(cfile, "r", encoding="utf-8") as rf:
            lines = rf.readlines()
    lines.append(f"{key_n} = {val_s}\\n")
    with open(cfile, "w", encoding="utf-8") as wf:
        wf.writelines(lines)
    raise SystemExit(0)

expected_key = state["keys"].get(url, cfg.get("default_key"))
if enc_mode == "repokey" and expected_key is not None and sub in (
    "info",
    "list",
    "create",
    "check",
    "prune",
    "compact",
    "extract",
    "key",
):
    probe_drop = cfg.get("probe_drop_urls", [])
    if sub == "list" and url in probe_drop:
        sys.stderr.write("Connection closed by remote host\\n")
        raise SystemExit(80)
    if secret_val != expected_key:
        sys.stderr.write("Passphrase wrong\\n")
        raise SystemExit(2)

if sub == "info":
    rc = int(cfg.get("info_rc_by_url", {}).get(url, cfg.get("info_rc", 0)))
    if rc != 0:
        sys.stderr.write(cfg.get("info_err", "info failed\\n"))
        raise SystemExit(rc)
    rid = hashlib.sha256(url.encode("utf-8")).hexdigest()
    out = {"encryption": {"mode": enc_mode}, "repository": {"id": rid}}
    sys.stdout.write(json.dumps(out) + "\\n")
    raise SystemExit(0)

if sub == "list":
    out_bulk = int(cfg.get("list_stdout_bulk_bytes", 0))
    if out_bulk > 0:
        blk = b"x" * 65536
        rem = out_bulk
        while rem > 0:
            step_n = min(len(blk), rem)
            sys.stdout.buffer.write(blk[:step_n])
            rem -= step_n
        sys.stdout.buffer.flush()
        raise SystemExit(0)
    if cfg.get("list_stream_hang"):
        pid_f = cfg.get("list_pid_file", "")
        if pid_f:
            with open(pid_f, "w", encoding="utf-8") as pf:
                pf.write(str(os.getpid()))
        deadline = time.monotonic() + 25.0
        idx = 0
        while time.monotonic() < deadline:
            for _ in range(128):
                sys.stdout.write(f"drwxr-xr-x user group 0 2026-01-01 file_{idx:04d}.txt\\n")
                idx += 1
            sys.stdout.flush()
            time.sleep(0.02)
        raise SystemExit(0)
    l_rc = int(cfg.get("list_rc_by_url", {}).get(url, cfg.get("list_rc", 0)))
    if l_rc != 0:
        err_t = cfg.get("list_err_by_url", {}).get(url, cfg.get("list_err", "does not exist\\n"))
        sys.stderr.write(err_t)
        raise SystemExit(l_rc)
    archs = cfg.get("archives_by_url", {}).get(
        url,
        state["archives"].get(
            url,
            [{"name": "snap-2026-01-01", "time": "2026-01-01T00:00:00+00:00"}],
        ),
    )
    if "--json" in args:
        out = {"encryption": {"mode": enc_mode}, "archives": archs}
        sys.stdout.write(json.dumps(out) + "\\n")
    elif "--short" in args:
        for item in archs:
            sys.stdout.write(item["name"] + "\\n")
    else:
        for item in archs:
            sys.stdout.write(item["name"] + "  " + item.get("time", "") + "\\n")
    raise SystemExit(0)

if sub == "create":
    if "--dry-run" in args:
        d_bulk = int(cfg.get("dryrun_stderr_bulk_bytes", 0))
        if d_bulk > 0:
            jline = (
                json.dumps({"type": "log_message", "message": "x" * 4000}) + "\\n"
            ).encode("utf-8")
            batch = jline * 16
            sent = 0
            while sent < d_bulk:
                sys.stderr.buffer.write(batch)
                sent += len(batch)
            sys.stderr.buffer.flush()
        d_rc = int(cfg.get("dryrun_rc_by_url", {}).get(url, cfg.get("dryrun_rc", 0)))
        if d_rc != 0:
            sys.stderr.write(cfg.get("dryrun_err", "dryrun error\\n"))
            raise SystemExit(d_rc)
        for ev in cfg.get("dryrun_events", []):
            sys.stderr.write(json.dumps(ev) + "\\n")
        raise SystemExit(0)
    c_bulk = int(cfg.get("create_stderr_bulk_bytes", 0))
    if c_bulk > 0:
        pchunk = b"1.23 MB O 1.00 MB C 0.50 MB D 100 N\\r" * 1024
        sent_p = 0
        while sent_p < c_bulk:
            sys.stderr.buffer.write(pchunk)
            sent_p += len(pchunk)
        sys.stderr.buffer.flush()
    c_rc = int(cfg.get("create_rc_by_url", {}).get(url, cfg.get("create_rc", 0)))
    c_err = cfg.get("create_err_by_url", {}).get(url, cfg.get("create_err", ""))
    if c_err:
        sys.stderr.write(c_err)
    aname = cfg.get("create_arch_name", "snap-2026-02-01")
    nfiles = int(cfg.get("create_nfiles", 3))
    if c_rc in (0, 1, 107):
        a_stats = {"nfiles": nfiles}
        if cfg.get("create_dedup_size") is not None:
            a_stats["deduplicated_size"] = int(cfg["create_dedup_size"])
        payload = {
            "encryption": {"mode": enc_mode},
            "archive": {"name": aname, "stats": a_stats},
        }
        if cfg.get("create_unique_csize") is not None:
            payload["cache"] = {
                "stats": {"unique_csize": int(cfg["create_unique_csize"])}
            }
        sys.stdout.write(json.dumps(payload) + "\\n")
        cur = state["archives"].setdefault(url, [])
        cur.append({"name": aname, "time": "2026-02-01T00:00:00+00:00"})
        save_state()
    raise SystemExit(c_rc)

if sub == "check":
    if "--archives-only" in args:
        v_rc = int(cfg.get("verify_rc_by_url", {}).get(url, cfg.get("verify_rc", 0)))
        v_err = cfg.get("verify_err_by_url", {}).get(url, cfg.get("verify_err", ""))
        if v_err:
            sys.stderr.write(v_err)
        raise SystemExit(v_rc)
    k_rc = int(cfg.get("check_rc_by_url", {}).get(url, cfg.get("check_rc", 0)))
    k_err = cfg.get("check_err_by_url", {}).get(url, cfg.get("check_err", ""))
    if k_err:
        sys.stderr.write(k_err)
    raise SystemExit(k_rc)

if sub in ("prune", "compact"):
    m_rc = int(cfg.get(f"{sub}_rc", 0))
    if m_rc != 0:
        sys.stderr.write(f"{sub} failed\\n")
    raise SystemExit(m_rc)

if sub == "key":
    sig_name = cfg.get("key_send_sig_by_url", {}).get(url, "")
    if sig_name:
        os.kill(os.getppid(), getattr(signal, sig_name))
        time.sleep(0.05)
    rot_cfg = cfg.get("key_rotate_by_url", {}).get(url, {})
    k_rc = int(rot_cfg.get("rc", 0))
    apply_new = bool(rot_cfg.get("apply_new", k_rc == 0))
    if apply_new and "BORG_NEW_PASSPHRASE" in os.environ:
        state["keys"][url] = os.environ["BORG_NEW_PASSPHRASE"]
        save_state()
    if rot_cfg.get("activate_probe_drop"):
        cfg["probe_drop_urls"] = list(set(cfg.get("probe_drop_urls", []) + [url]))
        with open(cfg_path, "w", encoding="utf-8") as wf:
            json.dump(cfg, wf)
    if k_rc != 0:
        sys.stderr.write(rot_cfg.get("err", "key rotation failed\\n"))
    raise SystemExit(k_rc)

if sub == "extract":
    pp_list = [a[3:] for a in args if a.startswith("pp:")]
    rule_key = url + "|" + ",".join(pp_list)
    rules = cfg.get("extract_rules", {})
    rule = rules.get(rule_key) or rules.get(url) or cfg.get("extract_default", {})
    e_rc = int(rule.get("rc", 0))
    e_err = rule.get("err", "")
    if e_err:
        sys.stderr.write(e_err)
    for rel_f, body in rule.get("files", {"Documents/hello.txt": "restored\\n"}).items():
        full_p = os.path.join(os.getcwd(), rel_f)
        os.makedirs(os.path.dirname(full_p), exist_ok=True)
        with open(full_p, "w", encoding="utf-8") as wf:
            wf.write(body)
    raise SystemExit(e_rc)

raise SystemExit(0)
"""

ENV_PROBE_SHIM = """#!/usr/bin/python3 -IB
import json
import os
import sys

tool = os.path.basename(sys.argv[0])
dump_dir = os.environ["BD_ENV_DUMP_DIR"]
caller_fd_open = False
probe_raw = os.environ.get("BD_PROBE_CALLER_FD", "")
if probe_raw.isdigit():
    try:
        os.fstat(int(probe_raw))
        caller_fd_open = True
    except OSError:
        caller_fd_open = False

borg_env = {k: v for k, v in os.environ.items() if k.startswith("BORG")}
rec = {
    "tool": tool,
    "args": sys.argv[1:],
    "borg_env": borg_env,
    "caller_fd_open": caller_fd_open,
}
out_p = os.path.join(dump_dir, f"{tool}.jsonl")
with open(out_p, "a", encoding="utf-8") as wf:
    wf.write(json.dumps(rec) + "\\n")

if tool == "gpg":
    raw = sys.stdin.buffer.read()
    if "--encrypt" in sys.argv:
        sys.stdout.buffer.write(b"GPGENC:" + raw)
        raise SystemExit(0)
    if "--decrypt" in sys.argv:
        sys.stderr.write("[GNUPG:] ENC_TO AABBCCDDEEFF0011 1 0\\n")
        body = raw[7:] if raw.startswith(b"GPGENC:") else raw
        sys.stdout.buffer.write(body)
        raise SystemExit(0)
    if "--list-keys" in sys.argv:
        sys.stdout.write("pub:u:255:22:AABBCCDDEEFF0011:1700000000:::u:::scESC:\\n")
        sys.stdout.write("fpr:::::::::11223344556677889900AABBCCDDEEFF00112233:\\n")
        raise SystemExit(0)

if tool == "editor-shim":
    target = sys.argv[-1]
    prepend_line = os.environ.get("BD_EDITOR_PREPEND", "")
    if prepend_line:
        with open(target, "r", encoding="utf-8") as rf:
            cur_body = rf.read()
        with open(target, "w", encoding="utf-8") as wf:
            wf.write(prepend_line + cur_body)
    append_line = os.environ.get("BD_EDITOR_APPEND", "")
    if append_line:
        with open(target, "a", encoding="utf-8") as ef:
            ef.write(append_line)
    raw_hex = os.environ.get("BD_EDITOR_RAW_HEX", "")
    if raw_hex:
        with open(target, "wb") as bf:
            bf.write(bytes.fromhex(raw_hex))
    raise SystemExit(0)

raise SystemExit(0)
"""


def _tracked_files() -> list[Path]:
    skip_dirs = {".git", "__pycache__"}
    out: list[Path] = []
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = sorted(
            d for d in dirs if d not in skip_dirs and not d.startswith(".borg-")
        )
        for fname in sorted(files):
            if fname == ".coverage" or fname.endswith((".pyc", ".pyo", ".pyd", ".bak")):
                continue
            if fname.startswith(".borg-"):
                continue
            out.append(Path(root) / fname)
    return out


class BlackBoxHarness(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="bd-unit-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o755)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir(mode=0o755)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.docs_src = self.home / "Documents"
        self.docs_src.mkdir(mode=0o700)
        (self.docs_src / "note.txt").write_text("alpha\n", encoding="utf-8")
        self.media = self.root / "media"
        self.media.mkdir(mode=0o755)
        self.mountinfo = self.root / "mountinfo"
        self.mountinfo.write_text("", encoding="utf-8")
        self.sys_block = self.root / "sys_block"
        self.sys_block.mkdir(mode=0o755)
        self.dev_dir = self.root / "dev"
        self.dev_dir.mkdir(mode=0o755)
        self.dump_dir = self.root / "dumps"
        self.dump_dir.mkdir(mode=0o700)
        self.shim_cfg_p = self.root / "shim_cfg.json"
        self.shim_log_p = self.root / "shim_log.jsonl"
        self.shim_state_p = self.root / "shim_state.json"
        self.write_shim_cfg({})
        self._install_shims()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _install_shims(self) -> None:
        borg_p = self.bin_dir / "borg"
        borg_p.write_text(BORG_SHIM_CODE, encoding="utf-8")
        os.chmod(borg_p, 0o755)
        for name in ("gpg", "udisksctl", "editor-shim"):
            tool_p = self.bin_dir / name
            tool_p.write_text(ENV_PROBE_SHIM, encoding="utf-8")
            os.chmod(tool_p, 0o755)

    def write_shim_cfg(self, data: dict[str, object]) -> None:
        self.shim_cfg_p.write_text(json.dumps(data), encoding="utf-8")

    def read_shim_logs(self) -> list[dict[str, object]]:
        if not self.shim_log_p.exists():
            return []
        lines = self.shim_log_p.read_text(encoding="utf-8").splitlines()
        return [json.loads(ln) for ln in lines if ln.strip()]

    def clear_shim_logs(self) -> None:
        if self.shim_log_p.exists():
            self.shim_log_p.unlink()

    def read_tool_dumps(self, tool: str) -> list[dict[str, object]]:
        p = self.dump_dir / f"{tool}.jsonl"
        if not p.exists():
            return []
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln]

    def mount_usb(
        self,
        label: str = "d1",
        *,
        ro: bool = False,
        fstype: str = "ext4",
        source: str = "/dev/sdb1",
        dev_id: str = "8:17",
        root: str = "/",
    ) -> Path:
        mp = self.media / label
        mp.mkdir(parents=True, exist_ok=True)
        opts = "ro,relatime" if ro else "rw,relatime"
        row = f"40 20 {dev_id} {root} {mp} {opts} - {fstype} {source} {opts}\n"
        existing = self.mountinfo.read_text(encoding="utf-8")
        self.mountinfo.write_text(existing + row, encoding="utf-8")
        return mp

    def make_local_repo(
        self,
        mp: Path,
        repo: str = "docs",
        *,
        rid: str = "",
        encrypted: bool = True,
        key_val: str = "secret123",
        extra_cfg: str = "",
    ) -> tuple[Path, str]:
        rdir = mp / repo
        rdir.mkdir(parents=True, exist_ok=True)
        eff_rid = rid or hashlib.sha256(str(rdir).encode("utf-8")).hexdigest()
        lines = ["[repository]\n", f"id = {eff_rid}\n"]
        if encrypted:
            lines.append("key = simulated_repokey_blob\n")
        if extra_cfg:
            lines.append(extra_cfg)
        (rdir / "config").write_text("".join(lines), encoding="utf-8")
        st_data: dict[str, object] = {"keys": {}, "archives": {}}
        if self.shim_state_p.exists():
            st_data = json.loads(self.shim_state_p.read_text(encoding="utf-8"))
        keys_map = st_data.setdefault("keys", {})
        assert isinstance(keys_map, dict)
        keys_map[str(rdir)] = key_val
        self.shim_state_p.write_text(json.dumps(st_data), encoding="utf-8")
        return rdir, eff_rid

    def write_config(self, body: str, *, path: Path | None = None) -> Path:
        cfg_dir = self.home / ".config" / "borgdrive"
        dest = path if path is not None else (cfg_dir / "config.toml")
        if dest.parent == cfg_dir:
            cfg_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(cfg_dir, 0o700)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body, encoding="utf-8")
        os.chmod(dest, 0o600)
        return dest

    def write_passfile(
        self,
        entries: dict[str, str],
        *,
        gpg: bool = False,
        path: Path | None = None,
        mode: int = 0o600,
    ) -> Path:
        cfg_dir = self.home / ".config" / "borgdrive"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        fname = "pass.toml.gpg" if gpg else "pass.toml"
        dest = path if path is not None else (cfg_dir / fname)
        raw = "".join(f"{k} = '{v}'\n" for k, v in entries.items()).encode("utf-8")
        if gpg:
            raw = b"GPGENC:" + raw
        dest.write_bytes(raw)
        os.chmod(dest, mode)
        return dest

    def base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        sys_path = os.environ.get("PATH", "/usr/bin:/bin")
        env = {
            "HOME": str(self.home),
            "USER": "tester",
            "PATH": f"{self.bin_dir}:{sys_path}",
            "BORGDRIVE_MOUNTINFO": str(self.mountinfo),
            "BORGDRIVE_MOUNT_BASE": str(self.media),
            "BORGDRIVE_SYS_BLOCK": str(self.sys_block),
            "BORGDRIVE_DEV_DIR": str(self.dev_dir),
            "BD_SHIM_CFG": str(self.shim_cfg_p),
            "BD_SHIM_LOG": str(self.shim_log_p),
            "BD_SHIM_STATE": str(self.shim_state_p),
            "BD_ENV_DUMP_DIR": str(self.dump_dir),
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
        pass_fds: tuple[int, ...] = (),
        umask_val: int | None = None,
        stdin_data: str | None = None,
        timeout: float = 20.0,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), *args]
        env = self.base_env(extra_env)

        def _preexec() -> None:
            if umask_val is not None:
                os.umask(umask_val)

        pre_fn = _preexec if umask_val is not None else None
        stdin_arg = None if stdin_data is not None else subprocess.DEVNULL
        return subprocess.run(
            cmd,
            cwd=str(cwd or self.root),
            env=env,
            input=stdin_data,
            stdin=stdin_arg,
            capture_output=True,
            text=True,
            pass_fds=pass_fds,
            preexec_fn=pre_fn,
            timeout=timeout,
        )

    def run_bd_pty_prompt(
        self,
        args: list[str],
        *,
        reply: str = "",
        trigger: str = "[y/N]:",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        master_fd, slave_fd = pty.openpty()

        def _setup_ctty() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), *args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(self.root),
            env=self.base_env(extra_env),
            preexec_fn=_setup_ctty,
            close_fds=True,
        )
        os.close(slave_fd)
        collected = bytearray()
        replied = False
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master_fd], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master_fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    collected.extend(chunk)
                    if reply and not replied:
                        cur_txt = collected.decode("utf-8", errors="replace")
                        if trigger in cur_txt:
                            os.write(master_fd, reply.encode("utf-8"))
                            replied = True
                elif proc.poll() is not None:
                    break
            rc = proc.wait(timeout=10.0)
        finally:
            os.close(master_fd)
        return rc, collected.decode("utf-8", errors="replace")


class TestCodeHygiene(unittest.TestCase):
    def test_tracked_files_line_width_encoding_and_whitespace(self) -> None:
        files = _tracked_files()
        rels = {p.relative_to(REPO_ROOT).as_posix() for p in files}
        required = {
            ".github/workflows/ci.yml",
            ".gitignore",
            "LICENSE",
            "README.md",
            "borgdrive",
            "tests/test_unit.py",
            "tests/test_integration.py",
        }
        self.assertEqual(rels, required, f"tracked file layout drift: {rels ^ required}")
        for fpath in files:
            rel = fpath.relative_to(REPO_ROOT).as_posix()
            raw = fpath.read_bytes()
            self.assertNotIn(b"\x00", raw, f"NUL byte in {rel}")
            self.assertNotIn(b"\r", raw, f"CR byte in {rel}")
            text = raw.decode("utf-8")
            self.assertTrue(text.endswith("\n"), f"{rel} missing trailing newline")
            for lineno, line in enumerate(text.splitlines(), 1):
                self.assertLessEqual(
                    len(line),
                    100,
                    f"{rel}:{lineno} exceeds 100 columns ({len(line)})",
                )
                self.assertFalse(
                    line.endswith((" ", "\t")),
                    f"{rel}:{lineno} has trailing whitespace",
                )

    def test_python_executables_ast_and_token_hygiene(self) -> None:
        py_targets = [
            REPO_ROOT / "borgdrive",
            REPO_ROOT / "tests" / "test_unit.py",
            REPO_ROOT / "tests" / "test_integration.py",
        ]
        compound_types = (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.If,
            ast.For,
            ast.AsyncFor,
            ast.While,
            ast.With,
            ast.AsyncWith,
            ast.Try,
            ast.TryStar,
            ast.ExceptHandler,
            ast.Match,
            ast.match_case,
        )
        for fpath in py_targets:
            rel = fpath.relative_to(REPO_ROOT).as_posix()
            mode = stat.S_IMODE(fpath.lstat().st_mode)
            self.assertEqual(mode, 0o755, f"{rel} mode {mode:04o} != 0755")
            src = fpath.read_text(encoding="utf-8")
            lines = src.splitlines()
            self.assertEqual(lines[0], "#!/usr/bin/python3 -IB", f"{rel} bad shebang")
            with fpath.open("rb") as fb:
                toks = list(tokenize.tokenize(fb.readline))
            semis = [t.start[0] for t in toks if t.type == tokenize.OP and t.string == ";"]
            self.assertEqual(semis, [], f"{rel} contains semicolons on lines {semis}")
            colons: dict[int, list[int]] = {}
            for tok in toks:
                if tok.type == tokenize.OP and tok.string == ":":
                    colons.setdefault(tok.start[0], []).append(tok.start[1])
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.assertEqual(
                        len(node.names),
                        1,
                        f"{rel}:{node.lineno} multiple imports on one line",
                    )
                    end_ln = getattr(node, "end_lineno", node.lineno)
                    self.assertEqual(
                        end_ln,
                        node.lineno,
                        f"{rel}:{node.lineno} multi-line import forbidden",
                    )
                    if rel.startswith("tests/"):
                        mod_n = getattr(node, "module", "") or ""
                        alias_n = node.names[0].name
                        self.assertNotEqual(mod_n, "borgdrive", f"{rel} imports borgdrive")
                        self.assertNotEqual(alias_n, "borgdrive", f"{rel} imports borgdrive")
                if isinstance(node, ast.IfExp):
                    for child in ast.iter_child_nodes(node):
                        nested = [sub for sub in ast.walk(child) if isinstance(sub, ast.IfExp)]
                        self.assertEqual(
                            nested,
                            [],
                            f"{rel}:{node.lineno} contains nested ternary expression",
                        )
                if isinstance(node, compound_types):
                    for attr in ("body", "orelse", "finalbody"):
                        suite = getattr(node, attr, None)
                        if not isinstance(suite, list) or not suite:
                            continue
                        first = suite[0]
                        if (
                            attr == "orelse"
                            and len(suite) == 1
                            and isinstance(first, ast.If)
                            and isinstance(node, ast.If)
                            and re.match(r"^\s*elif\b", lines[first.lineno - 1])
                        ):
                            continue
                        bad_colon = [
                            c for c in colons.get(first.lineno, []) if c < first.col_offset
                        ]
                        self.assertEqual(
                            bad_colon,
                            [],
                            f"{rel}:{first.lineno} single-line suite forbidden",
                        )

    def test_readme_shell_fences_sh_n(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        fences = re.findall(r"```(?:sh|bash)\n(.*?)```", readme, flags=re.S)
        self.assertGreaterEqual(len(fences), 10, "expected README shell code fences")
        for idx, block in enumerate(fences, 1):
            res = subprocess.run(
                ["sh", "-n"],
                input=block,
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"README fence #{idx} failed sh -n: {res.stderr}",
            )

    def test_opsec_markers_absent(self) -> None:
        patterns = [
            re.compile("-----" + "BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
            re.compile("AK" + "IA[0-9A-Z]{16}"),
            re.compile("AS" + "IA[0-9A-Z]{16}"),
            re.compile("gh" + "p_[A-Za-z0-9]{20,}"),
            re.compile("github" + "_pat_[A-Za-z0-9_]{20,}"),
            re.compile("gl" + "pat-[A-Za-z0-9_-]{20,}"),
            re.compile("xox" + "[baprs]-[A-Za-z0-9-]{10,}"),
            re.compile("AI" + "za[0-9A-Za-z_-]{35}"),
            re.compile("/home/" + "bard\\b"),
            re.compile("/Users/" + "[A-Za-z0-9._-]+"),
            re.compile("Pantheon" + " Protocol"),
            re.compile("DO NOT" + " COMMIT"),
        ]
        for fpath in _tracked_files():
            rel = fpath.relative_to(REPO_ROOT).as_posix()
            text = fpath.read_text(encoding="utf-8")
            for pat in patterns:
                hit = pat.search(text)
                self.assertIsNone(hit, f"OPSEC marker {pat.pattern!r} matched in {rel}")


class TestStartupAndSecretsHardening(BlackBoxHarness):
    def test_shebang_reexec_and_closed_stdio(self) -> None:
        res_direct = subprocess.run(
            [str(BORGDRIVE), "version"],
            env=self.base_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res_direct.returncode, 0, res_direct.stderr)
        self.assertEqual(res_direct.stdout.strip(), "borgdrive, v0.2.0")
        poison_dir = self.root / "poison"
        poison_dir.mkdir(mode=0o755)
        (poison_dir / "tomllib.py").write_text(
            "raise RuntimeError('PYTHONPATH poisoned')\n",
            encoding="utf-8",
        )
        env_p = self.base_env({"PYTHONPATH": str(poison_dir)})
        res_reexec = subprocess.run(
            [PY_BIN, str(BORGDRIVE), "_selfcheck"],
            env=env_p,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res_reexec.returncode, 0, res_reexec.stderr)
        self.assertIn("selfcheck ok", res_reexec.stdout)
        self.assertFalse((poison_dir / "__pycache__").exists())

        def _close_stdin_stderr() -> None:
            os.close(0)
            os.close(2)

        res_closed = subprocess.run(
            [str(BORGDRIVE), "version"],
            env=self.base_env(),
            stdout=subprocess.PIPE,
            text=True,
            preexec_fn=_close_stdin_stderr,
            timeout=10,
        )
        self.assertEqual(res_closed.returncode, 0)
        self.assertEqual(res_closed.stdout.strip(), "borgdrive, v0.2.0")

    def test_selfcheck_borg_versions(self) -> None:
        self.write_shim_cfg({"borg_version": "1.4.5"})
        r_ok = self.run_bd(["_selfcheck"])
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertIn("borg 1.4.5", r_ok.stdout)
        self.assertEqual(r_ok.stderr, "")
        self.write_shim_cfg({"borg_version": "1.4.4"})
        r_cve = self.run_bd(["_selfcheck"])
        self.assertEqual(r_cve.returncode, 0)
        self.assertIn("CVE-2026-62268", r_cve.stderr)
        for bad_ver in ("1.2.8", "2.0.0"):
            self.write_shim_cfg({"borg_version": bad_ver})
            r_bad = self.run_bd(["_selfcheck"])
            self.assertEqual(r_bad.returncode, 1)
            self.assertIn("unsupported", r_bad.stderr)

    def test_caller_passphrase_fd_lazy_poll_bounded_and_fd12_rejected(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="stored_key")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "stored_key"})
        r_lazy_status = self.run_bd(["status"], extra_env={"BORG_PASSPHRASE_FD": "1"})
        self.assertEqual(r_lazy_status.returncode, 0, r_lazy_status.stderr)
        r_lazy_list = self.run_bd(["list"], extra_env={"BORG_PASSPHRASE_FD": "2"})
        self.assertEqual(r_lazy_list.returncode, 0, r_lazy_list.stderr)
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            'passphrase_file = ""\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        for bad_fd in ("1", "2", "-1"):
            r_bad = self.run_bd(["list"], extra_env={"BORG_PASSPHRASE_FD": bad_fd})
            self.assertEqual(r_bad.returncode, 1)
            self.assertIn("BORG_PASSPHRASE_FD", r_bad.stderr)
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b"stored_key\r\n")
            os.close(wfd)
            wfd = -1
            self.clear_shim_logs()
            r_good = self.run_bd(
                ["list"],
                extra_env={"BORG_PASSPHRASE_FD": str(rfd)},
                pass_fds=(rfd,),
            )
        finally:
            os.close(rfd)
            if wfd >= 0:
                os.close(wfd)
        self.assertEqual(r_good.returncode, 0, r_good.stderr)
        logs = self.read_shim_logs()
        list_calls = [c for c in logs if c["sub"] == "list"]
        self.assertTrue(list_calls)
        self.assertEqual(list_calls[0]["secret_via"], "fd")
        self.assertEqual(list_calls[0]["secret_val"], "stored_key")
        for denied_cmd in (["init"], ["pass-change", "docs"]):
            r_den = self.run_bd(denied_cmd, extra_env={"BORG_PASSPHRASE": "x"})
            self.assertEqual(r_den.returncode, 1)
            self.assertIn("refuses caller secret environment", r_den.stderr)
        pr_fd, pw_fd = os.pipe()
        t0 = time.monotonic()
        try:
            r_poll = self.run_bd(
                ["list"],
                extra_env={"BORG_PASSPHRASE_FD": str(pr_fd)},
                pass_fds=(pr_fd,),
                timeout=12.0,
            )
        finally:
            os.close(pr_fd)
            os.close(pw_fd)
        elapsed = time.monotonic() - t0
        self.assertEqual(r_poll.returncode, 1)
        self.assertIn("BORG_PASSPHRASE_FD", r_poll.stderr)
        self.assertGreaterEqual(elapsed, 4.5)
        self.assertLess(elapsed, 9.5)

    def test_secret_env_scrubbing_editor_gpg_udisksctl(self) -> None:
        mp = self.mount_usb("d1", source="/dev/sdb1")
        self.make_local_repo(mp, "docs", key_val="gpg_sec")
        (self.dev_dir / "sdb").write_text("", encoding="utf-8")
        (self.dev_dir / "sdb1").write_text("", encoding="utf-8")
        dev_tree = self.root / "devices" / "usb1" / "sdb" / "sdb1"
        dev_tree.mkdir(parents=True)
        os.symlink(dev_tree, self.sys_block / "sdb1")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "gpg_sec"}, gpg=True)
        rfd, wfd = os.pipe()
        os.write(wfd, b"caller_fd_sec\n")
        os.close(wfd)
        try:
            sec_env = {
                "BORG_PASSPHRASE": "p1",
                "BORG_NEW_PASSPHRASE": "p2",
                "BORG_PASSCOMMAND": "echo p3",
                "BORG_PASSPHRASE_FD": str(rfd),
                "BD_PROBE_CALLER_FD": str(rfd),
                "EDITOR": str(self.bin_dir / "editor-shim"),
                "BD_EDITOR_APPEND": "# comment\n",
            }
            r_ed = self.run_bd(["edit"], extra_env=sec_env, pass_fds=(rfd,))
            self.assertEqual(r_ed.returncode, 0, r_ed.stderr)
            r_gpg = self.run_bd(["list"], extra_env=sec_env, pass_fds=(rfd,))
            self.assertEqual(r_gpg.returncode, 0, r_gpg.stderr)
            r_ej = self.run_bd(["eject", "d1"], extra_env=sec_env, pass_fds=(rfd,))
            self.assertEqual(r_ej.returncode, 0, r_ej.stderr)
        finally:
            os.close(rfd)
        for tool in ("editor-shim", "gpg", "udisksctl"):
            dumps = self.read_tool_dumps(tool)
            self.assertTrue(dumps, f"expected {tool} invocation")
            for rec in dumps:
                b_env = rec["borg_env"]
                assert isinstance(b_env, dict)
                for forbidden in (
                    "BORG_PASSPHRASE",
                    "BORG_NEW_PASSPHRASE",
                    "BORG_PASSCOMMAND",
                    "BORG_PASSPHRASE_FD",
                ):
                    self.assertNotIn(forbidden, b_env, f"{forbidden} leaked to {tool}")
                self.assertFalse(
                    rec["caller_fd_open"],
                    f"caller pass FD leaked to {tool}",
                )

    def test_encryption_none_refusal_vs_read_warning(self) -> None:
        mp = self.mount_usb("d1")
        rdir, _ = self.make_local_repo(mp, "docs", encrypted=False)
        self.write_shim_cfg({"encryption_by_url": {str(rdir): "none"}})
        restore_dir = self.root / "restores"
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            f'restore_path = "{restore_dir}"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "unused_key"})
        for write_cmd in ([], ["init"], ["check"], ["pass-change", "docs"]):
            res_w = self.run_bd(write_cmd)
            self.assertEqual(res_w.returncode, 1, f"cmd {write_cmd} should fail")
            self.assertIn("refusing unencrypted Borg repository", res_w.stderr)
        res_l = self.run_bd(["list"])
        self.assertEqual(res_l.returncode, 0, res_l.stderr)
        self.assertIn("warning: repository at", res_l.stderr)
        self.assertIn("encryption=none", res_l.stderr)
        res_x = self.run_bd(["extract", "docs"])
        self.assertEqual(res_x.returncode, 0, res_x.stderr)
        self.assertIn("encryption=none", res_x.stderr)


class TestConfigSymlinksAndPassfilePermissions(BlackBoxHarness):
    def test_symlinked_config_and_borgdrive_config_preserve_xdg_passfile_and_0755_parents(
        self,
    ) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="xdg_secret")
        self.write_passfile({"docs": "xdg_secret"})
        ext_cfg = self.root / "dotfiles" / "bd" / "custom.toml"
        r_ed = self.run_bd(
            ["edit"],
            extra_env={
                "BORGDRIVE_CONFIG": str(ext_cfg),
                "EDITOR": str(self.bin_dir / "editor-shim"),
                "BD_EDITOR_PREPEND": f'mount_base = "{self.media}"\n',
            },
            umask_val=0o022,
        )
        self.assertEqual(r_ed.returncode, 0, r_ed.stderr)
        self.assertTrue(ext_cfg.is_file())
        parent_mode = stat.S_IMODE(ext_cfg.parent.lstat().st_mode)
        self.assertEqual(parent_mode, 0o755)
        r_ls = self.run_bd(
            ["list"],
            extra_env={"BORGDRIVE_CONFIG": str(ext_cfg)},
            umask_val=0o022,
        )
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        sym_dir = self.home / "dotfiles" / "borgdrive"
        sym_dir.mkdir(parents=True)
        os.chmod(sym_dir, 0o755)
        real_cfg = sym_dir / "config.toml"
        real_cfg.write_text(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n',
            encoding="utf-8",
        )
        os.chmod(real_cfg, 0o600)
        xdg_dir = self.home / ".config" / "borgdrive"
        xdg_cfg = xdg_dir / "config.toml"
        if xdg_cfg.exists():
            xdg_cfg.unlink()
        os.symlink(real_cfg, xdg_cfg)
        extra_src = self.home / "Notes"
        extra_src.mkdir(mode=0o700)
        self.write_passfile({"docs": "xdg_secret", "notes": "notes_sec"})
        r_init = self.run_bd(
            ["init", "notes", str(extra_src)],
            umask_val=0o022,
        )
        self.assertEqual(r_init.returncode, 0, r_init.stderr)
        self.assertTrue(xdg_cfg.is_symlink())
        self.assertIn("[repos.notes]", real_cfg.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(sym_dir.lstat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(xdg_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((xdg_dir / "pass.toml").lstat().st_mode), 0o600)

    def test_strict_passfile_and_parent_permissions(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        pf = self.write_passfile({"docs": "sec"}, mode=0o640)
        r_640 = self.run_bd(["list"])
        self.assertEqual(r_640.returncode, 1)
        self.assertIn("unsafe mode", r_640.stderr)
        os.chmod(pf, 0o400)
        r_400 = self.run_bd(["list"])
        self.assertEqual(r_400.returncode, 0, r_400.stderr)
        os.chmod(pf, 0o600)
        os.chmod(pf.parent, 0o770)
        r_p770 = self.run_bd(["list"])
        self.assertEqual(r_p770.returncode, 1)
        self.assertIn("passfile directory", r_p770.stderr)
        os.chmod(pf.parent, 0o700)
        real_sec = self.root / "real_pass.toml"
        real_sec.write_text("docs = 'sec'\n", encoding="utf-8")
        os.chmod(real_sec, 0o600)
        pf.unlink()
        os.symlink(real_sec, pf)
        r_sym_pf = self.run_bd(["list"])
        self.assertEqual(r_sym_pf.returncode, 1)
        self.assertIn("refusing symlink for passfile", r_sym_pf.stderr)
        pf.unlink()
        sec_parent_real = self.root / "sec_dir"
        sec_parent_real.mkdir(mode=0o700)
        sec_in_real = sec_parent_real / "pass.toml"
        sec_in_real.write_text("docs = 'sec'\n", encoding="utf-8")
        os.chmod(sec_in_real, 0o600)
        sym_parent = self.root / "sym_parent"
        os.symlink(sec_parent_real, sym_parent)
        ext_cfg = self.root / "cfg_sym_parent.toml"
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            f'passphrase_file = "{sym_parent / "pass.toml"}"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n',
            path=ext_cfg,
        )
        r_sym_p = self.run_bd(["list"], extra_env={"BORGDRIVE_CONFIG": str(ext_cfg)})
        self.assertEqual(r_sym_p.returncode, 1)
        self.assertIn("refusing symlink", r_sym_p.stderr)
        nested_sub = sym_parent / "nested"
        (sec_parent_real / "nested").mkdir(mode=0o700)
        anc_pf = sec_parent_real / "nested" / "pass.toml"
        anc_pf.write_text("docs = 'sec'\n", encoding="utf-8")
        os.chmod(anc_pf, 0o600)
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            f'passphrase_file = "{nested_sub / "pass.toml"}"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n',
            path=ext_cfg,
        )
        if os.getuid() == 0:
            os.lchown(sym_parent, 1000, 1000)
        r_anc = self.run_bd(["list"], extra_env={"BORGDRIVE_CONFIG": str(ext_cfg)})
        self.assertEqual(r_anc.returncode, 1)
        self.assertIn("refusing symlinked ancestor", r_anc.stderr)


class TestLockingBrokenPipeVerifyPruneAndClones(BlackBoxHarness):
    def test_flock_contention_and_status_running(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        state_dir = self.home / ".local" / "state" / "borgdrive"
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        lock_file = state_dir / "lock"
        lock_fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r_line = self.run_bd(["status", "--line"])
            self.assertEqual(r_line.returncode, 0)
            self.assertEqual(r_line.stdout.strip(), "running")
            r_full = self.run_bd(["status"])
            self.assertEqual(r_full.returncode, 0)
            self.assertIn("state: running", r_full.stdout)
            for cmd in ([], ["init"], ["check"], ["eject", "d1"], ["extract", "docs", "-i", "-y"]):
                r_busy = self.run_bd(cmd)
                self.assertEqual(r_busy.returncode, 1, f"expected lock busy for {cmd}")
                self.assertIn("lock busy", r_busy.stderr)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    def test_broken_pipe_terminates_borg_child(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        pid_file = self.root / "borg_hang.pid"
        self.write_shim_cfg({"list_stream_hang": True, "list_pid_file": str(pid_file)})
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        t0 = time.monotonic()
        proc = subprocess.Popen(
            [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), "list", "docs::snap-1"],
            env=self.base_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        first_line = proc.stdout.readline()
        self.assertIn(b"file_0000.txt", first_line)
        proc.stdout.close()
        err_bytes = proc.stderr.read()
        proc.stderr.close()
        rc = proc.wait(timeout=8.0)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 0, err_bytes.decode("utf-8", errors="replace"))
        self.assertEqual(err_bytes, b"")
        self.assertLess(elapsed, 6.0)
        self.assertTrue(pid_file.exists())
        borg_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(borg_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, "borg child survived BrokenPipe")

    def test_verify_before_prune_fault_seams(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        ssh_url = "ssh://backup@nas.lan/srv/borg/docs"
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[ssh]\n"
            'nas = "ssh://backup@nas.lan/srv/borg"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
            "keep = { daily = 7 }\n"
        )
        self.write_passfile({"docs": "sec"})
        self.write_shim_cfg({"create_nfiles": 0})
        self.clear_shim_logs()
        r_zero = self.run_bd([])
        self.assertEqual(r_zero.returncode, 1)
        self.assertIn("0 regular files", r_zero.stderr)
        subs_zero = [c["sub"] for c in self.read_shim_logs()]
        self.assertNotIn("prune", subs_zero)
        self.assertNotIn("compact", subs_zero)
        self.write_shim_cfg({"create_rc": 107, "create_nfiles": 2, "verify_rc": 0})
        self.clear_shim_logs()
        r_107 = self.run_bd([])
        self.assertEqual(r_107.returncode, 1)
        self.assertIn("prune skipped", r_107.stdout)
        subs_107 = [c["sub"] for c in self.read_shim_logs()]
        self.assertIn("check", subs_107)
        self.assertNotIn("prune", subs_107)
        self.write_shim_cfg({
            "create_rc": 0,
            "create_nfiles": 2,
            "create_arch_name": "snap-[1]*?",
            "verify_rc": 2,
            "verify_err": "archive manifest corrupted\n",
        })
        self.clear_shim_logs()
        r_vfail = self.run_bd([])
        self.assertEqual(r_vfail.returncode, 1)
        logs_vf = self.read_shim_logs()
        chk_calls = [c for c in logs_vf if c["sub"] == "check"]
        self.assertEqual(len(chk_calls), 1)
        self.assertIn("snap-[[]1[]][*][?]", chk_calls[0]["args"])
        self.assertNotIn("prune", [c["sub"] for c in logs_vf])
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[ssh]\n"
            'nas = "ssh://backup@nas.lan/srv/borg"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["nas"]\n'
            "keep = { daily = 7 }\n"
        )
        for drop_rc, drop_err, exp_real in (
            (80, "Connection timed out\n", False),
            (81, "Connection reset by peer\n", True),
            (87, "Broken pipe\n", True),
        ):
            self.write_shim_cfg({
                "default_key": "sec",
                "create_rc": 0,
                "create_nfiles": 3,
                "verify_rc_by_url": {ssh_url: drop_rc},
                "verify_err_by_url": {ssh_url: drop_err},
            })
            self.clear_shim_logs()
            r_drop = self.run_bd([])
            self.assertEqual(r_drop.returncode, 1)
            self.assertIn("not verified (connection dropped)", r_drop.stderr)
            self.assertNotIn("prune", [c["sub"] for c in self.read_shim_logs()])
            hist_p = self.home / ".local" / "state" / "borgdrive" / "history.jsonl"
            last_rec = json.loads(hist_p.read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(last_rec["has_real_error"], exp_real)
            self.assertEqual(last_rec["results"]["docs"]["nas"]["status"], "not_verified")

    def test_usb_repo_id_clone_refusal(self) -> None:
        mp1 = self.mount_usb("d1", source="/dev/sdb1", dev_id="8:17")
        mp2 = self.mount_usb("d2", source="/dev/sdc1", dev_id="8:33")
        dup_rid = "a" * 64
        self.make_local_repo(mp1, "docs", rid=dup_rid, key_val="sec")
        self.make_local_repo(mp2, "docs", rid=dup_rid, key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["usb"]\n'
        )
        self.write_passfile({"docs": "sec"})
        for cmd in ([], ["init"], ["check"], ["pass-change", "docs"]):
            self.clear_shim_logs()
            res = self.run_bd(cmd)
            self.assertEqual(res.returncode, 1)
            self.assertIn("cloned Borg repository ID", res.stderr)
            self.assertNotIn("create", [c["sub"] for c in self.read_shim_logs()])
        self.mountinfo.write_text("", encoding="utf-8")
        self.mount_usb("d2", source="/dev/sdc1", dev_id="8:33")
        state_dir = self.home / ".local" / "state" / "borgdrive"
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        pinned = {
            "ts": 1700000000,
            "iso": "2023-11-14T22:13:20Z",
            "op": "init",
            "repo_ids": {"docs": {"d1": dup_rid}},
        }
        (state_dir / "history.jsonl").write_text(json.dumps(pinned) + "\n", encoding="utf-8")
        res_unmounted = self.run_bd([])
        self.assertEqual(res_unmounted.returncode, 1)
        self.assertIn("cloned Borg repository ID", res_unmounted.stderr)


class TestHistoryStateAndCompaction(BlackBoxHarness):
    def _append_filler_lines(self, hist_p: Path, count: int) -> None:
        hist_p.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(hist_p.parent, 0o700)
        filler = json.dumps({
            "ts": 1700000100,
            "iso": "2023-11-14T22:15:00Z",
            "scope": "aux",
            "rc": 0,
            "has_real_error": False,
            "results": {"aux": {"d1": {"status": "ok", "archive": "a1"}}},
        })
        with hist_p.open("a", encoding="utf-8") as hf:
            for _ in range(count):
                hf.write(filler + "\n")
        os.chmod(hist_p, 0o600)

    def test_check_and_nonfresh_init_do_not_mask_errors_across_compaction(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        aux_src = self.home / "Aux"
        aux_src.mkdir(mode=0o700)
        (aux_src / "f.txt").write_text("x\n", encoding="utf-8")
        self.make_local_repo(mp, "aux", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
            "[repos.aux]\n"
            f'paths = ["{aux_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec", "aux": "sec"})
        self.write_shim_cfg({"create_rc": 2, "create_err": "disk error\n"})
        r_fail = self.run_bd(["docs"])
        self.assertEqual(r_fail.returncode, 1)
        self.write_shim_cfg({"check_rc": 0})
        self.assertEqual(self.run_bd(["check", "docs"]).returncode, 0)
        self.assertEqual(self.run_bd(["init"]).returncode, 0)
        hist_p = self.home / ".local" / "state" / "borgdrive" / "history.jsonl"
        self._append_filler_lines(hist_p, 2005)
        self.assertEqual(self.run_bd(["check", "aux"]).returncode, 0)
        lines_after = hist_p.read_text(encoding="utf-8").splitlines()
        self.assertLess(len(lines_after), 1050)
        st_after_bk = self.run_bd(["status", "--line"])
        self.assertEqual(st_after_bk.stdout.strip(), "error")
        self.write_shim_cfg({"create_rc": 0, "create_nfiles": 2, "verify_rc": 0})
        self.assertEqual(self.run_bd(["docs"]).returncode, 0)
        self.write_shim_cfg({"check_rc": 2, "check_err": "TAMPERED DATA CHUNK\n"})
        self.assertEqual(self.run_bd(["check", "docs"]).returncode, 1)
        self.write_shim_cfg({"create_rc": 0, "create_nfiles": 2, "verify_rc": 0})
        self.assertEqual(self.run_bd(["init"]).returncode, 0)
        self.assertEqual(self.run_bd(["docs"]).returncode, 0)
        self._append_filler_lines(hist_p, 2005)
        self.write_shim_cfg({"check_rc": 0})
        self.assertEqual(self.run_bd(["check", "aux"]).returncode, 0)
        st_after_dmg = self.run_bd(["status", "--line"])
        self.assertEqual(st_after_dmg.stdout.strip(), "error")

    def test_fresh_init_clears_damaged_without_resurrection_after_compaction(self) -> None:
        mp = self.mount_usb("d1")
        rdir, _ = self.make_local_repo(mp, "docs", rid="1" * 64, key_val="sec")
        aux_src = self.home / "Aux"
        aux_src.mkdir(mode=0o700)
        (aux_src / "f.txt").write_text("x\n", encoding="utf-8")
        self.make_local_repo(mp, "aux", rid="2" * 64, key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
            "[repos.aux]\n"
            f'paths = ["{aux_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec", "aux": "sec"})
        self.write_shim_cfg({"check_rc": 2, "check_err": "CRC mismatch\n"})
        self.assertEqual(self.run_bd(["check", "docs"]).returncode, 1)
        self.assertEqual(self.run_bd(["status", "--line"]).stdout.strip(), "error")
        shutil.rmtree(rdir)
        self.write_shim_cfg({"init_rid_by_url": {str(rdir): "3" * 64}, "check_rc": 0})
        self.assertEqual(self.run_bd(["init"]).returncode, 0)
        hist_p = self.home / ".local" / "state" / "borgdrive" / "history.jsonl"
        self._append_filler_lines(hist_p, 2005)
        self.assertEqual(self.run_bd(["check", "aux"]).returncode, 0)
        self.assertLess(len(hist_p.read_text(encoding="utf-8").splitlines()), 1050)
        self.mountinfo.write_text("", encoding="utf-8")
        st_clean = self.run_bd(["status", "--line"])
        self.assertEqual(st_clean.returncode, 0)
        self.assertEqual(st_clean.stdout.strip(), "never (docs)")

    def test_lock_word_boundary_check_classification(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        self.write_shim_cfg({
            "check_rc": 2,
            "check_err": "corrupt datablock in block 7 (clock skew)\n",
        })
        r_dmg = self.run_bd(["check", "docs"])
        self.assertEqual(r_dmg.returncode, 1)
        self.assertIn("check failed", r_dmg.stdout)
        hist_p = self.home / ".local" / "state" / "borgdrive" / "history.jsonl"
        rec_dmg = json.loads(hist_p.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(rec_dmg["results"]["docs"]["d1"]["status"], "damaged")
        hist_p.unlink()
        self.write_shim_cfg({
            "check_rc": 2,
            "check_err": "Failed to create/acquire the lock on repo\n",
        })
        r_op = self.run_bd(["check", "docs"])
        self.assertEqual(r_op.returncode, 1)
        self.assertIn("check error", r_op.stdout)
        rec_op = json.loads(hist_p.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(rec_op["results"]["docs"]["d1"]["status"], "error")
        self.assertEqual(self.run_bd(["init"]).returncode, 0)
        self.mountinfo.write_text("", encoding="utf-8")
        self.assertEqual(self.run_bd(["status", "--line"]).stdout.strip(), "never (docs)")

    def test_status_line_priority_order_with_synthetic_clock(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[ssh]\n"
            'nas = "ssh://backup@nas.lan/srv/borg"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1", "nas"]\n'
        )
        self.write_passfile({"docs": "sec"})
        now_base = 1750000000
        st_need = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base)},
        )
        self.assertEqual(st_need.stdout.strip(), "needs backup (d1)")
        self.mountinfo.write_text("", encoding="utf-8")
        st_never = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base)},
        )
        self.assertEqual(st_never.stdout.strip(), "never (docs)")
        self.mount_usb("d1")
        self.write_shim_cfg({
            "default_key": "sec",
            "create_rc_by_url": {"ssh://backup@nas.lan/srv/borg/docs": 80},
            "create_err_by_url": {
                "ssh://backup@nas.lan/srv/borg/docs": "Connection timed out\n"
            },
        })
        r_partial = self.run_bd([], extra_env={"BORGDRIVE_NOW": str(now_base)})
        self.assertEqual(r_partial.returncode, 1)
        st_ov_never = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base + 10)},
        )
        self.assertEqual(st_ov_never.stdout.strip(), "overdue never (docs:nas)")
        self.write_shim_cfg({"default_key": "sec"})
        r_full = self.run_bd([], extra_env={"BORGDRIVE_NOW": str(now_base + 20)})
        self.assertEqual(r_full.returncode, 0, r_full.stderr)
        st_ok_d1 = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base + 30)},
        )
        self.assertEqual(st_ok_d1.stdout.strip(), "ok (d1)")
        self.mountinfo.write_text("", encoding="utf-8")
        st_ok_0d = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base + 30)},
        )
        self.assertEqual(st_ok_0d.stdout.strip(), "ok 0d")
        st_ov_15d = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base + 20 + 15 * 86400)},
        )
        self.assertEqual(st_ov_15d.stdout.strip(), "overdue 15d (docs)")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
            "archive = false\n"
        )
        st_paused = self.run_bd(
            ["status", "--line"],
            extra_env={"BORGDRIVE_NOW": str(now_base + 30)},
        )
        self.assertEqual(st_paused.stdout.strip(), "paused")


class TestRoInitPassChangeExtractAndEject(BlackBoxHarness):
    def test_ro_usb_init_bypass_lock_preserves_segment_size(self) -> None:
        mp = self.mount_usb("d1", ro=False)
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        r_fresh = self.run_bd(["init"])
        self.assertEqual(r_fresh.returncode, 0, r_fresh.stderr)
        cfg_file = mp / "docs" / "config"
        self.assertIn("max_segment_size = 52428800", cfg_file.read_text(encoding="utf-8"))
        custom_txt = cfg_file.read_text(encoding="utf-8").replace("52428800", "104857600")
        cfg_file.write_text(custom_txt, encoding="utf-8")
        self.mountinfo.write_text("", encoding="utf-8")
        self.mount_usb("d1", ro=True)
        self.clear_shim_logs()
        r_ro = self.run_bd(["init"])
        self.assertEqual(r_ro.returncode, 0, r_ro.stderr)
        self.assertIn("already initialized", r_ro.stdout)
        logs = self.read_shim_logs()
        subs = [c["sub"] for c in logs]
        self.assertNotIn("config", subs)
        list_calls = [c for c in logs if c["sub"] == "list"]
        self.assertTrue(list_calls)
        self.assertIn("--bypass-lock", list_calls[0]["args"])
        self.assertIn("max_segment_size = 104857600", cfg_file.read_text(encoding="utf-8"))

    def _run_pass_change_pty(self, new_pass: str) -> tuple[int, str]:
        master_fd, slave_fd = pty.openpty()

        def _setup_ctty() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            [PY_BIN, "-I", "-B", "-W", "error", str(BORGDRIVE), "pass-change", "docs"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=self.base_env(),
            cwd=str(self.root),
            preexec_fn=_setup_ctty,
            close_fds=True,
        )
        os.close(slave_fd)
        collected = bytearray()
        prompts_answered = 0
        try:
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master_fd], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    collected.extend(chunk)
                    text_so_far = collected.decode("utf-8", errors="replace")
                    if prompts_answered == 0 and "new passphrase for docs:" in text_so_far:
                        os.write(master_fd, (new_pass + "\n").encode("utf-8"))
                        prompts_answered = 1
                    elif prompts_answered == 1 and "confirm new passphrase" in text_so_far:
                        os.write(master_fd, (new_pass + "\n").encode("utf-8"))
                        prompts_answered = 2
                elif proc.poll() is not None:
                    break
            rc = proc.wait(timeout=10.0)
        finally:
            os.close(master_fd)
        return rc, collected.decode("utf-8", errors="replace")

    def test_pass_change_tty_signal_deferral_own_pgrp_and_rollback(self) -> None:
        mp = self.mount_usb("d1")
        rdir, _ = self.make_local_repo(mp, "docs", key_val="old_pass")
        nas1 = "ssh://backup@nas1.lan/srv/borg/docs"
        nas2 = "ssh://backup@nas2.lan/srv/borg/docs"
        st_data = json.loads(self.shim_state_p.read_text(encoding="utf-8"))
        st_data["keys"][nas1] = "old_pass"
        st_data["keys"][nas2] = "old_pass"
        self.shim_state_p.write_text(json.dumps(st_data), encoding="utf-8")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[ssh]\n"
            'nas1 = "ssh://backup@nas1.lan/srv/borg"\n'
            'nas2 = "ssh://backup@nas2.lan/srv/borg"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1", "nas1", "nas2"]\n'
        )
        pf = self.write_passfile({"docs": "old_pass"})
        self.write_shim_cfg({"key_send_sig_by_url": {nas1: "SIGINT"}})
        self.clear_shim_logs()
        rc_sig, out_sig = self._run_pass_change_pty("new_pass_1")
        self.assertEqual(rc_sig, 130, out_sig)
        self.assertIn("rotated passphrase for docs across 3 target(s)", out_sig)
        self.assertIn("new_pass_1", pf.read_text(encoding="utf-8"))
        key_calls = [c for c in self.read_shim_logs() if c["sub"] == "key"]
        self.assertEqual(len(key_calls), 3)
        for kc in key_calls:
            self.assertTrue(kc["own_pgrp"], f"expected own_pgrp on {kc}")
            if "ssh://" in " ".join(kc["args"]):
                self.assertIn("BatchMode=yes", str(kc["borg_rsh"]))
        self.write_shim_cfg({
            "key_rotate_by_url": {
                nas1: {"rc": 0, "apply_new": True},
                nas2: {"rc": 80, "apply_new": True, "err": "Connection reset\n"},
            }
        })
        self.clear_shim_logs()
        rc_rb, out_rb = self._run_pass_change_pty("new_pass_2")
        self.assertEqual(rc_rb, 1, out_rb)
        self.assertIn("rolled back [nas1, nas2]", out_rb)
        self.assertIn("new_pass_1", pf.read_text(encoding="utf-8"))
        rb_calls = [
            c for c in self.read_shim_logs()
            if c["sub"] == "key" and c["new_pass"] == "new_pass_1"
        ]
        rb_urls = [c["args"][-1] for c in rb_calls]
        self.assertEqual(rb_urls, [nas2, nas1])
        self.write_shim_cfg({
            "key_rotate_by_url": {
                nas1: {"rc": 0, "apply_new": True},
                nas2: {
                    "rc": 80,
                    "apply_new": False,
                    "activate_probe_drop": True,
                    "err": "Connection timed out\n",
                },
            }
        })
        self.clear_shim_logs()
        rc_unk, out_unk = self._run_pass_change_pty("new_pass_3")
        self.assertEqual(rc_unk, 1, out_unk)
        self.assertIn("state unverified on [nas2]", out_unk)
        self.assertIn("new_pass_1", pf.read_text(encoding="utf-8"))
        st_final = json.loads(self.shim_state_p.read_text(encoding="utf-8"))
        self.assertEqual(st_final["keys"][str(rdir)], "new_pass_1")

    def test_extract_pp_literal_fallback_warning_and_multiroot_inplace(self) -> None:
        mp = self.mount_usb("d1")
        rdir, _ = self.make_local_repo(mp, "docs", key_val="sec")
        nas_url = "ssh://backup@nas.lan/srv/borg/docs"
        notes_src = self.home / "Notes"
        notes_src.mkdir(mode=0o700)
        restore_dir = self.root / "restore"
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            f'restore_path = "{restore_dir}"\n'
            "[ssh]\n"
            'nas = "ssh://backup@nas.lan/srv/borg"\n'
            "[repos.docs]\n"
            f'paths = ["{notes_src}", "{self.docs_src}"]\n'
            'targets = ["d1", "nas"]\n'
        )
        self.write_passfile({"docs": "sec"})
        self.write_shim_cfg({
            "default_key": "sec",
            "extract_rules": {
                str(rdir): {"rc": 2, "err": "USB read I/O error\n", "files": {}},
                nas_url: {
                    "rc": 0,
                    "files": {"Documents/report[1]*?.txt": "from_nas\n"},
                },
            },
        })
        self.clear_shim_logs()
        r_fb = self.run_bd(["extract", "docs", "--path", "Documents/report[1]*?.txt"])
        self.assertEqual(r_fb.returncode, 1, r_fb.stderr)
        self.assertIn("primary d1::", r_fb.stderr)
        self.assertIn("restored fallback nas::", r_fb.stderr)
        ex_calls = [c for c in self.read_shim_logs() if c["sub"] == "extract"]
        self.assertEqual(len(ex_calls), 2)
        self.assertIn("pp:Documents/report[1]*?.txt", ex_calls[0]["args"])
        self.write_shim_cfg({
            "default_key": "sec",
            "extract_rules": {
                f"{rdir}|Notes": {
                    "rc": 1,
                    "err": "Include pattern 'pp:Notes' never matched\n",
                    "files": {},
                },
                f"{rdir}|Documents": {
                    "rc": 0,
                    "files": {"Documents/restored_in_place.txt": "live_ok\n"},
                },
            },
        })
        r_ip = self.run_bd(["extract", "docs", "-i", "-y"])
        self.assertEqual(r_ip.returncode, 1, r_ip.stderr)
        self.assertIn("folder 'Notes' not present", r_ip.stderr)
        self.assertTrue((self.docs_src / "restored_in_place.txt").is_file())

    def _reset_eject_tree(self) -> None:
        shutil.rmtree(self.sys_block)
        shutil.rmtree(self.dev_dir)
        self.sys_block.mkdir(mode=0o755)
        self.dev_dir.mkdir(mode=0o755)
        self.mountinfo.write_text("", encoding="utf-8")
        ud_log = self.dump_dir / "udisksctl.jsonl"
        if ud_log.exists():
            ud_log.unlink()

    def test_luks_eject_fail_closed_matrix(self) -> None:
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self._reset_eject_tree()
        (self.dev_dir / "mapper").mkdir(mode=0o755)
        (self.dev_dir / "dm-0").write_text("", encoding="utf-8")
        os.symlink("../dm-0", self.dev_dir / "mapper" / "luks-d1")
        (self.dev_dir / "sdb").write_text("", encoding="utf-8")
        (self.dev_dir / "sdb1").write_text("", encoding="utf-8")
        dm0 = self.sys_block / "dm-0"
        (dm0 / "dm").mkdir(parents=True)
        (dm0 / "dm" / "uuid").write_text("CRYPT-LUKS2-0123456789abcdef-d1\n", encoding="utf-8")
        (dm0 / "slaves").mkdir()
        usb_part = self.root / "devices" / "pci0" / "usb1" / "sdb" / "sdb1"
        usb_part.mkdir(parents=True)
        os.symlink(usb_part, self.sys_block / "sdb1")
        os.symlink(usb_part, dm0 / "slaves" / "sdb1")
        self.mount_usb("d1", source="/dev/mapper/luks-d1", dev_id="253:0")
        r_ok = self.run_bd(["eject", "d1"])
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        ud_calls = [d["args"] for d in self.read_tool_dumps("udisksctl")]
        self.assertEqual(
            ud_calls,
            [
                ["unmount", "-b", "/dev/mapper/luks-d1"],
                ["lock", "-b", str(self.dev_dir / "sdb1")],
                ["power-off", "-b", str(self.dev_dir / "sdb")],
            ],
        )
        (dm0 / "dm" / "uuid").write_text("LVM-vg0-lv0\n", encoding="utf-8")
        (self.dump_dir / "udisksctl.jsonl").unlink()
        r_lvm = self.run_bd(["eject", "d1"])
        self.assertEqual(r_lvm.returncode, 1)
        self.assertIn("non-LUKS device-mapper", r_lvm.stderr)
        self.assertEqual(self.read_tool_dumps("udisksctl"), [])
        (dm0 / "dm" / "uuid").write_text("CRYPT-LUKS2-nested\n", encoding="utf-8")
        (dm0 / "slaves" / "sdb1").unlink()
        for bad_slave in ("dm-1", "md0"):
            os.symlink(usb_part, dm0 / "slaves" / bad_slave)
            r_nest = self.run_bd(["eject", "d1"])
            self.assertEqual(r_nest.returncode, 1)
            self.assertIn("nested mapper/RAID", r_nest.stderr)
            self.assertEqual(self.read_tool_dumps("udisksctl"), [])
            (dm0 / "slaves" / bad_slave).unlink()
        os.symlink(usb_part, dm0 / "slaves" / "sdb1")
        os.symlink(usb_part, dm0 / "slaves" / "sdc1")
        r_multi = self.run_bd(["eject", "d1"])
        self.assertEqual(r_multi.returncode, 1)
        self.assertIn("multi-device mapper", r_multi.stderr)
        self.assertEqual(self.read_tool_dumps("udisksctl"), [])
        self._reset_eject_tree()
        self.mount_usb("d1", source="/dev/sdb1", root="/subbind")
        r_bind = self.run_bd(["eject", "d1"])
        self.assertEqual(r_bind.returncode, 1)
        self.assertIn("bind mount", r_bind.stderr)
        self.assertEqual(self.read_tool_dumps("udisksctl"), [])


class TestV020UXGuardsStreamingAndEditDrafts(BlackBoxHarness):
    def test_selfcheck_help_and_readme_parity(self) -> None:
        r_help = self.run_bd(["--help"])
        self.assertEqual(r_help.returncode, 0, r_help.stderr)
        r_sc = self.run_bd(["_selfcheck"])
        self.assertEqual(r_sc.returncode, 0, r_sc.stderr)
        self.assertIn("selfcheck ok", r_sc.stdout)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Security & Scope Boundaries", readme)
        self.assertNotIn("Threat Tier", readme)
        expected_cmds = (
            "init",
            "extract",
            "list",
            "check",
            "pass-change",
            "edit",
            "status",
            "eject",
            "version",
            "help",
        )
        for cmd_w in expected_cmds:
            self.assertIn(cmd_w, r_help.stdout)
        for doc_cmd in (
            "borgdrive init",
            "borgdrive extract --all",
            "borgdrive list",
            "borgdrive check",
            "borgdrive pass-change",
            "borgdrive edit",
            "borgdrive status",
            "borgdrive eject",
        ):
            self.assertIn(doc_cmd, readme)

    def test_include_only_catchalls_allowlists_and_zero_file_gate(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        notes_src = self.home / "Notes"
        notes_src.mkdir(mode=0o700)
        (notes_src / "n.md").write_text("# note\n", encoding="utf-8")
        self.write_passfile({"docs": "sec"})
        bad_patterns = (
            '["*"]',
            '["**"]',
            '["**/*"]',
            '["sh:*"]',
            '["sh:**"]',
            '["fm:*"]',
            '["fm:**"]',
            '["re:.*"]',
            '["re:.+"]',
            '["re:^.*$"]',
            '["re:(?s).*"]',
        )
        for raw_pat in bad_patterns:
            self.write_config(
                f'mount_base = "{self.media}"\n'
                'drives = ["d1"]\n'
                "[repos.docs]\n"
                f'paths = ["{self.docs_src}", "{notes_src}"]\n'
                'targets = ["d1"]\n'
                f"include_only = {raw_pat}\n"
            )
            r_bad = self.run_bd(["status"])
            self.assertEqual(r_bad.returncode, 2, f"expected rc 2 for {raw_pat}")
            self.assertIn("unanchored repo-wide catch-all", r_bad.stderr)
        good_patterns = (
            '["Notes/**", "*.txt"]',
            '["~/Notes/**", "Documents/*.txt"]',
            "['re:\\.md$']",
        )
        for ok_pat in good_patterns:
            self.write_config(
                f'mount_base = "{self.media}"\n'
                'drives = ["d1"]\n'
                "[repos.docs]\n"
                f'paths = ["{self.docs_src}", "{notes_src}"]\n'
                'targets = ["d1"]\n'
                f"include_only = {ok_pat}\n"
            )
            r_ok = self.run_bd(["status"])
            self.assertEqual(r_ok.returncode, 0, f"{ok_pat}: {r_ok.stderr}")
        self.write_shim_cfg({
            "dryrun_events": [
                {"type": "file_status", "status": "x", "path": "Documents/note.txt"},
                {"type": "file_status", "status": "-", "path": "Notes"},
            ]
        })
        self.clear_shim_logs()
        r_zero = self.run_bd([])
        self.assertEqual(r_zero.returncode, 1)
        self.assertIn("kept 0 files (refusing empty backup)", r_zero.stderr)
        create_calls = [c for c in self.read_shim_logs() if c["sub"] == "create"]
        self.assertEqual(len(create_calls), 1)
        self.assertIn("--dry-run", create_calls[0]["args"])
        self.write_shim_cfg({
            "dryrun_events": [
                {"type": "file_status", "status": "-", "path": "Notes/n.md"},
            ]
        })
        self.clear_shim_logs()
        r_match = self.run_bd([])
        self.assertEqual(r_match.returncode, 0, r_match.stderr)
        create_ok = [c for c in self.read_shim_logs() if c["sub"] == "create"]
        self.assertEqual(len(create_ok), 2)

    def test_extract_bare_rc2_and_extract_all_confirmations(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        restore_dir = self.root / "restore_all"
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            f'restore_path = "{restore_dir}"\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        for bare_args in (["extract"], ["extract", "-y"], ["extract", "-i"]):
            r_bare = self.run_bd(bare_args)
            self.assertEqual(r_bare.returncode, 2, f"expected rc 2 for {bare_args}")
        self.clear_shim_logs()
        r_devnull = self.run_bd(["extract", "--all"])
        self.assertEqual(r_devnull.returncode, 1)
        self.assertIn("requires -y/--yes", r_devnull.stderr)
        r_piped = self.run_bd(["extract", "--all"], stdin_data="y\n")
        self.assertEqual(r_piped.returncode, 1)
        self.assertIn("requires -y/--yes", r_piped.stderr)
        self.assertNotIn("extract", [c["sub"] for c in self.read_shim_logs()])
        rc_no, out_no = self.run_bd_pty_prompt(["extract", "--all"], reply="n\n")
        self.assertEqual(rc_no, 1, out_no)
        self.assertIn("extract all configured repositories", out_no)
        self.assertFalse(restore_dir.exists())
        rc_yes, out_yes = self.run_bd_pty_prompt(["extract", "--all"], reply="y\n")
        self.assertEqual(rc_yes, 0, out_yes)
        self.assertIn("extracted docs", out_yes)
        shutil.rmtree(restore_dir)
        r_yes_flag = self.run_bd(["extract", "--all", "-y"])
        self.assertEqual(r_yes_flag.returncode, 0, r_yes_flag.stderr)
        self.assertIn("extracted docs", r_yes_flag.stdout)
        rc_ip, out_ip = self.run_bd_pty_prompt(["extract", "--all", "-i"], reply="y\n")
        self.assertEqual(rc_ip, 0, out_ip)
        self.assertEqual(out_ip.count("[y/N]:"), 1)
        self.assertIn("overwrite live files in-place", out_ip)

    def test_extract_inplace_multitarget_fallback_and_local_halts(self) -> None:
        mp1 = self.mount_usb("d1", source="/dev/sdb1", dev_id="8:17")
        mp2 = self.mount_usb("d2", source="/dev/sdc1", dev_id="8:33")
        r1, _ = self.make_local_repo(mp1, "docs", rid="1" * 64, key_val="sec")
        r2, _ = self.make_local_repo(mp2, "docs", rid="2" * 64, key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1", "d2"]\n'
        )
        self.write_passfile({"docs": "sec"})
        self.write_shim_cfg({
            "archives_by_url": {
                str(r1): [{"name": "snap-d1", "time": "2026-03-02T00:00:00+00:00"}],
                str(r2): [{"name": "snap-d2", "time": "2026-03-01T00:00:00+00:00"}],
            },
            "extract_rules": {
                str(r1): {"rc": 2, "err": "USB segment read error\n", "files": {}},
                str(r2): {
                    "rc": 0,
                    "files": {"Documents/from_d2.txt": "fallback_ok\n"},
                },
            },
        })
        self.clear_shim_logs()
        r_fb = self.run_bd(["extract", "docs", "-i", "-y"])
        self.assertEqual(r_fb.returncode, 1, r_fb.stderr)
        self.assertIn("primary d1::snap-d1 failed", r_fb.stderr)
        self.assertIn("restored fallback d2::snap-d2", r_fb.stderr)
        self.assertIn("extracted docs (d2::snap-d2) in-place", r_fb.stdout)
        self.assertEqual(
            (self.docs_src / "from_d2.txt").read_text(encoding="utf-8"),
            "fallback_ok\n",
        )
        self.assertEqual(
            len([c for c in self.read_shim_logs() if c["sub"] == "extract"]),
            2,
        )
        self.write_shim_cfg({
            "archives_by_url": {
                str(r1): [{"name": "snap-d1", "time": "2026-03-02T00:00:00+00:00"}],
                str(r2): [{"name": "snap-d2", "time": "2026-03-01T00:00:00+00:00"}],
            },
            "extract_rules": {
                str(r1): {
                    "rc": 1,
                    "err": "Include pattern 'pp:Documents/missing.txt' never matched\n",
                    "files": {},
                },
                str(r2): {"rc": 0, "files": {"Documents/missing.txt": "wrong\n"}},
            },
        })
        self.clear_shim_logs()
        r_nm = self.run_bd([
            "extract",
            "docs",
            "-i",
            "-y",
            "--path",
            "Documents/missing.txt",
        ])
        self.assertEqual(r_nm.returncode, 1)
        self.assertIn("matched no files in docs (d1::snap-d1)", r_nm.stderr)
        self.assertEqual(
            len([c for c in self.read_shim_logs() if c["sub"] == "extract"]),
            1,
        )
        blocker = self.root / "not_a_dir"
        blocker.write_text("file\n", encoding="utf-8")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1", "d2"]\n'
            "[repos.docs]\n"
            f'paths = ["{blocker / "Documents"}"]\n'
            'targets = ["d1", "d2"]\n'
        )
        self.clear_shim_logs()
        r_loc = self.run_bd(["extract", "docs", "-i", "-y"])
        self.assertEqual(r_loc.returncode, 1)
        self.assertIn("cannot create destination directory", r_loc.stderr)
        self.assertNotIn("restored fallback", r_loc.stderr)
        self.assertEqual(
            len([c for c in self.read_shim_logs() if c["sub"] == "extract"]),
            0,
        )

    def test_archive_size_and_duration_telemetry_and_missing_keys(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_passfile({"docs": "sec"})
        self.write_shim_cfg({
            "create_arch_name": "snap-full",
            "create_dedup_size": 14200000,
            "create_unique_csize": 4800000000,
        })
        r_full = self.run_bd([])
        self.assertEqual(r_full.returncode, 0, r_full.stderr)
        self.assertRegex(
            r_full.stdout,
            r"  \+ d1: ok \(snap-full, \+14\.2 MB, repo 4\.8 GB, [0-9hms]+\)",
        )
        hist_p = self.home / ".local" / "state" / "borgdrive" / "history.jsonl"
        last_rec = json.loads(hist_p.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(last_rec["results"]["docs"]["d1"]["archive"], "snap-full")
        self.write_shim_cfg({
            "create_arch_name": "snap-partial",
            "create_dedup_size": 512,
        })
        r_part = self.run_bd([])
        self.assertEqual(r_part.returncode, 0, r_part.stderr)
        self.assertRegex(
            r_part.stdout,
            r"  \+ d1: ok \(snap-partial, \+512 B, [0-9hms]+\)",
        )
        self.write_shim_cfg({"create_arch_name": "snap-min"})
        r_min = self.run_bd([])
        self.assertEqual(r_min.returncode, 0, r_min.stderr)
        self.assertRegex(
            r_min.stdout,
            r"  \+ d1: ok \(snap-min, [0-9hms]+\)",
        )
        self.write_shim_cfg({
            "create_rc": 107,
            "create_arch_name": "snap-107",
            "create_dedup_size": 2000,
            "create_unique_csize": 9000,
        })
        r_107 = self.run_bd([])
        self.assertEqual(r_107.returncode, 1)
        self.assertRegex(
            r_107.stdout,
            r"  \+ d1: ok \(snap-107, \+2 kB, repo 9 kB, [0-9hms]+; "
            r"file changed, prune skipped\)",
        )

    def test_streaming_stderr_tail_cap_vs_stdout_json_quota(self) -> None:
        mp = self.mount_usb("d1")
        self.make_local_repo(mp, "docs", key_val="sec")
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
            'include_only = ["*.txt"]\n'
        )
        self.write_passfile({"docs": "sec"})
        over_16m = 17 * 1024 * 1024 + 262144
        self.write_shim_cfg({
            "dryrun_stderr_bulk_bytes": over_16m,
            "dryrun_events": [
                {"type": "file_status", "status": "-", "path": "Documents/note.txt"},
            ],
        })
        r_big_dry = self.run_bd([], timeout=30.0)
        self.assertEqual(r_big_dry.returncode, 0, r_big_dry.stderr)
        self.write_shim_cfg({
            "dryrun_stderr_bulk_bytes": 262144,
            "dryrun_rc": 2,
            "dryrun_err": "sentinel dryrun tail error\n",
        })
        r_tail = self.run_bd([])
        self.assertEqual(r_tail.returncode, 1)
        self.assertIn("sentinel dryrun tail error", r_tail.stderr)
        self.write_config(
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        self.write_shim_cfg({"create_stderr_bulk_bytes": over_16m})
        rc_prog, out_prog = self.run_bd_pty_prompt([])
        self.assertEqual(rc_prog, 0, out_prog)
        self.assertIn("+ d1: ok", out_prog)
        self.write_shim_cfg({"list_stdout_bulk_bytes": over_16m})
        r_out_cap = self.run_bd(["list"], timeout=30.0)
        self.assertEqual(r_out_cap.returncode, 1)
        self.assertIn("exceeded 16777216 byte quota", r_out_cap.stderr)

    def test_edit_preserves_0600_draft_on_toml_utf8_and_lock_busy(self) -> None:
        orig_body = (
            f'mount_base = "{self.media}"\n'
            'drives = ["d1"]\n'
            "[repos.docs]\n"
            f'paths = ["{self.docs_src}"]\n'
            'targets = ["d1"]\n'
        )
        cfg_p = self.write_config(orig_body)
        ed_bin = str(self.bin_dir / "editor-shim")
        r_typo = self.run_bd(
            ["edit"],
            extra_env={
                "EDITOR": ed_bin,
                "BD_EDITOR_APPEND": "unknown_field = 42\n",
            },
        )
        self.assertEqual(r_typo.returncode, 2)
        self.assertIn("unknown key(s) in [repos.docs]: unknown_field", r_typo.stderr)
        m_typo = re.search(r"draft preserved at ([^)\n]+)", r_typo.stderr)
        self.assertIsNotNone(m_typo, r_typo.stderr)
        assert m_typo is not None
        draft_typo = Path(m_typo.group(1))
        self.assertTrue(draft_typo.is_file())
        self.assertEqual(stat.S_IMODE(draft_typo.lstat().st_mode), 0o600)
        self.assertIn("unknown_field = 42", draft_typo.read_text(encoding="utf-8"))
        self.assertEqual(cfg_p.read_text(encoding="utf-8"), orig_body)
        draft_typo.unlink()
        r_utf8 = self.run_bd(
            ["edit"],
            extra_env={
                "EDITOR": ed_bin,
                "BD_EDITOR_RAW_HEX": "fffe0a",
            },
        )
        self.assertEqual(r_utf8.returncode, 2)
        self.assertIn("not valid UTF-8", r_utf8.stderr)
        m_utf8 = re.search(r"draft preserved at ([^)\n]+)", r_utf8.stderr)
        self.assertIsNotNone(m_utf8, r_utf8.stderr)
        assert m_utf8 is not None
        draft_utf8 = Path(m_utf8.group(1))
        self.assertTrue(draft_utf8.is_file())
        self.assertEqual(stat.S_IMODE(draft_utf8.lstat().st_mode), 0o600)
        self.assertEqual(draft_utf8.read_bytes(), bytes.fromhex("fffe0a"))
        self.assertEqual(cfg_p.read_text(encoding="utf-8"), orig_body)
        draft_utf8.unlink()
        state_dir = self.home / ".local" / "state" / "borgdrive"
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        lock_fd = os.open(str(state_dir / "lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r_busy = self.run_bd(
                ["edit"],
                extra_env={
                    "EDITOR": ed_bin,
                    "BD_EDITOR_APPEND": "# valid locked edit\n",
                },
            )
            self.assertEqual(r_busy.returncode, 1)
            self.assertIn("lock busy", r_busy.stderr)
            m_busy = re.search(r"draft preserved at ([^)\n]+)", r_busy.stderr)
            self.assertIsNotNone(m_busy, r_busy.stderr)
            assert m_busy is not None
            draft_busy = Path(m_busy.group(1))
            self.assertTrue(draft_busy.is_file())
            self.assertEqual(stat.S_IMODE(draft_busy.lstat().st_mode), 0o600)
            self.assertIn("# valid locked edit", draft_busy.read_text(encoding="utf-8"))
            self.assertEqual(cfg_p.read_text(encoding="utf-8"), orig_body)
            draft_busy.unlink()
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


if __name__ == "__main__":
    unittest.main()
