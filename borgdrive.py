#!/usr/bin/python3 -I
# borgdrive, v0.1.0
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Offline-first CLI mirroring encrypted Borg 1.4.x backups across USB drives.
#
# Priority Stack: 1) Correctness & zero silent data loss  2) Security, privacy
# & host sovereignty  3) Ship & verify before expanding scope  4) Simplicity &
# Python 3.11+ stdlib minimalism  5) Reproducible proof of craft (-W error).
#
# Core Invariants: Standard Borg 1.4 repos (zero lock-in; path-mode extract
# needs no config; extract --all for whole-suite restore); verify exact
# archive before prune; fail-closed allowlists; isolated (-I) execution, never
# leaking passphrases in argv/env; keep live ~/.borg-config (+ .lock) &
# ~/.local/state/borgdrive/history.jsonl intact; sudo only in interactive
# claim (never apt); eject only standalone configured /dev/ drives (refuse
# bind & shared-source mounts; allow standalone btrfs).
#
# Non-Goals & Budget: Locked 7-file repo, single-file stdlib CLI, zero PyPI
# deps, no daemon/cloud/network/GUI, stable ~/.borg-config format, Borg <2.0.
# Decided & Cut: Cut panel for status --line; cut --ask-eject; folded
# SPEC/GUIDE/CHANGELOG/CONTRIBUTING into this header & README.md.

import os
import sys

# Isolated however it was started (a cron line may name the interpreter): no
# module beside this file, and no PYTHON* variable, decides what it imports.
if not sys.flags.isolated and sys.executable and sys.argv and sys.argv[0] and os.path.isfile(sys.argv[0]):
    os.execv(sys.executable, [sys.executable, "-I"] + sys.argv)

# A passphrase handed down in BORG_PASSPHRASE_FD is read here, once: borg reads a
# descriptor to its end, so the first call would get it and the rest nothing.
# Each borg call gets it again through a pipe of its own. The hidden children
# leave it alone (main drops the variable for them).
_INHERITED_PASS = None
_FD_UNREAD = False          # BORG_PASSPHRASE_FD was set but is no readable descriptor; said once warn exists
if "BORG_PASSPHRASE_FD" in os.environ and not (len(sys.argv) > 1 and sys.argv[1].startswith("_")):
    try:
        with os.fdopen(int(os.environ["BORG_PASSPHRASE_FD"]), "rb") as _f:
            _INHERITED_PASS = _f.read().rstrip(b"\n")
    except (ValueError, OSError):
        _FD_UNREAD = True
    del os.environ["BORG_PASSPHRASE_FD"]

# A closed standard descriptor (`backup 2>&-`) would make every write a
# traceback; /dev/null takes its place.
for _fd, _name, _mode in ((0, "stdin", "r"), (1, "stdout", "w"), (2, "stderr", "w")):
    try:
        os.fstat(_fd)
    except OSError:
        _nfd = os.open(os.devnull, os.O_RDWR)
        if _nfd != _fd:
            os.dup2(_nfd, _fd)
            os.close(_nfd)
        setattr(sys, _name, open(_fd, _mode, closefd=False))

import codecs
import contextlib
import fcntl
import grp
import json
import locale
import pwd
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import termios
import time

if sys.version_info < (3, 11):
    sys.stderr.write("borgdrive needs Python 3.11 or newer\n")
    sys.exit(1)


# A file name that is not UTF-8 is printed as the bytes it is: an escape the
# decoder made goes back out as its byte, anything else unencodable as \x...
def _stdio_errors(err):
    if isinstance(err, UnicodeEncodeError):
        out = b""
        for ch in err.object[err.start:err.end]:
            o = ord(ch)
            out += bytes([o - 0xDC00]) if 0xDC80 <= o <= 0xDCFF else ch.encode("ascii", "backslashreplace")
        return out, err.end
    if isinstance(err, UnicodeDecodeError):
        return "".join(chr(0xDC00 + b) for b in err.object[err.start:err.end]), err.end
    raise err


codecs.register_error("borgdrive", _stdio_errors)
for _s in (sys.stdin, sys.stdout, sys.stderr):
    try:
        _s.reconfigure(errors="borgdrive")
    except (AttributeError, ValueError, OSError):
        pass

if not os.environ.get("HOME"):
    sys.stderr.write("HOME is not set, so the config path cannot be resolved; run from a login shell, or set HOME\n")
    sys.exit(1)
HOME = os.environ["HOME"].rstrip("/") or "/"
CONFIG_FILE = HOME + "/.borg-config"

# Repo paths come from your own config, so a repo borg saw at another path was
# moved by you (a rename, a new MOUNT_BASE or label). borg's question about it
# would fail an unattended run; its checks of the repo id and key stay on.
os.environ["BORG_RELOCATED_REPO_ACCESS_IS_OK"] = "yes"
ARCHIVE_NAME = "{now}"          # borg's local date and time, to the second
NOSYS = {"BORG_SHOW_SYSINFO": "no"}   # so borg's last line is its reason, not a system dump

SUBCOMMANDS = ("init", "extract", "list", "check", "claim", "pass-change", "rename", "edit",
               "status", "eject", "version")
HIDDEN = ("_emit-pass", "_pass-names", "_selfcheck", "_validate-config")


## ─── output ──────────────────────────────────────────────────────────
def _out(stream, text):
    try:
        stream.write(text)
        stream.flush()
    except BrokenPipeError:
        # The reader is gone (`| head`): the rest goes nowhere, and the exit
        # keeps the run's own code instead of Python's complaint about the flush.
        devnull = None
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            target_fd = stream.fileno()
            if devnull != target_fd:
                os.dup2(devnull, target_fd)
                os.close(devnull)
                devnull = None
        except (OSError, ValueError):
            if devnull is not None:
                try:
                    os.close(devnull)
                except OSError:
                    pass
    except (OSError, ValueError, AttributeError):
        pass


def say(msg=""):
    _out(sys.stdout, msg + "\n")


def warn(msg):
    St.last_warn = msg
    _out(sys.stderr, msg + "\n")


def die(msg):
    warn(msg)
    sys.exit(1)


def die_usage(msg):
    warn(msg)
    sys.exit(2)


def need(cmd):
    if not shutil.which(cmd):
        die("%s not found; install it first" % cmd)


def _tty(fd):
    try:
        return os.isatty(fd)
    except OSError:
        return False


def _csv(items):
    return ", ".join(items)


def _n(count, noun):
    return "%d %s%s" % (count, noun, "" if count == 1 else "s")


def _color_on():
    return _tty(1) and not os.environ.get("NO_COLOR")


def _c(code, text):
    return "\x1b[%sm%s\x1b[0m" % (code, text) if _color_on() else text


## ─── settings: the baked defaults ~/.borg-config overrides ───────────
def _login_name():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


MOUNT_BASE = "/media/" + _login_name()   # drive d1 is MOUNT_BASE/d1
RESTORE_PATH = HOME + "/Downloads"       # where extract restores a named repo; --all uses RESTORE_PATH/<repo>
SRC_HOME = ""                            # a foreign home (say /home/alice) an in-place restore remaps to yours
REPO_SUBDIR = ""                         # optional folder between the drive and the repo
PASSPHRASE_PATH = ""                     # the passphrase file; "" = asked for once per repo per run
ALL_DRIVES = "d1 d2 d3 d4"               # the drives `backup_drives all` means
KNOWN_SETTINGS = ("MOUNT_BASE", "RESTORE_PATH", "REPO_SUBDIR", "PASSPHRASE_PATH", "ALL_DRIVES", "SRC_HOME")
KEEP_DEFAULTS = {"last": 0, "hourly": 0, "daily": 7, "weekly": 4, "monthly": -1, "yearly": -1}


class Repo:
    """One repo_name block of the config (or a repo found on a drive by name)."""

    def __init__(self, name):
        self.name = name
        self.src = []            # absolute folders, archived under their own names
        self.drives = None       # labels; "all" until the whole file is read
        self.excludes = []
        self.includes = []       # repo-wide include_only globs
        self.finclude = {}       # folder -> include_only_in globs
        self.restore_to = {}     # folder -> parent it restores into
        self.archive = None      # False after `archive no`
        self.compression = ""
        self.keep = None         # {key: n} when the block has a keep line
        self.adopted = False

    def keep_value(self, key):
        return (self.keep or {}).get(key, KEEP_DEFAULTS[key])


REPOS = {}                # name -> Repo, in config order


class St:
    """Run state shared between functions."""
    current_repo = ""
    borg_version = None      # (major, minor, patch) once _require_borg_version runs
    lock_fd = None
    ro_warned = set()
    hinted = set()           # mounts (or dirs) whose remedy was printed this run
    prompting = False        # a prompt is waiting for its answer
    read_block = {}          # repo dir -> first unreadable path, or ""
    link_warned = set()
    pass_names_loaded = False
    pass_names_unreadable = False
    issues = []              # replayed on stdout above an archive run's summary
    run_last = ""            # what the archive run printed last: "block", "skip" or nothing
    archive_reported = False
    copy_dirs = None
    plan_causes = []         # borg's codes for the copies a restore plan dropped
    inplace_failed = []
    last_warn = ""           # last warning/error emitted this run
    non_error_exit = False   # expected early stop (unplugged drives, lock busy)


PASS_NAMES = set()        # repos with a usable set_pass line (names only, from the names child)
PASS_BAD_NAMES = {}       # repo -> why its set_pass line cannot be used
TYPED = {}                # repo (or repo path) -> passphrase typed this run, when nothing is stored
UNENC = set()             # repos (or paths) that opened with no passphrase at all: unencrypted


def _note_issue(msg):
    St.issues.append(msg)


def _not_mounted(d):
    # The path tells "plugged in but MOUNT_BASE is wrong" apart from "absent".
    return "%s is not mounted at %s" % (d, MOUNT_BASE + "/" + d)


## ─── signals ─────────────────────────────────────────────────────────
# Ctrl-C reaches borg and this process together, and borg can end with an
# ordinary error code, so the signal is noted and acted on once the running
# child returns. Where stopping halfway would leave drives and files
# disagreeing, it is held (Sig.defer) until _signal_point.
class Sig:
    defer = False
    pending = 0
    child = False
    proc = None         # the borg process running now, if any
    hidden = False      # running as one of the hidden children


_SIGCODE = {signal.SIGINT: 130, signal.SIGTERM: 143, signal.SIGHUP: 129}
_STOPPED = "stopped: interrupted, so nothing further was run"


def _on_signal(signum, frame):
    if Sig.defer or Sig.child:
        Sig.pending = Sig.pending or _SIGCODE.get(signum, 128 + signum)
        # A TERM or HUP aimed at this process alone (timeout, pkill) is meant
        # for the borg it is waiting on too; Ctrl-C already reaches both.
        if Sig.child and Sig.proc is not None and not Sig.defer and signum != signal.SIGINT:
            try:
                Sig.proc.send_signal(signum)
            except OSError:
                pass
        return
    # os.write, not warn: a handler writing through a stream being flushed is a
    # reentrant call, and a prompt left half-typed gets its own line first.
    try:
        os.write(2, (("\n" if St.prompting else "") + _STOPPED + "\n").encode())
    except OSError:
        pass
    sys.exit(_SIGCODE.get(signum, 128 + signum))


def _signal_point():
    Sig.defer = False
    _after_child()


def _after_child():
    if Sig.pending and not Sig.defer:
        warn(_STOPPED)
        sys.exit(Sig.pending)


## ─── running borg and other children ─────────────────────────────────
# Every borg call goes through _borg, with borg's modern exit codes pinned (0
# ok; 1 and 100-127 warnings; 2-99 errors; 128+ a signal) except for list's
# passthrough. A signal stops the run here, once borg has ended, unless the
# caller cleans up first (stop=False). `at` is the repo directory. `key` names
# the repo (or repo path) whose passphrase borg gets: one typed this run goes
# through a fresh pipe, a stored one through the helper (BORG_PASSCOMMAND);
# `pw` passes a given one by pipe. borg gets no stdin at all, so it can never
# prompt or wait on a question: its yes/no questions take their default, and a
# passphrase it lacks is an error it reports, never a prompt at your terminal.
def _borg(args, at=None, key=None, pw=None, cwd=None, out=False, err=False, tee=False, merge=False,
          modern=True, env=None, stop=True):
    e = dict(os.environ)
    e.update(env or {})
    if modern:
        e["BORG_EXIT_CODES"] = "modern"
    if at is not None:
        e["BORG_REPO"] = at
    if pw is None and key is not None:
        pw = TYPED.get(key)
        if pw is None and key in REPOS and _repo_has_pass(key):
            e["BORG_PASSCOMMAND"] = shlex.join(_self_cmd("_emit-pass", PASSPHRASE_PATH, key))
    if pw is None and _INHERITED_PASS is not None and "BORG_PASSPHRASE" not in e and "BORG_PASSCOMMAND" not in e:
        pw = _INHERITED_PASS
    if key in UNENC:
        e["BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK"] = "yes"
    fds, rfd = [], None
    if pw is not None:
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, pw if isinstance(pw, bytes) else pw.encode("utf-8", "surrogateescape"))
        finally:
            os.close(wfd)
        fds.append(rfd)
        e["BORG_PASSPHRASE_FD"] = str(rfd)
        e.pop("BORG_PASSPHRASE", None)
        e.pop("BORG_PASSCOMMAND", None)
    _out(sys.stdout, "")
    _out(sys.stderr, "")
    Sig.child = True
    try:
        try:
            p = subprocess.Popen(["borg"] + list(args), env=e, cwd=cwd, pass_fds=fds, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE if (out or merge) else None,
                                 stderr=subprocess.STDOUT if merge else subprocess.PIPE if (err or tee) else None)
        except OSError as x:
            Sig.child = False
            die("could not run borg: %s" % x.strerror)
        finally:
            if rfd is not None:
                os.close(rfd)
        Sig.proc = p
        o, eb = _collect(p, out or merge, (err or tee) and not merge, tee and not merge)
    finally:
        Sig.child, Sig.proc = False, None
    rc = p.returncode if p.returncode >= 0 else 128 - p.returncode
    _after_child()
    if stop and rc >= 128:
        warn("stopped: borg was interrupted (exit %d), so nothing further was run" % rc)
        sys.exit(rc)
    return rc, o, eb


def _collect(p, want_out, want_err, tee):
    """Read the child's captured streams to the end; with tee, copy its stderr to ours as it comes."""
    bufs = {"out": [], "err": []}
    try:
        with selectors.DefaultSelector() as sel:
            if want_out:
                sel.register(p.stdout, selectors.EVENT_READ, "out")
            if want_err:
                sel.register(p.stderr, selectors.EVENT_READ, "err")
            while sel.get_map():
                for key, _ in sel.select():
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        sel.unregister(key.fileobj)
                        continue
                    bufs[key.data].append(data)
                    if key.data == "err" and tee:
                        try:
                            sys.stderr.buffer.write(data)
                            sys.stderr.buffer.flush()
                        except (OSError, ValueError):
                            pass
    finally:
        for s in (p.stdout, p.stderr):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        p.wait()
    return tuple(b"".join(bufs[k]).decode("utf-8", "surrogateescape") for k in ("out", "err"))


# Any other child runs the same way: a signal is acted on once it has ended.
def _run(argv, **kw):
    Sig.child = True
    try:
        r = subprocess.run(argv, **kw)
    finally:
        Sig.child = False
    _after_child()
    return r


def _borg_warned(rc):
    return rc == 1 or 100 <= rc <= 127


# A passphrase source in the environment. Set, not non-empty: an empty
# BORG_PASSPHRASE is a passphrase. borg takes BORG_PASSPHRASE over anything this
# tool supplies; BORG_PASSCOMMAND or a descriptor only where the tool supplies
# nothing, since a stored passphrase sets its own BORG_PASSCOMMAND.
def _env_pass_set():
    return "BORG_PASSPHRASE" in os.environ or "BORG_PASSCOMMAND" in os.environ or _INHERITED_PASS is not None


def _env_pass_notice():
    v = ("BORG_PASSPHRASE" if "BORG_PASSPHRASE" in os.environ else "BORG_PASSCOMMAND"
         if "BORG_PASSCOMMAND" in os.environ else "BORG_PASSPHRASE_FD")
    if v == "BORG_PASSPHRASE" or not PASSPHRASE_PATH:
        reach = "every repo"
    else:
        reach = "repos with no set_pass line in %s" % PASSPHRASE_PATH
    warn("%s is set in the environment; borg uses it for %s" % (v, reach))


# init and pass-change decide which passphrase a repo is keyed to, and borg
# takes these over the passphrase file; refused, since someone set them on purpose.
def _refuse_env_passphrase(what):
    for v in ("BORG_NEW_PASSPHRASE", "BORG_PASSPHRASE"):
        if v in os.environ:
            die("%s refused: %s is set in this shell, and borg would use it in place of the passphrase file, "
                "keying the repo to a passphrase the file does not hold; unset %s, then re-run" % (what, v, v))


# Cron's narrow PATH often lacks /usr/local/bin, so check the usual locations
# first; if borg is still missing, stop and tell the user how to install it.
def ensure_borg():
    if not shutil.which("borg"):
        for d in ("/usr/local/bin", "/usr/bin"):
            if os.access(d + "/borg", os.X_OK):
                os.environ["PATH"] = d + ":" + os.environ.get("PATH", "")
                break
    if not shutil.which("borg"):
        die("borg not found on PATH (%s) or in /usr/local/bin or /usr/bin; install borgbackup 1.4 (below 2.0) "
            "with your package manager (for example: sudo apt install borgbackup)" % os.environ.get("PATH", ""))
    _require_borg_version()


# 1.4 is where borg learned to strip the /./ prefix the archive layout relies
# on (1.2 silently stores full paths); 2.x changed create --json, prune and
# repo::archive, and borgbackup-is-borgbackup2 repoints `borg` at it.
def _require_borg_version():
    try:
        r = _run(["borg", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    except OSError:
        die("could not run 'borg --version'")
    # "borg 1.4.5", on whichever line it comes, however it is padded: a wrapper
    # may print a line of its own first, and a broken borg prints nothing but a
    # traceback, whose last line is the reason.
    m = re.search(r"(?m)^\s*\S+\s+([0-9]+)\.([0-9]+)(?:\.([0-9]+))?\S*\s*$", r.stdout)
    if not m:
        shown = r.stdout.strip()
        if not shown:
            die("'borg --version' printed nothing%s; cannot confirm borg is 1.4 or newer"
                % (" (its last line: %s)" % _last_line(r.stderr) if _last_line(r.stderr) else ""))
        die("could not read a version number from 'borg --version' (got: '%s'); this tool needs borg 1.4 or "
            "newer, below 2.0" % shown.splitlines()[0])
    ver = m.group(0).strip().split()[-1]
    major, minor = int(m.group(1)), int(m.group(2))
    patch = int(m.group(3)) if m.group(3) is not None else 0
    if major == 1 and minor >= 4:
        St.borg_version = (major, minor, patch)
        return
    if major >= 2:
        die("borg %s is too new; this tool is written against borg 1.x and would fail partway through on 2.x "
            "(changed create --json fields, prune arguments, and repo::archive syntax). Install the borgbackup "
            "1.4 package, or check whether borgbackup-is-borgbackup2 has repointed the borg command" % ver)
    die("borg %s is too old; this tool needs borg 1.4 or newer, which is where borg learned to strip the /./ "
        "prefix this tool's archive layout depends on. Upgrade borgbackup, or read these repos with borg "
        "directly" % ver)


def _resolve_self():
    # Python never searches PATH for a script, so argv[0] names this file as given.
    return os.path.realpath(sys.argv[0] if sys.argv and sys.argv[0] else __file__)


SELF = _resolve_self()                       # what BORG_PASSCOMMAND re-invokes
PYTHON = sys.executable or "/usr/bin/python3"
CMD = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else "borgdrive"   # the name you typed


def _self_cmd(*args):
    cmd = [PYTHON, "-I"]
    if sys.dont_write_bytecode:
        cmd.append("-B")
    if sys.flags.isolated:
        for w in sys.warnoptions:
            cmd.extend(["-W", w])
    cmd.append(SELF)
    cmd.extend(args)
    return cmd


# The current directory as your shell names it ($PWD keeps symlinks), else its real path.
def _cwd():
    p = os.environ.get("PWD", "")
    try:
        if p.startswith("/") and "/./" not in p + "/" and "/../" not in p + "/" and os.path.samefile(p, "."):
            return p
    except OSError:
        pass
    try:
        return os.getcwd()
    except OSError:
        die("the current directory is gone; cd somewhere that exists, then re-run")


def _xdg_dir(env_var, fallback_rel):
    base = os.environ.get(env_var, "").strip()
    if not base or not base.startswith("/"):
        base = HOME + "/" + fallback_rel
    return base.rstrip("/")


# One backup operation at a time; the lock sits beside the config in $HOME
# (per-user by construction) and is released when the process exits.
def _try_acquire_lock():
    if St.lock_fd is not None:
        return True
    lock = CONFIG_FILE + ".lock"
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    except OSError as e:
        die("cannot open the lock file %s: %s" % (lock, e.strerror))
    try:
        os.fchmod(fd, 0o600)        # a lock anyone can open is a lock anyone can hold
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return False
    except OSError as e:
        os.close(fd)
        die("cannot lock %s: %s" % (lock, e.strerror))
    St.lock_fd = fd
    return True


def _acquire_lock():
    if not _try_acquire_lock():
        St.non_error_exit = True
        die("another backup operation is in progress")


def _release_lock():
    if St.lock_fd is not None:
        try:
            os.close(St.lock_fd)
        except OSError:
            pass
        St.lock_fd = None


def _lock_held_elsewhere():
    if St.lock_fd is not None:
        return False
    try:
        fd = os.open(CONFIG_FILE + ".lock", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


## ─── mounts ──────────────────────────────────────────────────────────
# Read from the kernel's mount table, where a bind mount is a mountpoint too.
def _mountinfo():
    def unesc(b):
        return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), b))
    rows = []
    try:
        with open("/proc/self/mountinfo", "rb") as f:
            for line in f:
                p = line.rstrip(b"\n").split(b" ")
                try:
                    i = p.index(b"-", 6)
                except ValueError:
                    continue
                opts = unesc(p[5]) + ("," + unesc(p[i + 3]) if len(p) > i + 3 else "")
                rows.append((unesc(p[4]), unesc(p[i + 1]), opts,
                             unesc(p[i + 2]) if len(p) > i + 2 else "", unesc(p[3])))
    except OSError:
        pass
    return rows


def _mounted(drive):
    try:
        real = os.path.realpath(MOUNT_BASE + "/" + drive)
    except OSError:
        return False
    return any(row[0] == real for row in _mountinfo())


def _mount_of(path):
    """(fstype, options, target, source) of the filesystem holding path, or None."""
    real = os.path.realpath(path)
    best = None
    for row in _mountinfo():
        t, fstype, opts, source = row[:4]
        if (real == t or t == "/" or real.startswith(t.rstrip("/") + "/")) and (best is None or len(t) >= len(best[2])):
            best = (fstype, opts, t, source)
    return best


def _ro(opts):
    return "ro" in opts.split(",")


# When none of the `wanted` drives is mounted, name the drives that are and
# the config does not know: with the default labels d1-d4, the drive a
# newcomer plugged in is usually one of those.
def _elsewhere_hint(wanted):
    if any(_mounted(d) for d in wanted):
        return
    known = set(wanted) | set(ALL_DRIVES.split()) | {d for r in REPOS for d in _drives(r)}
    try:
        other = [n for n in sorted(os.listdir(MOUNT_BASE)) if n not in known and _mounted(n)]
    except OSError:
        other = []
    if other:
        warn("  mounted under %s now: %s; if that is your backup drive, name it in ALL_DRIVES (or in the repo's "
             "backup_drives line) in %s" % (MOUNT_BASE, " ".join(other), CONFIG_FILE))


## ─── permissions: what a write or a chown can and cannot fix ─────────
# Returns 1 for a read-only mount, 2 for a filesystem that stores no ownership,
# 0 otherwise; says the remedy unless say_it is False.
def _fs_blocker(mnt, fstype, opts, pad, ro_because, say_it=True):
    if _ro(opts):
        if say_it:
            warn("%s%s is mounted read-only, %s" % (pad, mnt, ro_because))
            warn("%s  remount it:  sudo mount -o remount,rw %s" % (pad, shlex.quote(mnt)))
        return 1
    if fstype in ("vfat", "exfat", "ntfs", "ntfs3", "fuseblk"):
        if say_it:
            m = _mount_of(mnt)
            src = shlex.quote(m[3]) if m and m[3] else "<device>"
            warn("%s%s is %s, which stores no ownership; the mount's uid= option decides it, so chown cannot help"
                 % (pad, mnt, fstype))
            warn("%s  mount it again as you, since a remount cannot change the owner: unplug and replug it, or:  "
                 "udisksctl unmount -b %s && udisksctl mount -b %s" % (pad, src, src))
        return 2
    return 0


# The one remedy that fits why directory d cannot be written (need "write") or
# read (need "read"). Advice only, and said once per drive per run: the cause is
# the mount's, not each repo's.
def _unwritable_hint(d, label="", need="write"):
    m = _mount_of(d) if d else None
    on_drive = bool(d) and _path_within(d, MOUNT_BASE)
    key = m[2] if m and m[2] != "/" else d
    if key in St.hinted:
        return
    St.hinted.add(key)
    if m and m[2] == "/" and on_drive:
        warn("  %s is on your root filesystem, so that drive is not mounted; mount it and re-run" % d)
        return
    if not m:
        show = shlex.quote(d) if d else "<the repo directory>"
        warn("  inspect:  findmnt -no FSTYPE,OPTIONS -T %s   and   ls -ld %s" % (show, show))
        return
    fstype, opts, mnt, _ = m
    blocker = _fs_blocker(mnt, fstype, opts, "  ", "so nothing can be written to it") if need == "write" else 0
    if blocker == 1:
        warn("  if that fails, the drive may have a physical write-lock switch, or a damaged filesystem")
    if blocker:
        return
    try:
        mine = os.stat(d).st_uid == os.getuid()
    except OSError:
        mine = False
    if mine and not os.access(d, os.W_OK if need == "write" else os.R_OK):
        warn("  %s is yours but its mode does not let you %s it" % (d, "write to" if need == "write" else "read"))
        warn("  allow it:  chmod u+rwx %s" % shlex.quote(d))
        return
    me = '"$(id -un):$(id -gn)"'
    if not on_drive:
        warn("  %s belongs to another user, and borg needs to %s it" % (d, need))
        warn("  take it:  sudo chown -R %s %s" % (me, shlex.quote(d)))
        return
    warn("  the files under %s belong to another user, and borg needs to %s the repo directory itself" % (mnt, need))
    adopted = any(d == _repo_path(dd, r.name) for r in REPOS.values() if r.adopted for dd in r.drives)
    if label and not adopted:
        warn("  take it:  %s claim %s" % (CMD, label))
    elif d == mnt:
        warn("  take it:  %s claim <drive>   (or: sudo chown -R %s %s)" % (CMD, me, shlex.quote(d)))
    elif adopted:
        # claim takes only the repos the config names
        warn("  take it:  sudo chown %s %s && sudo chown -R %s %s" % (me, shlex.quote(mnt), me, shlex.quote(d)))
    else:
        warn("  take it:  %s claim <drive>   (or: sudo chown %s %s && sudo chown -R %s %s)"
             % (CMD, me, shlex.quote(mnt), me, shlex.quote(d)))


def _walk_first(top, bad):
    """The first path under top, depth first as find walks it, for which bad(path, is_dir) holds."""
    try:
        it = os.scandir(top)
    except OSError:
        return None
    with it:
        for e in it:
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if bad(e.path, is_dir):
                return e.path
            if is_dir:
                hit = _walk_first(e.path, bad)
                if hit:
                    return hit
    return None


# The first path in a repo that cannot be written (os.W_OK) or read (os.R_OK),
# or "": one foreign-owned file anywhere makes borg fail several steps in with
# a traceback.
def _first_blocked(repo, mode):
    if not (os.access(repo, mode) and os.access(repo, os.X_OK)):
        return repo
    return _walk_first(repo, lambda p, d: not os.access(p, mode) or (d and not os.access(p, os.X_OK))) or ""


# Lock mode for a read of repo dir `repo` (list, extract, check only): borg's
# lock is bypassed when the directory is not writable, said once per
# directory. Returns borg's lock option, [] or ['--bypass-lock'], or None when
# it cannot be read at all, which no lock option changes.
def _set_read_lock(repo, label=""):
    if repo not in St.read_block:
        St.read_block[repo] = _first_blocked(repo, os.R_OK)
    if St.read_block[repo]:
        if repo not in St.ro_warned:
            St.ro_warned.add(repo)
            warn("%s cannot be read, and no lock option changes that" % St.read_block[repo])
            _unwritable_hint(repo, label, need="read")
        return None
    lockopt = [] if os.access(repo, os.W_OK) else ["--bypass-lock"]
    if lockopt and repo not in St.ro_warned:
        St.ro_warned.add(repo)
        # A read-only mount lets nothing write, so the hedge is for the other cause only.
        m = _mount_of(repo)
        hedge = "" if m and _ro(m[1]) else " (assumes nothing else is writing it)"
        warn("%s is not writable; reading with borg's lock bypassed%s" % (repo, hedge))
        _unwritable_hint(repo, label)
    return lockopt


# Offer to claim the drive at a terminal, or print the remedy. True only when a
# claim ran and succeeded. A mount no chown can fix is not offered.
def _offer_claim(drive, d):
    m = _mount_of(d) if d else None
    blocked = bool(m) and m[2] != "/" and _fs_blocker(m[2], m[0], m[1], "", "", say_it=False) != 0
    if _tty(0) and not blocked:
        try:
            foreign = bool(d) and os.stat(d).st_uid != os.getuid()
        except OSError:
            foreign = False
        if foreign:     # the why, before the claim preview asks its question
            warn("  %s belongs to another user, so borg cannot write there" % d)
        r = _claim_drive(drive)
        if r == "claimed":
            return True
        if r != "unavailable":
            return False
    _unwritable_hint(d, drive)
    return False


# A repo directory ('repo') must be writable throughout; a directory a repo is
# created or renamed in ('parent') only itself.
def _unwritable_as(kind, d):
    if kind == "repo":
        return _first_blocked(d, os.W_OK)
    return "" if os.access(d, os.W_OK) and os.access(d, os.X_OK) else d


# All or nothing: a rename or a rotation on some drives and not others leaves
# the config and the repos out of step. pairs are (drive, dir).
def _require_writable(op, kind, pairs):
    blocked = [(d, p) for d, p in pairs if _unwritable_as(kind, p)]
    if not blocked:
        return
    warn("%s needs these to be writable, and they are not:" % op)
    for _, p in blocked:
        warn("  " + p)
    still = []
    for drive, p in blocked:
        _offer_claim(drive, p)
        if _unwritable_as(kind, p):
            still.append(drive)
    if still:
        die("%s refused: still not writable on %s; nothing was changed" % (op, " ".join(still)))


## ─── borg failures: the cause behind an exit code ───────────────────
# borg keeps one segment plus 20 MiB free and refuses writes below that; a
# write that hits a full disk mid-segment ends as a plain error (2).
def _space_short(d):
    seg = 524288000
    try:
        with open(os.path.join(d, "config"), errors="replace") as f:
            for line in f:
                m = re.match(r"max_segment_size = ([0-9]+)$", line.rstrip("\n"))
                if m:
                    seg = int(m.group(1))
                    break
    except OSError:
        pass
    try:
        v = os.statvfs(d)
    except OSError:
        return False
    return v.f_bavail * v.f_frsize < seg + 20971520


def _out_of_space(rc, d):
    return rc in (14, 20) or (rc == 2 and _space_short(d))


# A drive unplugged or remounted read-only mid-run explains most failures after
# the preflight; otherwise borg's own cause gets its remedy. True when the drive
# itself explains it.
def _step_failed(rc, repo, d, drive):
    if not _mounted(drive):
        warn("%s now, which is very likely the error above" % _not_mounted(drive))
        return True
    blocked = _first_blocked(d, os.W_OK)
    if blocked:
        warn("%s is not writable now, which is very likely the error above" % blocked)
        _unwritable_hint(d, drive)
        return True
    _borg_failure_hint(rc, repo, d, drive)
    return False


# One line of remedy for the causes borg names without saying what to do.
def _borg_failure_hint(rc, repo, d, drive):
    if _out_of_space(rc, d):
        warn("  %s is too full for borg; free some space on %s" % (drive, drive))
        if repo and not (repo in REPOS and REPOS[repo].keep is not None):
            warn("  %s has no keep line, so no archive of it is ever pruned; one would let old archives make room"
                 % repo)
    elif rc == 2 and _home_full():
        warn("  the disk holding your home folder is full, and borg keeps its cache there (~/.cache/borg), so that "
             "is very likely the error above; %s itself has room" % drive)
    elif rc == 52:
        # borg takes BORG_PASSPHRASE over everything, and a stored line over the
        # rest of the environment (the tool sets its own BORG_PASSCOMMAND for it).
        if "BORG_PASSPHRASE" in os.environ or (_env_pass_set() and repo not in PASS_NAMES):
            source, fix = "set in the environment", ""
        elif repo in PASS_NAMES:
            source = "stored for %s in %s" % (repo, PASSPHRASE_PATH)
            fix = "; fix its set_pass line, or move this copy away if it was made with another passphrase"
        else:
            source, fix = "given", ""
        warn("  the passphrase %s does not open this copy%s" % (source, fix))
    elif rc in (15, 90, 91, 92):
        _damaged_hint(repo, d, "borg finds no valid repository there (its config file is missing or damaged)"
                      if rc == 15 else "borg found damage in this copy (its lines are above)")
    elif rc in (63, 64):
        _replay_hint(rc, repo, d, drive)
    elif 70 <= rc <= 75:
        _lock_hint(d)


# borg's cache lives in the home, so a full home disk fails a backup whose drive
# has room; 1 MiB is below anything borg writes there.
def _home_full():
    try:
        v = os.statvfs(HOME)
    except OSError:
        return False
    return v.f_bavail * v.f_frsize < 1048576


# A copy borg cannot use is replaced, not repaired: the other drives hold the
# repo, and init fills a missing copy in.
def _damaged_hint(repo, d, why):
    warn("  %s; the copies on other drives are separate; to replace this one: mv %s %s, then: %s init %s"
         % (why, shlex.quote(d), shlex.quote(d + ".damaged"), CMD, repo))


# The repository id from a repo's plain-text config, or "".
def _repo_id(d):
    try:
        with open(os.path.join(d, "config"), errors="replace") as f:
            for line in f:
                m = re.fullmatch(r"id = ([0-9a-f]{64})", line.rstrip("\n"))
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""


# borg refused a repo for a duplicate id (exit 63) or older state than what
# this machine recorded for that id (exit 64). Two causes: a drive cloned from
# another (cp -a, dd) shares the repo id and AES-CTR nonce stream, so borg
# refuses whichever it reaches second; otherwise it is a possible rollback or
# tampered copy, where deleting borg's security directory would switch off the
# check that caught it.
def _replay_hint(rc, repo, d, drive):
    rid = _repo_id(d)
    unmounted = []
    if repo in REPOS:
        for other_drive in _drives(repo):
            if other_drive == drive:
                continue
            if not _mounted(other_drive):
                unmounted.append(other_drive)
                continue
            if rid and _repo_id(_repo_path(other_drive, repo)) == rid:
                warn("  the copies of %s on %s and %s are one repository cloned, not two made by init "
                     "(they share the id %s, and reusing a key and nonce breaks encryption), so borg refuses "
                     "whichever it reaches second" % (repo, drive, other_drive, rid))
                warn("  keep one: move the copy on %s aside (mv %s %s), run '%s init %s' to make a fresh one there, "
                     "and delete the moved copy once a backup has reached the new one"
                     % (drive, shlex.quote(d), shlex.quote(d + ".cloned"), CMD, repo))
                return
    if rc == 63:
        warn("  borg found another repository with the same id on this machine, which usually means %s was cloned "
             "from another drive (cp -a, dd) rather than created with init; reusing a key and nonce breaks "
             "encryption" % drive)
        if unmounted:
            warn("  if this drive was copied from another of this repo's drives (%s), mount that one too and "
                 "re-run to tell which" % _csv(unmounted))
        if repo in REPOS:
            warn("  keep one original copy and replace any clone (mv %s %s, then: %s init %s); do not delete borg's "
                 "security directory until you know why" % (shlex.quote(d), shlex.quote(d + ".cloned"), CMD, repo))
        else:
            warn("  keep one original copy and replace any clone; do not delete borg's security directory until you "
                 "know why")
        return
    if unmounted:
        warn("  if this drive was copied from another of this repo's drives (%s), mount that one too and re-run to "
             "tell which" % _csv(unmounted))
    warn("  possible rollback or tampered repository on %s: borg's local security record is newer than this copy; "
         "do not delete borg's security directory until you know why" % drive)


def _lock_hint(d):
    if _lock_held_elsewhere():
        warn("  another %s run holds it now; wait for it to finish, then re-run" % CMD)
        return
    warn("  it is locked: another borg process is using it, or one stopped without removing its lock")
    warn("  if no borg process is using it, on this machine or any other this drive was plugged into, remove the "
         "lock:  borg break-lock %s" % shlex.quote(d))


## ─── reading shell-style text ────────────────────────────────────────
# Both files keep their shell syntax (quotes, comments, $HOME, ~, and in the
# config, variables set earlier), but are read here as text: nothing in them
# runs, and anything only a shell could do is refused naming its line.
class _ShellError(Exception):
    def __init__(self, line, what):
        Exception.__init__(self, what)
        self.line, self.what = line, what


class _Word:
    """items: ("c", char, quoted), ("v", name, quoted) or ("q", "", True), the
    last keeping "" a word. odd: bash would have expanded part of it, which is
    taken as written here."""
    __slots__ = ("items", "start", "end", "line", "odd")

    def __init__(self, start, line):
        self.items, self.start, self.end, self.line, self.odd = [], start, start, line, False


_ANSI_C = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
           "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _Lexer:
    """Splits text into commands, (line, words). expand=True (the config) records
    $NAME and ${NAME} and refuses what only a shell could run; expand=False
    (the passphrase file) keeps every character as written."""

    def __init__(self, text, expand):
        self.t, self.n, self.i, self.line, self.expand = text, len(text), 0, 1, expand
        self.runon = 0          # the first line whose quote ran on past its end

    def _peek(self, k=0):
        j = self.i + k
        return self.t[j] if j < self.n else ""

    def _adv(self, k=1):
        for _ in range(k):
            if self.i < self.n and self.t[self.i] == "\n":
                self.line += 1
            self.i += 1

    def _refuse(self, what):
        raise _ShellError(self.line, what)

    def commands(self):
        cmds, words, line = [], [], self.line
        while self.i < self.n:
            c = self.t[self.i]
            if c in " \t":
                self._adv()
            elif c == "\\" and self._peek(1) == "\n":
                self._adv(2)
            elif c in "\n;":
                if words:
                    cmds.append((line, words))
                words = []
                self._adv()
            elif c == "#":
                while self.i < self.n and self.t[self.i] != "\n":
                    self._adv()
            else:
                if not words:
                    line = self.line
                words.append(self._word())
        if words:
            cmds.append((line, words))
        return cmds

    def _word(self):
        w = _Word(self.i, self.line)
        items = w.items
        while self.i < self.n:
            c = self.t[self.i]
            if c in " \t\n;":
                break
            if c == "\\":
                nxt = self._peek(1)
                if nxt == "\n":
                    self._adv(2)
                    continue
                items.append(("c", nxt or "\\", bool(nxt)))
                if not nxt:
                    w.odd = True        # bash would join the next line to this one
                self._adv(2 if nxt else 1)
            elif c == "'":
                j = self.t.find("'", self.i + 1)
                if j < 0:
                    self._refuse("unbalanced quote")
                seg = self.t[self.i + 1:j]
                if "\n" in seg:
                    self.runon = self.runon or self.line
                items.extend(("c", ch, True) for ch in seg)
                if not seg:
                    items.append(("q", "", True))
                self._adv(j - self.i + 1)
            elif c == "$" and self._peek(1) == "'":
                self._adv(2)
                self._ansi_c(items)
            elif c == '"' or (c == "$" and self._peek(1) == '"'):
                self._adv(2 if c == "$" else 1)
                self._dquote(w)
            elif c == "$":
                self._dollar(w, False)
            elif c in "|&<>()":
                text = "".join(v for k, v, q in items if k == "c" and not q)
                if c == "(" and len(text) == len(items) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=", text):
                    self._refuse("array:" + text[:-1])
                self._refuse("'%s'" % c)
            else:
                if c == "`" and self.expand:
                    self._refuse("a backtick command")
                # bash expands ~ at the start of a word and after an unquoted =.
                if c in "*?[`" or (c == "~" and (not items or items[-1] == ("c", "=", False))):
                    w.odd = True
                items.append(("c", c, False))
                self._adv()
        w.end = self.i
        if not self.expand and _brace_list(w.items):
            w.odd = True
        return w

    def _ansi_c(self, items):
        # bash ends the string at a NUL ($'a\0b' is a), so nothing after one is kept.
        start, got, cut = self.line, False, False
        while True:
            if self.i >= self.n:
                raise _ShellError(start, "unbalanced quote")
            c = self.t[self.i]
            if c == "'":
                self._adv()
                break
            if c == "\n":
                self.runon = self.runon or start
            ch, used = self._escape() if c == "\\" else (c, 1)
            cut = cut or ch == "\0"
            if not cut:
                got = True
                items.append(("c", ch, True))
            self._adv(used)
        if not got:
            items.append(("q", "", True))

    def _escape(self):
        """What the backslash escape at self.i stands for inside $'...', and its
        length. \\xHH and octal give bytes, as bash's do: printf %q writes a
        passphrase's non-ASCII letters that way outside a UTF-8 locale."""
        nxt = self._peek(1)
        if nxt in _ANSI_C:
            return _ANSI_C[nxt], 2
        if nxt in ("x", "u", "U"):
            m = re.match(r"[0-9A-Fa-f]{1,%d}" % {"x": 2, "u": 4, "U": 8}[nxt], self.t[self.i + 2:self.i + 10])
            v = int(m.group(0), 16) if m else -1
            if nxt == "x" and v >= 0:
                return (chr(v) if v < 0x80 else chr(0xDC00 + v)), 2 + len(m.group(0))
            if 0 <= v < 0xD800 or 0xE000 <= v <= 0x10FFFF:
                return chr(v), 2 + len(m.group(0))
        elif nxt and nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", self.t[self.i + 1:self.i + 4])
            v = int(m.group(0), 8) & 0xFF
            return (chr(v) if v < 0x80 else chr(0xDC00 + v)), 1 + len(m.group(0))
        elif nxt == "c" and self._peek(2):
            return chr(ord(self._peek(2)) & 0x1F), 3
        return "\\", 1

    def _dquote(self, w):
        start, got = self.line, False
        while True:
            if self.i >= self.n:
                raise _ShellError(start, "unbalanced quote")
            c = self.t[self.i]
            if c == '"':
                self._adv()
                break
            if c == "\n":
                self.runon = self.runon or start
            got = True
            if c == "\\":
                nxt = self._peek(1)
                if nxt == "\n":
                    self._adv(2)
                elif nxt in '$`"\\' and nxt:
                    w.items.append(("c", nxt, True))
                    self._adv(2)
                else:
                    w.items.append(("c", "\\", True))
                    self._adv()
            elif c == "$":
                self._dollar(w, True)
            else:
                if c == "`" and self.expand:
                    self._refuse("a backtick command")
                w.odd = w.odd or c == "`"
                w.items.append(("c", c, True))
                self._adv()
        if not got:
            w.items.append(("q", "", True))

    def _dollar(self, w, quoted):
        rest = self.t[self.i + 1:self.i + 200]
        m = _NAME.match(rest)
        if rest.startswith("{"):
            end = rest.find("}")
            m = re.fullmatch(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", rest[:end + 1]) if end >= 0 else None
            if self.expand and not m:
                self._refuse("a ${...} form other than ${NAME}")
            text = "$" + (rest[:end + 1] if end >= 0 else "{")
        elif m:
            text = "$" + m.group(0)
        else:
            nxt = rest[:1]
            if nxt == "(" or (nxt and nxt in "0123456789@*#?$!-"):
                if self.expand:
                    self._refuse("a $(...) command" if nxt == "(" else "$" + nxt)
                w.odd = True
            w.items.append(("c", "$", quoted))
            self._adv()
            return
        if self.expand:
            w.items.append(("v", m.group(m.lastindex or 0), quoted))
        else:
            w.odd = True
            w.items.extend(("c", ch, quoted) for ch in text)
        self._adv(len(text))


# True when bash would brace-expand the word: an unquoted {...} holding a
# comma at its own level, or a sequence like {1..3} or {a..e..2}.
def _brace_list(items):
    s = "".join(v if k == "c" and not q else "\0" for k, v, q in items)
    for i in (i for i, c in enumerate(s) if c == "{" and s[i - 1:i] != "$"):
        depth, comma = 0, False
        for j in range(i + 1, len(s)):
            if s[j] == "," and depth == 0:
                comma = True
            elif s[j] == "{":
                depth += 1
            elif s[j] == "}" and depth:
                depth -= 1
            elif s[j] == "}":
                if comma or re.fullmatch(r"(-?\d+\.\.-?\d+|[A-Za-z]\.\.[A-Za-z])(\.\.-?\d+)?", s[i + 1:j]):
                    return True
                break
    return False


# A word's text with the bytes $'\xHH' escapes gave read as UTF-8 where they
# form it, so $'M\xc3\xbasica' and Música name the same folder.
def _text(s):
    return s.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")


_NOT_UTF8 = re.compile("[\udc80-\udcff]")     # a byte the decoder could not read as UTF-8


def _tilde(items, at=0, colon=False):
    """A ~ or ~user prefix at items[at] made the home directory, as bash
    expands it; in an assignment (colon) an unquoted : ends the prefix too."""
    if at >= len(items) or items[at] != ("c", "~", False):
        return items
    j, user = at + 1, ""
    while j < len(items):
        k, v, q = items[j]
        if k == "c" and not q and (v == "/" or (colon and v == ":")):
            break
        if k != "c" or q:
            return items
        user += v
        j += 1
    try:
        repl = pwd.getpwnam(user).pw_dir if user else HOME
    except KeyError:
        return items
    return items[:at] + [("c", ch, True) for ch in repl] + items[j:]


def _assignment(w):
    """(name, value items) when the word is NAME=value, else None."""
    name = []
    for idx, (k, v, q) in enumerate(w.items):
        if k != "c" or q:
            return None
        if v == "=":
            return ("".join(name), w.items[idx + 1:]) if _NAME.fullmatch("".join(name)) else None
        name.append(v)
    return None


def _shell_assignment(w):
    """True for NAME+= or NAME[...]=, which only a shell can carry out."""
    text = []
    for k, v, q in w.items:
        if k != "c" or q:
            break
        text.append(v)
        if v == "=":
            break
    t = "".join(text)
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=", t) is not None and not _NAME.fullmatch(t[:-1])


def _literal(w):
    """The word's text when it is plain unquoted characters, else None."""
    if all(k == "c" and not q for k, v, q in w.items):
        return "".join(v for _, v, _ in w.items)
    return None


## ─── config: validators and path resolution ──────────────────────────
# A folder's name (folder=True) tops its archive, so spaces and accents are
# fine, but not what a pattern, a restore path or a line of output would misread.
def _validate_segment(kind, value, cfg=True, folder=False):
    pre = "config: " if cfg else ""
    if value in ("", ".", ".."):
        die("%sinvalid %s '%s'" % (pre, kind, value))
    if value.startswith("-"):
        die("%s%s may not start with '-': '%s'" % (pre, kind, value))
    if folder and re.search(r"[*?\[\]:\n\r]", value):
        die("%s%s has a character this tool cannot use (* ? [ ] : or a line break): %r" % (pre, kind, value))
    if not folder and re.search(r"[^A-Za-z0-9._-]", value):
        die("%s%s has an unsafe character (allowed: letters, digits, . _ -): '%s'" % (pre, kind, value))
    if len(value.encode("utf-8", "surrogateescape")) > 255:
        die("%s%s is longer than 255 bytes, which no filesystem takes as a name: '%s...'" % (pre, kind, value[:40]))


# A repo named like a command could never be reached as `<cmd> <name>`.
def _reject_reserved_name(name):
    if name in SUBCOMMANDS + ("help", "-h", "--help") + HIDDEN:
        die("repo name '%s' is reserved for the '%s' command; pick another name" % (name, name))


def _require_absolute_path(kind, path):
    if not path.startswith("/"):
        die("config: %s path must be absolute (start with /): '%s'" % (kind, path))


# borg stores a folder under the path as given and matches patterns against
# it, so '//', '/./' and '/../' are refused rather than normalised.
def _require_plain_path(kind, path):
    if "\n" in path or "\r" in path:
        die("config: %s %r has a line break in it; write the folder's path on one line" % (kind, path))
    p = path + "/"
    if path != "/" and ("//" in p or "/./" in p or "/../" in p):
        die("config: %s '%s' has '//', '/./' or '/../' in it; write the folder's plain path" % (kind, path))


def _path_within(a, b):
    """True when path a is path b or lies inside it (plain paths, compared as written)."""
    return (a + "/").startswith(b.rstrip("/") + "/")


# Glob shapes that read as right and match nothing.
def _require_live_glob(what, g):
    if "\n" in g:
        die("config: %s '%s...' runs on past its line, so a quote before it was never closed; a name holding an "
            "apostrophe goes in double quotes, as in \"Bob's\"" % (what, g.split("\n")[0]))
    if "{" in g or "}" in g:
        die("config: %s '%s' has a brace, and borg's shell-style patterns have no {a,b} alternation, so it would "
            "match only a literal brace; write one pattern per alternative" % (what, g))
    if re.match(r"\$(\w+|\{\w+\})(/|$)", g):
        die("config: %s '%s' starts with a literal $: nothing is expanded inside single quotes, so it would match "
            "nothing; write the path with ~/ or in double quotes" % (what, g))


# 'all' or a list of labels, from backup_drives or init's --drives.
def _validate_drives_list(what, drives, cfg=True):
    kind = "drive"
    if drives == ["all"]:
        if not ALL_DRIVES.split():
            die("%s: 'all' needs ALL_DRIVES set in %s, but it is empty" % (what, CONFIG_FILE))
        what, kind, drives = what + ": ALL_DRIVES", "drive in ALL_DRIVES", ALL_DRIVES.split()
    seen = []
    for d in drives:
        if d == "all":
            die("%s: 'all' is reserved for the ALL_DRIVES pool; a drive may not be named all" % what)
        _validate_segment(kind, d, cfg)
        if d in seen:
            die("%s lists drive '%s' twice" % (what, d))
        seen.append(d)


# ~/ and bare relative paths are under $HOME; a trailing slash is dropped.
def _resolve_home_path(p):
    if not p:
        return ""
    if p == "~" or p.startswith("~/"):
        p = HOME + p[1:]
    elif not p.startswith("/"):
        p = HOME + "/" + p
    return p[:-1] if p != "/" and p.endswith("/") else p


# A quoted '~/private' glob still means your home, as every path directive does.
def _tilde_glob(g):
    return HOME if g == "~" else HOME + "/" + g[2:] if g.startswith("~/") else g


## ─── config: directives ──────────────────────────────────────────────
def d_repo_name(args):
    if len(args) != 1:
        die("config: repo_name needs exactly one name; got: %s" % " ".join(args))
    name = args[0]
    _validate_segment("repo name", name)
    _reject_reserved_name(name)
    if name in REPOS:
        die("config: repo %s declared more than once" % name)
    REPOS[name] = Repo(name)
    St.current_repo = name


# A directive with no repo_name above it was left behind by a commented-out block.
def _open_repo(what, args, need, lo=1, hi=None):
    if not St.current_repo:
        die("config: %s with no repo_name above it (did you comment out a repo_name but leave its lines?)" % what)
    if len(args) < lo or (hi is not None and len(args) > hi):
        die("config: %s needs %s" % (what, need))
    return REPOS[St.current_repo]


def d_backup_data(args):
    rp = _open_repo("backup_data", args, "at least one folder path")
    for p in args:
        ab = _resolve_home_path(p)
        _require_absolute_path("backup_data folder", ab)
        _require_plain_path("backup_data folder", ab)
        base = os.path.basename(ab)
        _validate_segment("backup_data folder name (basename)", base, folder=True)
        for q in rp.src:
            if ab == q:
                die("config: repo %s lists %s twice" % (rp.name, ab))
            if _path_within(ab, q) or _path_within(q, ab):
                die("config: repo %s lists %s and %s, one inside the other; a folder is archived with everything "
                    "under it, so list only the outer one" % (rp.name, ab, q))
        if any(os.path.basename(q) == base for q in rp.src):
            die("config: repo %s has two folders named '%s'; they would collide at the archive root" % (rp.name, base))
        rp.src.append(ab)


def d_backup_drives(args):
    rp = _open_repo("backup_drives", args, "at least one drive (or 'all')")
    if rp.drives is not None:
        die("config: backup_drives set more than once for repo %s" % rp.name)
    if args[0] == "all":
        if len(args) != 1:
            die("config: backup_drives all takes no other arguments (got: backup_drives %s)" % " ".join(args))
        rp.drives = "all"    # expanded once the file is read, so a later ALL_DRIVES line counts
        return
    _validate_drives_list("config: backup_drives", list(args))
    rp.drives = list(args)


# Unset keys keep their defaults; last=N keeps the N newest and ignores the rest.
def d_keep(args):
    rp = _open_repo("keep", args, "at least one key=N")
    if rp.keep is not None:
        die("config: keep set more than once for repo %s" % rp.name)
    k = rp.keep = {}
    for pair in args:
        if "=" not in pair:
            die("config: keep '%s' must be key=N" % pair)
        key, value = pair.split("=", 1)
        if key not in KEEP_DEFAULTS:
            die("config: keep unknown key '%s' (use last|hourly|daily|weekly|monthly|yearly)" % key)
        if not re.fullmatch(r"-1|0|[1-9][0-9]*", value):
            die("config: keep %s value '%s' must be -1 or a non-negative integer, written without a leading zero"
                % (key, value))
        if key in k:
            die("config: keep for %s gives %s twice" % (rp.name, key))
        k[key] = int(value)
    if k.get("last", 0) != 0 and len(k) > 1:
        warn("config: keep for %s: last=%d active; bucket keys on this line ignored" % (rp.name, k["last"]))
    if all(rp.keep_value(t) == 0 for t in KEEP_DEFAULTS):
        die("config: keep for %s leaves every key at 0, which keeps nothing, and borg refuses to prune with "
            "that; set one key above 0, or -1 to keep a tier forever" % rp.name)


def d_exclude(args):
    rp = _open_repo("exclude", args, "at least one pattern")
    for pat in args:
        if not pat:
            die("config: exclude empty pattern")
        _require_live_glob("exclude", pat)
        rp.excludes.append(_tilde_glob(pat))


# Repo-wide allowlist. A first word naming one of the repo's folders, or holding
# no wildcard, is a scoped allowlist written with the wrong directive, which
# would silently shorten the backup.
def d_include_only(args):
    rp = _open_repo("include_only", args, "at least one glob")
    if _resolve_home_path(args[0]) in rp.src:
        die("config: include_only is repo-wide; to scope an allowlist to one folder write: include_only_in %s "
            "<glob>..." % args[0])
    if not any(ch in args[0] for ch in "*?["):
        die("config: include_only '%s' contains no wildcard, so it is not a glob; to keep it wherever it occurs "
            "write '**/%s', and for one folder's allowlist: include_only_in <folder> <glob>..." % (args[0], args[0]))
    for g in args:
        if not g:
            die("config: include_only empty glob")
        _require_live_glob("include_only", g)
        rp.includes.append(_tilde_glob(g))


# An allowlist for one backup_data folder; its globs are relative to it.
def d_include_only_in(args):
    rp = _open_repo("include_only_in", args, "a backup_data folder and at least one glob", 2)
    folder, globs = args[0], args[1:]
    first = _resolve_home_path(folder)
    _require_plain_path("include_only_in folder", first)
    if first not in rp.src:
        die("config: include_only_in folder '%s' is not a backup_data folder of repo %s (list it in backup_data "
            "above this line)" % (folder, rp.name))
    if first in rp.finclude:
        die("config: two include_only_in lines for folder '%s' in repo %s" % (folder, rp.name))
    for g in globs:
        if not g:
            die("config: include_only_in empty glob for '%s'" % folder)
        _require_live_glob("include_only_in", g)
        if g.startswith("/") or g.startswith("~"):
            die("config: include_only_in globs are relative to their folder ('%s'), so '%s' would match nothing; "
                "write it from inside the folder, as in 'sub/**' or '*.md'" % (folder, g))
    rp.finclude[first] = list(globs)


# The parent a folder restores into when not in place: ~/Documents/g1 with a
# parent of /mnt/spare arrives at /mnt/spare/g1.
def d_restore_to(args):
    rp = _open_repo("restore_to", args, "a backup_data folder and one absolute parent path", 2, 2)
    folder, target = args
    first = _resolve_home_path(folder)
    _require_plain_path("restore_to folder", first)
    if first not in rp.src:
        die("config: restore_to folder '%s' is not a backup_data folder of repo %s (list it in backup_data above "
            "this line)" % (folder, rp.name))
    if first in rp.restore_to:
        die("config: two restore_to lines for folder '%s' in repo %s" % (folder, rp.name))
    if not target:
        die("config: restore_to for '%s' has an empty path" % folder)
    ab = _resolve_home_path(target)
    _require_absolute_path("restore_to path for '%s'" % folder, ab)
    _require_plain_path("restore_to path for '%s'" % folder, ab)
    rp.restore_to[first] = ab


def d_archive(args):
    rp = _open_repo("archive", args, "one value: yes or no", 1, 1)
    if rp.archive is not None:
        die("config: archive set more than once for repo %s" % rp.name)
    if args[0] not in ("yes", "no"):
        die("config: archive must be 'yes' or 'no', got '%s'" % args[0])
    rp.archive = args[0] == "yes"


# Checked against borg's grammar here, not refused by borg on every run.
def d_compression(args):
    rp = _open_repo("compression", args, "one spec, e.g. auto,zstd,10", 1, 1)
    if rp.compression:
        die("config: compression set more than once for repo %s" % rp.name)
    spec = args[0]
    if not spec:
        die("config: compression empty spec")
    algo = r"(none|lz4|zstd(,([1-9]|1[0-9]|2[0-2]))?|zlib(,[0-9])?|lzma(,[0-9])?)"
    obf = r"([1-6]|11[0-9]|12[0-3]|250)"
    if not re.fullmatch(r"(obfuscate,%s,)?(auto,)?%s" % (obf, algo), spec):
        die("config: compression '%s' is not a spec borg accepts: none, lz4, zstd[,1-22], zlib[,0-9] or "
            "lzma[,0-9], optionally after 'auto,' (and 'obfuscate,<level>,' before that)" % spec)
    rp.compression = spec


DIRECTIVES = {
    "repo_name": d_repo_name, "backup_data": d_backup_data, "backup_drives": d_backup_drives, "keep": d_keep,
    "exclude": d_exclude, "include_only": d_include_only, "include_only_in": d_include_only_in,
    "restore_to": d_restore_to, "archive": d_archive, "compression": d_compression,
}
SIBLING_DIRECTIVES = ("sync_append_only", "sync_with_delete")   # sync-folders keeps its lines here too
SHELL_WORDS = {
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "function",
    "select", "time", "[[", "]]", "[", "{", "}", "!", "source", ".", "eval", "exec", "cd", "echo", "printf",
    "test", "true", "false", "unset", "shift", "return", "exit", "set", "shopt", "alias", "declare", "local",
    "readonly", "typeset", "let", "read", "trap", "wait", "kill", "command", "builtin", "type", "hash",
    "pushd", "popd", "umask", "ulimit", ":", "mapfile", "readarray", "getopts", "break", "continue",
}


# Both files must be owner-only. A mode that only lets others read is tightened
# (chmod only narrows); a symlink, someone else's file, or one others can write
# is refused, since chmod would follow the link and no chmod undoes a write.
def require_private(f):
    if not os.path.lexists(f) or not os.path.exists(f):
        die("%s not found; create it (chmod 600) before running" % f)
    if not os.path.isfile(f):
        die("%s is not a regular file; it must be the file itself" % f)
    if not os.access(f, os.R_OK):
        die("%s exists but is not readable" % f)
    try:
        st = os.stat(f)
    except OSError:
        die("cannot stat %s" % f)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o77 == 0:
        return
    mine, m = st.st_uid == os.getuid(), "%o" % mode
    if mode & 0o22:
        if mine:
            die("%s is writable by group or other (mode %s), so someone else could change what it says; check what "
                "is in it, then: chmod 600 %s" % (f, m, f))
        die("%s is writable by group or other (mode %s) and is not owned by you, so someone else could change what "
            "it says; check what is in it, then its owner must run: chmod 600 %s" % (f, m, f))
    if os.path.islink(f):
        die("%s is reachable by group or other (mode %s) and is a symlink; this will not chmod through it, so fix "
            "the file it points at" % (f, m))
    if not mine:
        die("%s is reachable by group or other (mode %s) and is not owned by you; its owner must run: chmod 600 %s"
            % (f, m, f))
    try:
        os.chmod(f, 0o600)
    except OSError:
        die("%s is reachable by group or other (mode %s) and chmod 600 failed; fix it by hand" % (f, m))
    warn("%s was mode %s, reachable by group or other; tightened it to 600" % (f, m))
    if mode & 0o44:
        warn("it was readable by them until now, so treat anything in it as already read%s"
             % ("; for the passphrase file that means rotating: %s pass-change <repo>" % CMD
                if PASSPHRASE_PATH and os.path.realpath(f) == os.path.realpath(PASSPHRASE_PATH) else ""))


# Directives under a commented-out repo_name would attach to the repo above it.
def _config_prescan(text):
    commented = re.compile(r"^\s*#+\s*repo_name\s+[^\s#]+\s*$")
    opened = re.compile(r"^\s*repo_name(\s|$)")
    directive = re.compile(r"^\s*(%s)(\s|$)" % "|".join(d for d in DIRECTIVES if d != "repo_name"))
    under, bad = 0, []
    for n, line in enumerate(text.split("\n"), 1):
        if commented.match(line):
            under = n
        elif opened.match(line):
            under = 0
        elif under and directive.match(line):
            bad.append("line %d (under line %d)" % (n, under))
    if bad:
        die("config: directives below a commented-out repo_name attach to the repo above it: %s; comment out the "
            "whole block, or none of it" % _csv(bad))


def _cfg_fail(line, what):
    die("failed to load %s: line %d %s" % (CONFIG_FILE, line, what))


_SHELL_CODE = "is shell code (%s); the config is read as settings and directives, not run"


def _load_config_text(text):
    g = globals()
    env_before = set(os.environ)
    variables = dict(os.environ)
    variables.update((s, g[s]) for s in KNOWN_SETTINGS)
    assigned, exported, used = [], set(), set()
    set_pass_msg = "config: set_pass belongs in the passphrase file, not %s; move the line there" % CONFIG_FILE
    pass_vars = ("BORG_PASSPHRASE", "BORG_NEW_PASSPHRASE", "BORG_PASSCOMMAND", "BORG_PASSPHRASE_FD")

    def expand(items, line, words):
        out, quoted = [], False
        for k, v, q in items:
            quoted |= q
            if k == "v":
                used.add(v)
                if v not in variables:
                    _cfg_fail(line, "uses $%s, which is not set" % v)
                val = variables[v]
                if words and not q and re.search(r"[ \t\n]", val):
                    _cfg_fail(line, "uses $%s outside quotes, and its value has spaces, which the config does not "
                                    "split into words; write the words out, or put it in double quotes to keep "
                                    "it one" % v)
                v = val
            out.append(v)
        value = _text("".join(out))
        # A byte that is no UTF-8 cannot reach borg: it takes paths as UTF-8 and
        # dies writing the archive's metadata after reading every file.
        if _NOT_UTF8.search(value):
            _cfg_fail(line, "holds a byte that is not UTF-8 text (saved as Latin-1 or UTF-16?); save the file as "
                            "UTF-8, and list a folder whose own name is not UTF-8 by its parent")
        return value, quoted

    lx = _Lexer(text, expand=True)
    try:
        cmds = lx.commands()
    except _ShellError as e:
        # A passphrase line put here by mistake is refused whole: a reason that
        # quoted part of it would print part of a passphrase.
        if re.match(r"\s*set_pass(\s|$)", text.split("\n")[e.line - 1]):
            die(set_pass_msg)
        if e.what == "unbalanced quote":
            _cfg_fail(e.line, "has an unbalanced quote" + ("; the quote opened on line %d runs on past its line"
                                                             % lx.runon if lx.runon and lx.runon != e.line else ""))
        if e.what == "array:ALL_DRIVES":
            die('config: ALL_DRIVES must be one quoted list of labels, as in ALL_DRIVES="d1 d2", not an array')
        if e.what.startswith("array:"):
            _cfg_fail(e.line, "sets %s as an array; a setting takes one value in quotes" % e.what[6:])
        _cfg_fail(e.line, _SHELL_CODE % e.what)
    for line, words in cmds:
        if _literal(words[0]) == "set_pass":
            die(set_pass_msg)
        if _literal(words[0]) == "export":
            # export puts the variable in the environment of what this runs, borg included.
            names = [w for w in words[1:] if _literal(w) and _NAME.fullmatch(_literal(w))]
            words = [w for w in words[1:] if w not in names]
            exported.update(_literal(w) for w in names)
            exported.update(_assignment(w)[0] for w in words if _assignment(w))
            for v in exported & set(pass_vars):
                _cfg_fail(line, "exports %s; passphrases belong in the passphrase file: set_pass <repo> "
                                "'<passphrase>'" % v)
            if not words:
                continue
            if not all(_assignment(w) for w in words):
                _cfg_fail(line, _SHELL_CODE % "'export' with options")
        if _shell_assignment(words[0]):
            _cfg_fail(line, _SHELL_CODE % "a += or [index]= assignment")
        if all(_assignment(w) for w in words):
            for w in words:
                name, items = _assignment(w)
                if name in pass_vars:
                    _cfg_fail(w.line, "sets %s; passphrases belong in the passphrase file: set_pass <repo> "
                                      "'<passphrase>'" % name)
                if name in DIRECTIVES:
                    _cfg_fail(w.line, "writes the %s directive as a setting; write it as: %s <value>..." % (name, name))
                if name in KNOWN_SETTINGS and St.current_repo:
                    warn("config: line %d sets %s inside repo %s's block; settings apply to every repo, so set it "
                         "once above the blocks" % (w.line, name, St.current_repo))
                items, j = _tilde(items, 0, True), 0
                while j < len(items):     # ~ after = and after each unquoted :, as bash expands an assignment
                    if items[j] == ("c", ":", False):
                        items = _tilde(items, j + 1, True)
                    j += 1
                variables[name] = expand(items, w.line, False)[0]
                assigned.append(name)
            continue
        if _assignment(words[0]):
            _cfg_fail(line, "has more words after a setting; a value with spaces goes in quotes, as in "
                            "ALL_DRIVES=\"d1 d2\"")
        argv = []
        for w in words:
            if _brace_list(w.items):
                _cfg_fail(w.line, "uses a {a,b} or {1..3} list, which the config does not expand; write each "
                                  "word out")
            value, quoted = expand(_tilde(w.items), w.line, True)
            if value or quoted:
                argv.append(value)
        if not argv:
            continue
        name, args = argv[0], argv[1:]
        if name in DIRECTIVES:
            try:
                DIRECTIVES[name](args)
            except SystemExit:
                warn("  (line %d of %s)" % (line, CONFIG_FILE))
                raise
        elif name in KNOWN_SETTINGS and args and args[0].startswith("="):
            _cfg_fail(line, "writes a setting with spaces around '='; write it as %s=\"value\", with none" % name)
        elif name in ("backup", "enabled"):
            # Refused rather than ignored: an unrecognized toggle would leave archiving on.
            die("config: unknown directive '%s'; use 'archive yes' or 'archive no' in %s"
                % (name, CONFIG_FILE))
        elif name in SIBLING_DIRECTIVES:
            continue
        elif name in SHELL_WORDS or shutil.which(name):
            _cfg_fail(line, _SHELL_CODE % ("'%s'" % name))
        else:
            warn("config: ignoring unknown directive '%s'" % name)
            _note_issue("config: ignoring unknown directive '%s'" % name)
    for s in KNOWN_SETTINGS:
        g[s] = variables[s]
    # As the shell passed on an exported name, or a new value for an inherited one.
    for name in exported | (set(assigned) & env_before):
        if name in variables:
            os.environ[name] = variables[name]
    # An uppercase name is the shape of a setting; a misspelt one would leave the
    # built-in value in place. One another line uses is a helper, not a slip.
    for v in sorted(set(assigned) - used):
        if v in KNOWN_SETTINGS or v in env_before or (v in exported and v.upper() not in KNOWN_SETTINGS):
            continue
        if v.upper() in KNOWN_SETTINGS:
            warn("config: %s is not a setting this tool reads; it is spelt %s, so the built-in value stays in place"
                 % (v, v.upper()))
            continue
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", v):
            continue
        if v.startswith("BASH") or v in ("COLUMNS", "LINES", "REPLY", "OPTARG", "OPTIND"):
            continue
        warn("config: %s is not a setting this tool reads (those are MOUNT_BASE, RESTORE_PATH, REPO_SUBDIR, "
             "PASSPHRASE_PATH, ALL_DRIVES and SRC_HOME); a misspelt one leaves the built-in value in place" % v)


def parse_config(passfile_warning=True, cfg_path=None, check_mount_base=True):
    global MOUNT_BASE, RESTORE_PATH, SRC_HOME, PASSPHRASE_PATH, ALL_DRIVES
    cfg = cfg_path or CONFIG_FILE
    if os.path.islink(cfg) and not os.path.exists(cfg):
        die("%s is a symlink to %s, which is not there; mount or restore it, then re-run" % (cfg, os.readlink(cfg)))
    if os.path.exists(cfg):
        require_private(cfg)
        try:
            with open(cfg, "rb") as f:
                text = f.read().decode("utf-8", "surrogateescape")
        except OSError as e:
            die("cannot read %s: %s" % (cfg, e.strerror))
        text = text[1:] if text.startswith("﻿") else text      # a BOM or CRLF changes nothing here
        text = text.replace("\r\n", "\n")
        if "\x00" in text:
            _cfg_fail(text[:text.index("\x00")].count("\n") + 1, "has a NUL byte in it; the config is text")
        _config_prescan(text)
        _load_config_text(text)

    ALL_DRIVES = " ".join(ALL_DRIVES.split())
    for rp in REPOS.values():
        if rp.drives == "all":
            _validate_drives_list("config: backup_drives all for repo %s" % rp.name, ["all"])
            rp.drives = ALL_DRIVES.split()
    MOUNT_BASE = _resolve_home_path(MOUNT_BASE)
    if not MOUNT_BASE:
        die("MOUNT_BASE is empty; set it in %s or keep the baked default" % CONFIG_FILE)
    _require_plain_path("MOUNT_BASE", MOUNT_BASE)
    if check_mount_base and not os.path.isdir(MOUNT_BASE):
        die("MOUNT_BASE '%s' is not a directory; in %s%s set the folder your drives appear under, as a line "
            "MOUNT_BASE=\"/that/folder\"" % (MOUNT_BASE, CONFIG_FILE,
                                            "" if os.path.exists(CONFIG_FILE) else " (create it, a plain text file)"))
    if REPO_SUBDIR:
        _validate_segment("REPO_SUBDIR", REPO_SUBDIR)
    RESTORE_PATH = _resolve_home_path(RESTORE_PATH)
    if RESTORE_PATH:
        _require_plain_path("RESTORE_PATH", RESTORE_PATH)
    # A literal foreign prefix, so not resolved against your own $HOME.
    if SRC_HOME:
        _require_absolute_path("SRC_HOME", SRC_HOME)
        if SRC_HOME.rstrip("/") == "":
            die("config: SRC_HOME is /, which would remap every folder on the machine; set it to the old home "
                "directory, such as /home/alice, or leave it empty")
        SRC_HOME = SRC_HOME[:-1] if SRC_HOME.endswith("/") else SRC_HOME
        _require_plain_path("SRC_HOME", SRC_HOME)
    PASSPHRASE_PATH = _resolve_home_path(PASSPHRASE_PATH)
    if PASSPHRASE_PATH:
        _require_plain_path("PASSPHRASE_PATH", PASSPHRASE_PATH)
        if os.path.exists(PASSPHRASE_PATH) and not os.path.isfile(PASSPHRASE_PATH):
            die("PASSPHRASE_PATH names %s, which is not a file" % PASSPHRASE_PATH)
        if passfile_warning and not os.path.exists(PASSPHRASE_PATH):
            warn("PASSPHRASE_PATH names %s, but no file is there; every repo will be treated as having no stored "
                 "passphrase" % PASSPHRASE_PATH)


def _require_repos_valid():
    if not REPOS:
        die("no repos configured; add repo_name blocks to %s, or create one with: %s init <repo> <folder>..."
            % (CONFIG_FILE, CMD))
    for rp in REPOS.values():
        if not rp.drives:
            die("config: repo %s has no backup_drives line" % rp.name)
        if rp.includes and rp.finclude:
            die("config: repo %s has both include_only and include_only_in; use one repo-wide allowlist, or scope "
                "every allowlist to a folder" % rp.name)
        for ex in (e for e in rp.excludes if e.startswith("/")):
            for src in rp.src:
                if _path_within(src, ex.rstrip("/")):
                    die("config: repo %s excludes %s, which is or contains its backup_data folder %s, so nothing "
                        "of that folder would be archived; remove the exclude, or that folder's backup_data line"
                        % (rp.name, ex, src))
    _require_restore_targets()


# Where an in-place restore puts a folder back: its own path, moved under your
# home when SRC_HOME is set and the folder sat below it.
def _inplace_landing(src):
    parent = os.path.dirname(src)
    if SRC_HOME and _path_within(parent, SRC_HOME):
        parent = HOME + parent[len(SRC_HOME):]
    return parent.rstrip("/") + "/" + os.path.basename(src)


# A restore_to landing must not be, hold, or sit in a live folder (as written,
# or as an in-place restore would remap it), nor overlap another landing.
def _require_restore_targets():
    lands = []
    for rp in REPOS.values():
        for src in rp.src:
            target = rp.restore_to.get(src)
            if not target:
                continue
            land = target.rstrip("/") + "/" + os.path.basename(src)
            for rp2 in REPOS.values():
                for src2 in rp2.src:
                    for live in (src2, _inplace_landing(src2)):
                        if _path_within(land, live) or _path_within(live, land):
                            die("config: restore_to for %s (repo %s) would land at %s, on top of the live folder %s "
                                "(repo %s); a restore there overwrites live data, which is what '%s extract %s -i' "
                                "is for; pick a parent outside it" % (src, rp.name, land, live, rp2.name, CMD,
                                                                      rp2.name))
            for who, other in lands:
                if _path_within(land, other) or _path_within(other, land):
                    die("config: restore_to for %s (repo %s) and for %s both land at or inside %s; one restore would "
                        "write over the other, so give them separate parents" % (src, rp.name, who, land))
            lands.append(("%s (repo %s)" % (src, rp.name), land))


## ─── repo paths and drive membership ─────────────────────────────────
def _repo_parent(drive):
    return MOUNT_BASE + "/" + drive + ("/" + REPO_SUBDIR if REPO_SUBDIR else "")


def _repo_path(drive, r):
    return _repo_parent(drive) + "/" + r


def _drives(r):
    return (REPOS[r].drives or []) if r in REPOS else []


def _archives(r):
    return REPOS[r].archive is not False


def _configured_drives():
    """All drive labels named by any repo or ALL_DRIVES, in stable order."""
    out = []
    for rp in REPOS.values():
        for d in (rp.drives or []):
            if d != "all" and d not in out:
                out.append(d)
    for d in ALL_DRIVES.split():
        if d not in out:
            out.append(d)
    return out


# The repo directory and any REPO_SUBDIR must be real directories on the drive:
# on a drive anyone can write to, a planted symlink would send borg elsewhere.
# The reason, or "" when both are sound.
def _repo_dir_blocker(drive, d):
    try:
        mnt = os.path.realpath(MOUNT_BASE + "/" + drive)
    except OSError:
        mnt = ""
    for q in ([MOUNT_BASE + "/" + drive + "/" + REPO_SUBDIR] if REPO_SUBDIR else []) + [d]:
        if not os.path.lexists(q):
            continue
        real = os.path.realpath(q)
        if os.path.islink(q) or not mnt or not real.startswith(mnt + "/"):
            return ("%s is a symlink or leads off %s (to %s); refusing to use it as a repo directory"
                    % (q, drive, real or "a path that does not resolve"))
    return ""


def _repo_dir_on_drive(drive, d):
    why = _repo_dir_blocker(drive, d)
    if why and why not in St.link_warned:
        St.link_warned.add(why)
        warn(why)
    return not why


# The mountpoint or REPO_SUBDIR of drive that cannot be entered, so whether a
# repo is there cannot be told, or "".
def _hidden_by(drive):
    for p in (MOUNT_BASE + "/" + drive, _repo_parent(drive)):
        if os.path.lexists(p) and not os.access(p, os.X_OK):
            return p
    return ""


# What init must be able to write to: the REPO_SUBDIR when there, else the mountpoint.
def _init_target_dir(drive):
    p = _repo_parent(drive)
    return p if os.path.isdir(p) else MOUNT_BASE + "/" + drive


def _require_declared_repo(r, cmd=""):
    if r in REPOS:
        return
    if r in ALL_DRIVES.split() or any(r in rp.drives for rp in REPOS.values()):
        die_usage("'%s' is a drive, not a repo; %s takes the repo first%s"
                  % (r, cmd or CMD, (", then the drive: %s %s <repo> %s" % (CMD, cmd, r)) if cmd in ("list", "check")
                     else ""))
    die("%s is not a configured repo (check %s)" % (r, CONFIG_FILE))


def _require_repo_drive(r, d):
    if d not in _drives(r):
        die("%s is not a configured drive for %s (it has: %s)" % (d, r, _csv(_drives(r))))


# A bare name no config declares, found on mounted drives, is used as a repo
# of those drives; nothing is written.
def _adopt_drive_repo(name):
    if name in ("", ".", "..") or name.startswith("-") or re.search(r"[^A-Za-z0-9._-]", name):
        return False
    hits = [d for d in ALL_DRIVES.split() if _mounted(d) and os.path.isdir(_repo_path(d, name))
            and _repo_dir_on_drive(d, _repo_path(d, name))]
    if not hits:
        return False
    d_repo_name([name])
    d_backup_drives(hits)
    REPOS[name].adopted = True
    say("'%s' is not in %s; using the repo directory found on: %s" % (name, CONFIG_FILE, _csv(hits)))
    return True


## ─── prompts ─────────────────────────────────────────────────────────
# A prompt goes to the terminal even when stderr is a file (`2>log`), since a
# question nobody sees is a run that hangs.
def _prompt(text):
    if _tty(2):
        _out(sys.stderr, text)
        return
    try:
        with open("/dev/tty", "w") as t:
            t.write(text)
    except OSError:
        _out(sys.stderr, text)


# Echo off on the terminal for as long as a passphrase may be typed: not just
# while the prompt waits, but across the borg probes before and between the
# prompts, which take long enough for a passphrase typed ahead to show otherwise.
class _EchoOff:
    def __enter__(self):
        self.fd, self.old = (sys.stdin.fileno() if sys.stdin else 0), None
        if _tty(self.fd):
            try:
                self.old = termios.tcgetattr(self.fd)
                new = termios.tcgetattr(self.fd)
                new[3] &= ~termios.ECHO
                termios.tcsetattr(self.fd, termios.TCSANOW, new)
            except termios.error:
                self.old = None
        return self

    def __exit__(self, *exc):
        if self.old is not None:
            termios.tcsetattr(self.fd, termios.TCSANOW, self.old)


def _read_answer(prompt, secret=False):
    """One line typed at the terminal; end of input ends the run. A secret is read
    with echo off from before the prompt shows, and kept exactly as typed."""
    with _EchoOff() if secret else contextlib.nullcontext():
        try:
            _prompt(prompt)
            St.prompting = True
            line = sys.stdin.readline() if sys.stdin else ""
        finally:
            St.prompting = False
    if secret or line == "":
        _prompt("\n")
    if line == "":
        die("no answer; aborted")
    return line[:-1] if line.endswith("\n") else line


def _ask(prompt):
    return _read_answer(prompt).strip()


def _yes(ans):
    return ans in ("y", "Y") or ans.lower() == "yes"


def _ask_secret(prompt):
    return _read_answer(prompt, secret=True)


## ─── passphrase file: read, write, load ──────────────────────────────
# Plaintext or gpg is read from the content: plaintext carries set_pass lines
# in the clear (a BOM allowed), ciphertext carries control bytes. Read by grep
# in a child, so a plaintext file's passphrases never enter this process.
def _pass_source_kind():
    p = PASSPHRASE_PATH
    if not p or not os.path.exists(p):
        return "none"
    if Sig.hidden:      # a hidden child reads the whole file anyway
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            return "plain"
        if re.search(rb"(?m)^(\xef\xbb\xbf)?[ \t\n\v\f\r]*set_pass[ \t\n\v\f\r]", data):
            return "plain"
        if re.search(rb"(?m)^-----BEGIN PGP MESSAGE-----", data) or re.search(rb"[\x01-\x08\x0e-\x1f\x7f]", data):
            return "gpg"
        return "plain"
    env = dict(os.environ, LC_ALL="C")

    def grep(*args):
        return _run(["grep", "-qa"] + list(args) + ["--", p], env=env, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL).returncode == 0
    if grep("-E", b"^(\xef\xbb\xbf)?[[:space:]]*set_pass[[:space:]]"):
        return "plain"
    if grep(b"^-----BEGIN PGP MESSAGE-----") or grep(b"[\x01-\x08\x0e-\x1f\x7f]"):
        return "gpg"
    return "plain"


# The cleartext; gpg decrypts through a pipe, never to disk. A BOM or CRLF
# would become part of the passphrases, so either is refused.
def _pass_cleartext():
    kind = _pass_source_kind()
    if kind == "none":
        die("no passphrase file at %s to read" % PASSPHRASE_PATH)
    if kind == "gpg":
        need("gpg")
    require_private(PASSPHRASE_PATH)
    if kind == "plain":
        try:
            with open(PASSPHRASE_PATH, "rb") as f:
                ct = f.read()
        except OSError:
            die("could not read %s" % PASSPHRASE_PATH)
    else:
        r = _run(["gpg", "--quiet", "--decrypt", PASSPHRASE_PATH], stdout=subprocess.PIPE)
        if r.returncode != 0:
            die("could not decrypt %s" % PASSPHRASE_PATH)
        ct = r.stdout
    if b"\x00" in ct:
        die("%s holds NUL bytes (saved as UTF-16?); save it as UTF-8 text" % PASSPHRASE_PATH)
    if ct.startswith(b"\xef\xbb\xbf"):
        die("%s starts with a byte-order mark, which would become part of its first line; save it without one"
            % PASSPHRASE_PATH)
    if b"\r" in ct:
        die("%s has Windows line endings, which would put a CR on the end of every passphrase in it; convert it "
            "to plain newlines" % PASSPHRASE_PATH)
    return ct.decode("utf-8", "surrogateescape")


# The key ids the file is encrypted to (--list-only decrypts nothing); a hidden
# recipient lists as zeros and names no key.
def _pass_recipients():
    try:
        r = _run(["gpg", "--list-only", "--list-packets", PASSPHRASE_PATH], stdout=subprocess.PIPE,
                 stderr=subprocess.DEVNULL, text=True, errors="replace")
    except OSError:
        return [], ""
    kids = []
    for m in re.finditer(r"keyid ([0-9A-Fa-f]{8,})", r.stdout):
        if not re.fullmatch(r"0*", m.group(1)) and m.group(1) not in kids:
            kids.append(m.group(1))
    return kids, r.stdout


def _pass_armored():
    try:
        with open(PASSPHRASE_PATH, "rb") as f:
            return f.read(32).startswith(b"-----BEGIN PGP")
    except OSError:
        return False


def _encrypt_to(kids):
    # The recipients are the file's own, so gpg is not to stop and ask about
    # their trust; the ! keeps each exact subkey, not the key's newest one.
    return (["gpg", "--quiet", "--batch", "--yes", "--trust-model", "always", "--encrypt"]
            + (["--armor"] if _pass_armored() else []) + [a for k in kids for a in ("-r", k + "!")])


# Both files are replaced through a temp file beside them.
def _require_replaceable(f):
    target = os.path.realpath(f)
    try:
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(target) + ".", dir=os.path.dirname(target))
        os.close(fd)
        os.unlink(tmp)
    except OSError:
        die("cannot create a file beside %s, which updating it needs (is its directory writable?); nothing was "
            "changed" % f)


# Everything that could stop _pass_write, checked before anything changes. A
# file encrypted with a passphrase rather than to a key can be read, not rewritten.
def _pass_write_check():
    _require_replaceable(PASSPHRASE_PATH)
    if _pass_source_kind() != "gpg":
        return
    need("gpg")
    kids, listing = _pass_recipients()
    if not kids:
        if "symkey enc packet" in listing:
            die("%s is encrypted with a passphrase, not to a key, so this tool can read it but not rewrite it; "
                "re-encrypt it to your key (gpg -d %s | gpg -e -r <your key> -o <new file>), point PASSPHRASE_PATH "
                "at the new file, then re-run; nothing was changed" % (PASSPHRASE_PATH, PASSPHRASE_PATH))
        die("cannot read the GPG recipients of %s (hidden recipients?), so it cannot be re-encrypted; re-encrypt "
            "it to your key by hand, then re-run; nothing was changed" % PASSPHRASE_PATH)
    if re.search(r"keyid 0{16}", listing):
        die("%s is also encrypted to a hidden recipient, which a rewrite cannot keep; re-encrypt it without one, "
            "then re-run; nothing was changed" % PASSPHRASE_PATH)
    if _run(_encrypt_to(kids) + ["--output", "/dev/null"], stdin=subprocess.DEVNULL).returncode != 0:
        die("a trial encryption to the recipients of %s failed (is each recipient's public key in your keyring, "
            "and unexpired?); nothing was changed" % PASSPHRASE_PATH)


def _discard(tmp):
    if tmp and os.path.lexists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass


# The passphrase file's new content, written (an encrypted one re-encrypted to
# its own recipients and read back) to a temp file beside it, ready for
# _commit: everything that could fail happens here, before any drive changes.
def _pass_prepare(content):
    target = os.path.realpath(PASSPHRASE_PATH)
    kind = _pass_source_kind()
    if kind == "none":
        die("no passphrase file at %s to update; create it first" % PASSPHRASE_PATH)
    try:
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(target) + ".", dir=os.path.dirname(target))
    except OSError as e:
        die("could not create a temp file beside %s: %s" % (PASSPHRASE_PATH, e.strerror))
    data = content.encode("utf-8", "surrogateescape")
    try:
        if kind == "plain":
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
            except OSError as e:
                die("could not write %s: %s" % (tmp, e.strerror))
        else:
            os.close(fd)
            need("gpg")
            kids, _ = _pass_recipients()
            if not kids:
                die("cannot read the GPG recipients of %s to re-encrypt it; re-encrypt the file to your key by hand"
                    % PASSPHRASE_PATH)
            if _run(_encrypt_to(kids) + ["--output", tmp], input=data).returncode != 0:
                die("re-encryption of %s failed" % PASSPHRASE_PATH)
            if _run(["gpg", "--quiet", "--decrypt", tmp], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL).returncode != 0:
                die("re-encrypted %s failed to decrypt; original kept" % PASSPHRASE_PATH)
        try:
            os.chmod(tmp, 0o600)        # after the write: gpg --output may recreate it under the umask
        except OSError as e:
            die("could not make %s owner-only: %s" % (tmp, e.strerror))
    except BaseException:
        _discard(tmp)
        raise
    return tmp


# Swap a prepared file in; the swap goes to the real file, so a symlink stays a
# link, and the data is on disk first, so a power cut cannot leave it empty.
def _commit(tmp, target, failed):
    try:
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, os.path.realpath(target))
    except OSError as e:
        _discard(tmp)
        die("%s: %s" % (failed, e.strerror))


def _pass_write(content):
    _commit(_pass_prepare(content), PASSPHRASE_PATH, "could not write %s" % PASSPHRASE_PATH)


# The set_pass lines, read as text one line at a time, so a bad line costs only
# its own repo. A reason names the line by number and never repeats a word of
# it: without its name, a line's first word is the passphrase.
def _pass_parse(ct):
    passes, bad, first, bad_lines, odd = {}, {}, {}, [], {}
    blank = re.compile(r"^\s*(#|$)")
    named = re.compile(r"""^\s*set_pass\s+([^\s'"]+)""")
    for n, line in enumerate(ct.split("\n"), 1):
        if blank.match(line):
            continue
        m = named.match(line)
        name = m.group(1) if m else ""
        try:
            cmds = _Lexer(line, expand=False).commands()
        except _ShellError as e:
            if name:
                passes.pop(name, None)
                bad[name] = "line %d is not a usable set_pass line (%s)" % (
                    n, "an unbalanced quote" if e.what == "unbalanced quote" else "a | & ( ) < or > outside quotes")
                first.setdefault(name, n)
            else:
                bad_lines.append(n)
            continue
        line_ok, on_line = True, []
        for _, words in cmds:
            argv = [_text("".join(v for k, v, q in w.items if k == "c")) for w in words]
            if argv[0] != "set_pass":
                # A setting alone harms nothing; any other command spoils the line.
                line_ok = line_ok and all(_assignment(w) for w in words)
                continue
            nm = argv[1] if len(argv) > 1 else ""
            if not nm:
                line_ok = False
                continue
            on_line.append(nm)
            if any(_NOT_UTF8.search(a) for a in argv):
                # borg reads the passphrase as UTF-8 text and would die on the byte.
                passes.pop(nm, None)
                bad[nm] = "line %d holds a byte that is not UTF-8 text (saved as Latin-1 or UTF-16?); save the file as UTF-8" % n
            elif len(argv) != 3:
                passes.pop(nm, None)
                bad[nm] = ("line %d does not have exactly one passphrase after the name (an unquoted space splits "
                           "one in two; use single quotes)" % n)
            elif argv[2] == "":
                passes.pop(nm, None)
                bad[nm] = "line %d gives it an empty passphrase" % n
            elif nm in bad:
                bad[nm] += "; line %d sets it again" % n
            elif nm in passes:
                del passes[nm]
                bad[nm] = "lines %s and %d both set it" % (first.get(nm, "?"), n)
            else:
                passes[nm] = argv[2]
                if words[2].odd:
                    odd.setdefault(nm, n)
            first.setdefault(nm, n)
        if not line_ok:
            for nm in set(on_line) | ({name} if name else set()):
                passes.pop(nm, None)
                bad[nm] = "line %d holds more than set_pass lines (another command on it)" % n
                first.setdefault(nm, n)
            if not on_line and not name:
                bad_lines.append(n)
    return passes, bad, bad_lines, odd


# Hidden value child, run by borg: prints one repo's passphrase. The only place
# a stored passphrase is held on a routine run, in a process that lives a moment.
def _emit_pass(args):
    global PASSPHRASE_PATH
    if len(args) != 2:
        die_usage("_emit-pass needs <file> <repo>")
    PASSPHRASE_PATH, repo = args
    if _pass_source_kind() == "none":
        die("no passphrase file at %s" % PASSPHRASE_PATH)
    passes, bad, _, _ = _pass_parse(_pass_cleartext())
    if repo in bad:
        die("the set_pass line for %s in %s cannot be used: %s" % (repo, PASSPHRASE_PATH, bad[repo]))
    if not passes.get(repo):
        die("no passphrase for %s in %s" % (repo, PASSPHRASE_PATH))
    sys.stdout.buffer.write(passes[repo].encode("utf-8", "surrogateescape"))
    sys.stdout.buffer.flush()
    sys.exit(0)


# Hidden names child: per asked repo '+<repo>' (usable), '!<repo>\t<why>'
# (unusable), '~<repo>\t<line>' (read differently than bash would have), and
# '?\t<why>' for anything else. Names and reasons only, never a value. Exits 4
# when the file holds lines but no entry at all (passphrases written as
# assignments); a file of only comments is simply empty.
def _pass_names(args):
    global PASSPHRASE_PATH
    if not args:
        die_usage("_pass-names needs <file> [<repo>...]")
    PASSPHRASE_PATH, asked = args[0], set(args[1:])
    if _pass_source_kind() == "none":
        sys.exit(0)
    ct = _pass_cleartext()
    passes, bad, bad_lines, odd = _pass_parse(ct)
    out = ["+" + k for k in passes if k in asked]
    out += ["!%s\t%s" % (k, why) if k in asked else "?\t%s, so it is ignored" % why for k, why in bad.items()]
    out += ["~%s\t%d" % (k, n) for k, n in odd.items() if k in asked]
    if bad_lines:
        out.append("?\tline(s) %s set no repo passphrase and are ignored" % " ".join(str(n) for n in bad_lines))
    sys.stdout.write("".join(line + "\n" for line in out))
    sys.stdout.flush()
    if not passes and not bad and not bad_lines and re.search(r"(?m)^[ \t]*[^#\s]", ct):
        sys.exit(4)
    sys.exit(0)


# Learn once, through the names child, which repos have a passphrase, so this
# process knows them without holding a value. An unreadable file marks itself
# unreadable; an empty one is how a passphrase file starts.
def _load_pass_names(*extra):
    if St.pass_names_loaded:
        return
    St.pass_names_loaded = True
    if _pass_source_kind() == "none":
        return
    require_private(PASSPHRASE_PATH)
    _out(sys.stdout, "")
    r = _run(_self_cmd("_pass-names", PASSPHRASE_PATH) + list(REPOS) + list(extra),
             stdout=subprocess.PIPE, text=True, errors="surrogateescape")
    if r.returncode == 4:
        St.pass_names_unreadable = True
        warn("%s defines no repo passphrase; every line must read: set_pass <repo> '<passphrase>'" % PASSPHRASE_PATH)
        return
    if r.returncode != 0:
        St.pass_names_unreadable = True
        warn("could not read passphrases from %s (the reason is above; for an encrypted file: can gpg decrypt it "
             "now, i.e. is gpg-agent running and the key present?)" % PASSPHRASE_PATH)
        return
    for line in r.stdout.splitlines():
        head, tab, rest = line.partition("\t")
        if line.startswith("+") and len(line) > 1:
            PASS_NAMES.add(line[1:])
        elif line.startswith("!") and tab:
            PASS_BAD_NAMES[head[1:]] = rest
            warn("the set_pass line for %s in %s cannot be used: %s; %s is treated as having no stored passphrase "
                 "until it is fixed" % (head[1:], PASSPHRASE_PATH, rest, head[1:]))
        elif line.startswith("~") and tab:
            warn("the set_pass line for %s in %s (line %s) has a $, a backtick, a ~, a {a,b} list, a wildcard or a "
                 "trailing backslash outside single quotes: it is read exactly as written, where older versions of "
                 "this tool let bash expand it, so a repo created by one of them may have the expanded form as its "
                 "passphrase" % (head[1:], PASSPHRASE_PATH, rest))
        elif line.startswith("?") and tab:
            warn("%s: %s" % (PASSPHRASE_PATH, rest))


def _repo_has_pass(r):
    _load_pass_names()
    return r in PASS_NAMES


# Refuse unless there is a passphrase file to store into; init, which only adds
# lines, offers to create an empty one at a terminal (once ask is set).
def _require_pass_file(what, holds="", ask=True):
    if _pass_source_kind() != "none":
        return
    holds = holds or "a set_pass <repo> '<passphrase>' line"
    if not PASSPHRASE_PATH:
        if what == "init":
            die("init stores passphrases in a passphrase file, and none is configured; add PASSPHRASE_PATH="
                "\"$HOME/.borg-pass\" (any name) to %s, then re-run: init creates the file if it is not there and "
                "stores each repo's passphrase in it as a set_pass line" % CONFIG_FILE)
        die("%s stores passphrases in a passphrase file, and none is configured; add a PASSPHRASE_PATH line to %s "
            "pointing at one (any name, gpg-encrypted or plaintext, chmod 600) that holds %s, then re-run"
            % (what, CONFIG_FILE, holds))
    if what == "init" and _tty(0):
        if not ask:
            return
        if not _yes(_ask("%s is not there yet; create it now, empty and owner-only, for init to store passphrases "
                         "in? [y/N] " % PASSPHRASE_PATH)):
            die("nothing changed; create %s (chmod 600), then re-run" % PASSPHRASE_PATH)
        try:
            os.close(os.open(PASSPHRASE_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except OSError as e:
            die("could not create %s: %s" % (PASSPHRASE_PATH, e.strerror))
        say("created %s" % PASSPHRASE_PATH)
        return
    die("%s stores passphrases in %s, which is not there yet; create it (chmod 600)%s, then re-run"
        % (what, PASSPHRASE_PATH, "" if what == "init" else " holding " + holds))


## ─── passphrases typed at the terminal (no stored one) ───────────────
# Asked once per repo per run, checked against a copy, and handed to borg
# through a fresh pipe on every call, as the bytes typed; never in borg's
# environment or a file.
def _ask_notice(why, what):
    warn("%s; asking once for the passphrase of %s" % (why, what))


# Why borg has no stored passphrase for a repo: the one clause every command
# puts in its "skipped" line or its asking notice.
def _nopass_reason(repo):
    if not PASSPHRASE_PATH:
        return "no passphrase file configured"
    if St.pass_names_unreadable:
        return "no passphrase is available from %s" % PASSPHRASE_PATH
    if repo in PASS_BAD_NAMES:
        return "the set_pass line for %s in %s cannot be used (see above)" % (repo, PASSPHRASE_PATH)
    return "no stored passphrase for %s" % repo


def _typed(key, copies, reading=True, notice=None):
    """Ask for the passphrase of `key` (a repo, or a repo's path) until a copy,
    from `copies` as (dir, drive), takes it; False after three every answering
    copy refuses it. A copy that cannot answer (locked, damaged, on another
    passphrase) passes the question to the next; when none can, the passphrase
    is kept and each says why where it is used. First tried with none at all:
    an unencrypted repo opens, and is then never asked about. `notice`, (why,
    what) for _ask_notice, is said inside the echo-off span, since it invites
    typing."""
    def tried(pw, env=NOSYS):
        refused = []
        for d, drive in copies:
            rc = _opens(d, pw=pw, err=True, env=env)
            if rc == 0:
                return 0, []
            if rc == 52:
                refused.append(drive or d)
        return (52 if refused else None), refused
    # Only a read (extract, list, check) may take an unencrypted repo borg has
    # not seen before; a backup into one is for borg to question.
    env = dict(NOSYS, BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK="yes") if reading else NOSYS
    with _EchoOff():        # each probe takes a moment; a passphrase typed ahead must not show
        if notice:
            _ask_notice(*notice)
        if tried(b"", env)[0] == 0:
            TYPED[key] = b""
            if reading:
                UNENC.add(key)
            return True
        for _ in range(3):
            pw = _ask_secret("passphrase of %s: " % key).encode(sys.stdin.encoding or "utf-8", "surrogateescape")
            verdict, refused = tried(pw)
            if verdict != 52:
                TYPED[key] = pw
                return True
            warn("that passphrase does not open %s" % ("%s's copy on %s" % (key, _csv(refused)) if copies[0][1]
                                                       else _csv(refused)))
    warn("3 incorrect passphrases for %s" % key)
    return False


# The mounted copies of repo borg can read, as (dir, drive), in config order;
# need="write" keeps only copies a backup can write, "check" drops copies on a
# read-only mount (borg check rewrites the repo's config), so no passphrase is
# asked for a copy the command cannot use anyway.
def _readable_copies(repo, only=None, need="read"):
    out = []
    for d in _drives(repo):
        p = _repo_path(d, repo)
        if (not only or d == only) and _mounted(d) and not _repo_dir_blocker(d, p) and os.path.isdir(p) \
                and not _first_blocked(p, os.R_OK):
            if need == "write" and _first_blocked(p, os.W_OK):
                continue
            m = _mount_of(p)
            if need == "check" and m and _ro(m[1]):
                continue
            out.append((p, d))
    return out


# Ask now, before the long part, for each repo's passphrase (a repo with no
# copy to check it on is left to say why where it is used). `why(repo)` heads
# one notice per repo; without it one notice covers them all. Returns the
# repos no passphrase opened.
def _ask_each(repos, why=None, only=None, need="read"):
    todo = [(r, _readable_copies(r, only, need)) for r in repos]
    todo = [(r, copies) for r, copies in todo if copies]
    failed = []
    for i, (r, copies) in enumerate(todo):
        if why is not None:
            notice = (why(r), r)
        else:
            notice = ("no passphrase file configured", r if len(todo) == 1 else "each repo") if i == 0 else None
        if not _typed(r, copies, reading=need != "write", notice=notice):
            failed.append(r)
    return failed


## ─── passphrase file edits ───────────────────────────────────────────
# Run fn; when it stops the run, add msg as a second line. A signal goes on as it is.
def _or_die(fn, msg):
    try:
        return fn()
    except SystemExit as e:
        if isinstance(e.code, int) and e.code >= 128:
            raise
        die(msg)


def _single_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


# The file's content with one repo's value replaced. Only a line holding that
# one entry is rewritten (name, one value, optional comment kept); dies with
# nothing changed otherwise, before pass-change touches a drive.
def _pass_edit_value(label, new_pass):
    ct = _or_die(_pass_cleartext, "could not read %s; nothing was changed" % PASSPHRASE_PATH)
    found, out = False, []
    for line in ct.rstrip("\n").split("\n"):
        try:
            cmds = _Lexer(line, expand=False).commands()
        except _ShellError:
            cmds = []
        if len(cmds) == 1 and len(cmds[0][1]) == 3:
            w = cmds[0][1]
            if _literal(w[0]) == "set_pass" and _literal(w[1]) == label:
                line = line[:w[2].start] + _single_quote(new_pass) + line[w[2].end:]
                found = True
        out.append(line)
    if not found:
        die("the set_pass line for %s in %s is not in a form this can rewrite (it must hold that one entry: set_pass "
            "%s '<passphrase>', name unquoted, nothing after it but a comment); nothing was changed"
            % (label, PASSPHRASE_PATH, label))
    return "".join(line + "\n" for line in out)


# The file's content with one set_pass label changed, value and spacing kept.
def _pass_edit_label(old, new):
    ct = _or_die(_pass_cleartext, "could not read %s; nothing was changed" % PASSPHRASE_PATH)
    found, out = False, []
    rx = re.compile(r"^(\s*set_pass\s+)(\S+)(\s+.+)$")
    for line in ct.rstrip("\n").split("\n"):
        m = rx.match(line)
        if m and m.group(2) == old:
            line = m.group(1) + new + m.group(3)
            found = True
        out.append(line)
    if not found:
        die("the set_pass line for %s in %s is not in a form this can rewrite (write it as: set_pass %s "
            "'<passphrase>', name unquoted); nothing was changed" % (old, PASSPHRASE_PATH, old))
    return "".join(line + "\n" for line in out)


## ─── config edits: append a repo block, rename a repo ────────────────
# Each builds the new content first, so every refusal comes before anything
# changes, then swaps it in through a temp file, keeping the mode and every
# other line (a sibling tool's included). rename prepares first and commits
# after the drives are renamed, so no write can fail once they are.
def _config_prepare(content):
    target = os.path.realpath(CONFIG_FILE)
    try:
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(target) + ".", dir=os.path.dirname(target))
    except OSError as e:
        die("could not create a temp file beside %s: %s" % (CONFIG_FILE, e.strerror))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content.encode("utf-8", "surrogateescape"))
        os.chmod(tmp, stat.S_IMODE(os.stat(target).st_mode) if os.path.exists(target) else 0o600)
    except OSError as e:
        _discard(tmp)
        die("could not write %s: %s" % (tmp, e.strerror))
    return tmp


def _write_config(content):
    _commit(_config_prepare(content), CONFIG_FILE, "failed to update %s" % CONFIG_FILE)


def _config_renamed(old, new):
    try:
        with open(CONFIG_FILE, "rb") as f:
            lines = f.read().decode("utf-8", "surrogateescape").split("\n")
    except OSError:
        lines = [""]
    if lines[-1] == "":
        lines.pop()
    found = False
    rx = re.compile(r"^(\s*repo_name\s+)([^\s#]+)(\s.*)?$")
    for i, line in enumerate(lines):
        m = rx.match(line)
        if m and m.group(2) == old:
            lines[i] = m.group(1) + new + (m.group(3) or "")
            found = True
    if not found:
        die("no line in %s reads 'repo_name %s' in a form this can rewrite (a quoted name is not rewritten; write "
            "it unquoted); nothing was changed" % (CONFIG_FILE, old))
    return "".join(line + "\n" for line in lines)


# A new repo block. A path typed here means what it would to your shell
# (relative to the current directory) and is written out absolute.
def _new_repo_block(repo, drives, paths):
    body, taken = ["repo_name " + repo], []
    for p in paths:
        if p == "~" or p.startswith("~/"):
            ab = HOME + p[1:]
        else:
            ab = p if p.startswith("/") else _cwd() + "/" + p
        ab = os.path.normpath(ab)
        if ab.startswith("//"):
            ab = "/" + ab.lstrip("/")
        if not os.path.isdir(ab):
            die("no folder at %s; init backs up folders that exist, so create it or fix the path; nothing was changed"
                % ab)
        if "\n" in ab or "\r" in ab:
            die("%r has a line break in its path, which the config cannot hold; nothing was changed" % ab)
        base = os.path.basename(ab)
        _validate_segment("backup_data folder name (basename)", base, cfg=False, folder=True)
        for q in taken:
            if _path_within(ab, q) or _path_within(q, ab):
                die("%s and %s are one inside the other; a folder is backed up with everything under it, so give "
                    "only the outer one" % (ab, q))
        if base in (os.path.basename(q) for q in taken):
            die("two folders named '%s' would collide at the archive root: %s" % (base, ab))
        taken.append(ab)
        body.append("backup_data " + shlex.quote(ab))
    body += ["backup_drives " + drives,
             "# keep daily=30 weekly=12 monthly=-1",
             "# exclude '**/cache/**' '**/node_modules/**'     # denylist (shell-style globs)",
             "# include_only '**/wanted'                          # repo-wide allowlist",
             '# include_only_in "$HOME/sub" \'**/wanted\'          # allowlist one folder, others whole',
             "# compression auto,zstd,10"]
    return "".join(line + "\n" for line in body), taken


# Appended to the config as it is now, so an edit saved during the prompts is kept.
def _append_config_block(block):
    existing = ""
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "rb") as f:
            existing = f.read().decode("utf-8", "surrogateescape").rstrip("\n")
    _write_config(existing + "\n\n" + block if existing else block)


## ─── init's passphrases ──────────────────────────────────────────────
def _ask_new_pass(repo):
    if not _tty(0):
        die("no passphrase stored for %s and no terminal to prompt; add a set_pass %s '<passphrase>' line to %s, then "
            "re-run" % (repo, repo, PASSPHRASE_PATH))
    p1 = _ask_secret("passphrase for %s: " % repo)
    if not p1:
        die("empty passphrase; nothing stored")
    if _ask_secret("confirm: ") != p1:
        die("passphrases did not match; nothing stored")
    _require_plain_pass(p1, "nothing stored")
    return p1


# A line break would end the set_pass line early, and a NUL cannot reach borg.
def _require_plain_pass(pw, then):
    if re.search("[\r\n\x00]", pw):
        die("a passphrase cannot hold a line break or a NUL byte; %s" % then)


# Store a repo's passphrase (_init_passphrase has settled that none is stored).
def _store_pass(repo, pw):
    _require_pass_file("init")
    current = _or_die(_pass_cleartext, "could not read %s" % PASSPHRASE_PATH)
    line = "set_pass %s %s\n" % (repo, _single_quote(pw))
    content = current.rstrip("\n") + "\n" + line if current else line
    _or_die(lambda: _pass_write(content), "could not store a passphrase for %s in %s (see above); nothing was stored"
            % (repo, PASSPHRASE_PATH))
    PASS_NAMES.add(repo)
    say("stored a passphrase for %s in %s" % (repo, PASSPHRASE_PATH))


# The first copy of repo on `drives` that is a real repo (not a failed init's
# stub), as (drive, dir); ("?", drive, dir) for one that cannot be looked into,
# unless hidden is 'skip'; None when there is none.
def _existing_copy(repo, hidden, drives):
    for d in drives:
        if not _mounted(d):
            continue
        dr, parent = _repo_path(d, repo), _repo_parent(d)
        if not os.access(MOUNT_BASE + "/" + d, os.X_OK) or (os.path.exists(parent) and not os.access(parent, os.X_OK)):
            if hidden == "skip":
                continue
            return ("?", d, parent)
        if not os.path.isdir(dr) or _repo_dir_blocker(d, dr):
            continue
        if not os.access(dr, os.X_OK):
            if hidden == "skip":
                continue
            return ("?", d, dr)
        if os.path.isfile(dr + "/config") and not _repo_is_stub(dr):
            return (d, dr)
    return None


# borg's code for opening the copy at d with the stored passphrase of `key`, or
# with `pw`: one borg list, so a copy that would refuse is found before any change.
def _opens(d, key=None, pw=None, err=False, env=NOSYS):
    lock = [] if os.access(d, os.W_OK) else ["--bypass-lock"]
    rc, _, _ = _borg(["list"] + lock + ["--short", "--last", "1"], at=d, key=key, pw=pw, out=True, err=err, env=env)
    return rc


# A file that cannot be read looks like one with no lines, so every repo would
# be asked for a new passphrase while its line sat unread; refused instead.
def _init_pass_readable(*names):
    if _pass_source_kind() == "none":
        return
    _load_pass_names(*names)
    if St.pass_names_unreadable:
        die("init reads and stores passphrases in %s, and it could not be read (see above); nothing was changed"
            % PASSPHRASE_PATH)


# Settle a repo's passphrase before any copy is created: the stored one, or one
# asked for now. A copy already on a drive decides it: a stored line must open
# it, and with none the passphrase asked for is that copy's, checked against
# it. adopting: the block is being written now. False, said, on any mismatch.
def _init_passphrase(repo, adopting, drives):
    if repo in PASS_BAD_NAMES:
        warn("%s's set_pass line cannot be used (see above); fix it, then re-run" % repo)
        return False
    creates = any(_mounted(x) and not os.path.lexists(_repo_path(x, repo)) for x in drives)
    stored = _repo_has_pass(repo)
    if stored and not creates and not adopting:
        return True
    # A copy that cannot be seen matters only when a passphrase would be made up here.
    hit = _existing_copy(repo, "skip" if stored else "report", drives)
    if hit and hit[0] == "?":
        _, d, dr = hit
        warn("cannot look inside %s, so whether it already holds %s, and with which passphrase, cannot be told; "
             "nothing was created for %s" % (dr, repo, repo))
        if adopting:
            _unwritable_hint(dr, d)
        return False
    if stored:
        say("using the passphrase already stored for %s in %s" % (repo, PASSPHRASE_PATH))
        if not hit:
            return True
        d, dr = hit
        rc = _opens(dr, key=repo)
        if rc == 52:
            warn("the passphrase stored for %s does not open its copy on %s (%s), so new copies would not match it; "
                 "fix its set_pass line, then re-run; nothing was created for %s" % (repo, d, dr, repo))
        elif rc != 0:
            _borg_failure_hint(rc, repo, dr, d)
            warn("could not open %s's copy on %s (%s) to check the stored passphrase against it (borg exited %d; "
                 "its reason is above); nothing was created for %s" % (repo, d, dr, rc, repo))
        return rc == 0
    if not hit:
        # An unmounted drive may hold a copy with its own passphrase.
        away = [x for x in drives if not _mounted(x)]
        if away:
            if not _tty(0):
                warn("no copy of %s is on the drives mounted now and none is stored for it, and %s is not mounted; "
                     "mount every drive of %s, or add its set_pass line to %s, then re-run"
                     % (repo, " ".join(away), repo, PASSPHRASE_PATH))
                return False
            warn("no copy of %s is on the drives mounted now, and %s is not mounted; if %s has a copy there, that "
                 "copy has its own passphrase, and a new one here would split the repo in two"
                 % (repo, " ".join(away), repo))
            if not _yes(_ask("give %s a new passphrase? [y/N] " % repo)):
                warn("nothing was created for %s; mount %s and re-run, or add its set_pass line to %s"
                     % (repo, " ".join(away), PASSPHRASE_PATH))
                return False
        _store_pass(repo, _ask_new_pass(repo))
        return True
    d, dr = hit
    if not _tty(0):
        warn("%s already has a copy on %s and no passphrase stored; run this from a terminal to give that copy's "
             "passphrase, or add a set_pass %s '<its passphrase>' line to %s" % (repo, d, repo, PASSPHRASE_PATH))
        return False
    warn("%s already has a copy on %s (%s), so its passphrase is that copy's" % (repo, d, dr))
    pw = _ask_secret("current passphrase of %s: " % repo)
    if not pw:
        warn("no passphrase given; nothing was stored for %s" % repo)
        return False
    rc = _opens(dr, pw=pw)
    if rc == 52:
        warn("that passphrase does not open %s's copy on %s; nothing was stored" % (repo, d))
        return False
    if rc != 0:
        _borg_failure_hint(rc, repo, dr, d)
        warn("could not open %s's copy on %s to check that passphrase (borg exited %d); nothing was stored"
             % (repo, d, rc))
        return False
    _store_pass(repo, pw)
    return True


## ─── claim: take ownership of one drive's repos ──────────────────────
# chown follows a link it is given, and a link in a parent takes even chown -R
# with it, so every path claim takes must be a real directory on the drive.
def _claim_stays_on_drive(mount, drive, paths):
    mreal = os.path.realpath(mount)
    for q in paths:
        try:
            real = os.path.realpath(q)
        except OSError:
            real = ""
        if os.path.islink(q) or not real.startswith(mreal + "/"):
            warn("%s is a symlink or leads off %s (to %s); refusing to change ownership there"
                 % (q, drive, real or "a path that does not resolve"))
            return False
    return True


def _claim_repo_dirs(drive):
    return [(r, _repo_path(drive, r)) for r in REPOS if drive in _drives(r) and os.path.isdir(_repo_path(drive, r))]


def _has_acl(p):
    try:
        return "system.posix_acl_access" in os.listxattr(p)
    except OSError:
        return False


def _owner():
    try:
        user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        user = str(os.geteuid())
    try:
        group = grp.getgrgid(os.getegid()).gr_name
    except KeyError:
        group = str(os.getegid())
    return "%s:%s" % (user, group)


# The one place this tool uses sudo on a backup path: the mountpoint and any
# REPO_SUBDIR themselves, and each configured repo directory in full; never the
# whole drive, which may hold other people's files. Needs a terminal, so cron
# never waits on a sudo prompt. Returns 'claimed', 'declined', 'refused' and
# 'error' (both said), or 'unavailable' (no terminal).
def _claim_drive(drive):
    mount = MOUNT_BASE + "/" + drive
    if not shutil.which("sudo"):
        warn("sudo not found; take ownership of %s by hand" % mount)
        return "error"
    if not _mounted(drive):
        warn(_not_mounted(drive))
        return "refused"
    m = _mount_of(mount)
    if os.path.islink(mount) or not m or m[2] != os.path.join(os.path.realpath(MOUNT_BASE), drive):
        warn("%s is not itself a mountpoint (it resolves to %s); refusing to change ownership there"
             % (mount, m[2] if m else "an unknown mount"))
        return "refused"
    if _fs_blocker(mount, m[0], m[1], "", "so ownership cannot be changed"):
        return "refused"
    if not _tty(0):
        warn("claiming %s needs sudo and a terminal to confirm on; run it from a terminal" % drive)
        return "unavailable"
    sub = mount + "/" + REPO_SUBDIR if REPO_SUBDIR else ""
    blind = not os.access(mount, os.X_OK) or bool(sub and os.path.exists(sub) and not os.access(sub, os.X_OK))
    found = _claim_repo_dirs(drive)
    if not _claim_stays_on_drive(mount, drive, ([sub] if sub else []) + [d for _, d in found]):
        return "refused"
    # On stderr, beside the question, so a redirected run never approves a chown it did not show.
    owner = _owner()
    warn("claiming %s for %s, as root, under %s:" % (drive, owner, mount))
    warn("  the mountpoint and %s/ themselves, not their other contents" % REPO_SUBDIR if REPO_SUBDIR
         else "  the mountpoint itself, not its other contents")
    if blind:
        warn("  then every configured repo directory of yours found inside, recursively; they cannot be seen until "
             "the step above is done")
    elif found:
        warn("  these repo directories, recursively: %s" % _csv([r for r, _ in found]))
    else:
        warn("  no configured repo of yours is there yet, so nothing else")
    if not _yes(_ask("take them? [y/N] ")):
        warn("nothing changed")
        return "declined"
    # Again: whoever owns these could have swapped one for a link meanwhile.
    if not _claim_stays_on_drive(mount, drive, ([sub] if sub else []) + [d for _, d in found]):
        return "refused"
    if _run(["sudo", "chown", "-h", owner, mount]).returncode != 0:
        warn("could not take %s" % mount)
        return "error"
    if sub:
        # The recursive chown below goes through REPO_SUBDIR by name, so only
        # you may be able to change what that name is: nobody else can write
        # to the mountpoint (or a sticky bit guards your entries), and
        # REPO_SUBDIR is a real directory of yours once taken.
        st = os.stat(mount)
        if (st.st_mode & 0o022 or _has_acl(mount)) and not st.st_mode & stat.S_ISVTX:
            q = shlex.quote(mount)
            warn("took %s, but other users can still write to it, so %s/ under it could be swapped for a link "
                 "before it is taken; it is yours now, so take that away, then re-run claim:  chmod go-w %s%s"
                 % (mount, REPO_SUBDIR, q, " && setfacl -b %s" % q if _has_acl(mount) else ""))
            return "refused"
        if not os.path.exists(sub):
            say("claimed %s" % drive)       # no REPO_SUBDIR yet, so no repo inside it
            return "claimed"
        if not _claim_stays_on_drive(mount, drive, [sub]):
            return "refused"
        if _run(["sudo", "chown", "-h", owner, sub]).returncode != 0:
            warn("could not take %s" % sub)
            return "error"
        st = os.lstat(sub)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            warn("%s changed while it was being claimed; refusing to go on" % sub)
            return "refused"
    # What the mountpoint or REPO_SUBDIR hid until now is found and taken too.
    deep = [d for _, d in _claim_repo_dirs(drive)]
    if deep:
        if not _claim_stays_on_drive(mount, drive, deep):
            return "refused"
        if _run(["sudo", "chown", "-R", owner] + deep).returncode != 0:
            warn("could not take the repo directories on %s" % drive)
            return "error"
    say("claimed %s" % drive)
    return "claimed"


def cmd_claim(args):
    if len(args) != 1 or args[0].startswith("-") or not args[0]:
        die_usage("usage: %s claim <drive>" % CMD)
    _validate_segment("drive", args[0], cfg=False)
    parse_config(passfile_warning=False)
    if _claim_drive(args[0]) != "claimed":
        sys.exit(1)


## ─── init: create the repos ──────────────────────────────────────────
# What a borg init that failed after making the directory leaves: a config
# without its key line and no segment. Both are read in full, since this
# decides whether to tell you to delete the directory.
def _stub_remedy(repo, d):
    return "half-created by a failed init (no key, no data); remove it (rm -r %s), then run: %s init %s" % (
        shlex.quote(d), CMD, repo)


def _repo_is_stub(d):
    cfg, data = d + "/config", d + "/data"
    if not (os.path.isfile(cfg) and os.access(cfg, os.R_OK) and os.path.isdir(data)
            and os.access(data, os.R_OK) and os.access(data, os.X_OK)):
        return False
    try:
        with open(cfg, "rb") as f:
            if re.search(rb"(?m)^key = ", f.read()):
                return False
    except OSError:
        return False
    whole = [True]

    def any_file(p):
        try:
            it = os.scandir(p)
        except OSError:
            whole[0] = False
            return False
        with it:
            for e in it:
                try:
                    if e.is_file(follow_symlinks=False) or (e.is_dir(follow_symlinks=False) and any_file(e.path)):
                        return True
                except OSError:
                    whole[0] = False
        return False

    return not any_file(data) and whole[0]


# Why repo's path on drive cannot take an init: "" when it is free, "exists" for
# a repo already there, else the reason, said. Checked for every drive before
# `init <new>` writes anything, and again by _init_one.
def _init_blocker(repo, drive):
    d = _repo_path(drive, repo)
    if not _repo_dir_on_drive(drive, d):
        return "nothing was created for %s" % repo
    if not os.path.lexists(d):
        return ""
    if not os.path.isdir(d):
        return "%s exists and is not a directory; move it away, or pick another name for the repo" % d
    if not os.access(d, os.X_OK):
        return "cannot look inside %s, so whether it holds the %s repo cannot be told" % (d, repo)
    if not os.path.exists(d + "/config"):
        return "%s exists but holds no borg repo; move it away, or pick another name for the repo" % d
    if _repo_is_stub(d):
        return "%s was left %s" % (d, _stub_remedy(repo, d))
    return "exists"


def _init_one(repo, drive):
    d = _repo_path(drive, repo)
    why = _init_blocker(repo, drive)
    if why == "exists":
        # Opened the way every later run will: a copy on another passphrase is no copy of this repo.
        if _repo_has_pass(repo):
            rc = _opens(d, key=repo)
            if rc == 52:
                warn("%s already exists, but the passphrase stored for %s does not open it; fix its set_pass line, or "
                     "move that copy away, then re-run" % (d, repo))
                return False
            if rc != 0:
                _borg_failure_hint(rc, repo, d, drive)
                warn("%s already exists, but could not be opened to check it (borg exited %d; its reason is above)"
                     % (d, rc))
                return False
        say("%s already exists" % d)
        return True
    if why:
        if not why.startswith("nothing was created"):
            warn(why)
        return False
    if not _repo_has_pass(repo):
        # Settled before this point; said rather than left to borg to ask for one.
        warn("no passphrase is stored for %s, so nothing was created on %s" % (repo, drive))
        return False
    parent = _init_target_dir(drive)
    if not (os.access(parent, os.W_OK) and os.access(parent, os.X_OK)):
        warn("%s is not writable, so %s cannot be created on %s" % (parent, repo, drive))
        return False
    if REPO_SUBDIR:
        try:
            os.makedirs(MOUNT_BASE + "/" + drive + "/" + REPO_SUBDIR, exist_ok=True)
        except OSError:
            warn("could not create %s/%s/%s" % (MOUNT_BASE, drive, REPO_SUBDIR))
            return False
    Sig.defer = True
    rc, _, _ = _borg(["init", "--encryption=repokey", d], at=d, key=repo, stop=False)
    if rc != 0:
        if rc >= 128:
            Sig.pending = rc
        else:
            warn("failed to initialise %s" % d)
            _borg_failure_hint(rc, repo, d, drive)
        # borg makes the directory before it asks for the passphrase; what this
        # call made and left empty goes, rather than read as a repo next time.
        if _repo_is_stub(d):
            try:
                shutil.rmtree(d)
                warn("removed the half-created %s" % d)
            except OSError:
                pass
        _signal_point()
        return False
    # 50 MiB segments bring borg's free-space floor from about 545 MB to about
    # 73 MB, which a nearly full USB drive can still meet. Not fatal, and set
    # before a held signal is acted on: a re-run finds the copy made and skips it.
    rc, _, _ = _borg(["config", d, "max_segment_size", "52428800"], at=d, key=repo)
    if rc != 0:
        warn("could not set 50 MiB segments on %s (borg exited %d); it keeps borg's 500 MiB, so it needs about "
             "545 MB free to take a backup" % (d, rc))
    _signal_point()
    # Opened the way every later run will, so a copy no run could open is caught now.
    if _repo_has_pass(repo):
        rc, _, _ = _borg(["list", "--short", "--last", "1", d], at=d, key=repo, out=True)
        if rc != 0:
            warn("created %s, but the passphrase stored for %s does not open it (borg exited %d), so no backup could "
                 "reach it; remove it (rm -r %s), check the set_pass line for %s, then re-run init"
                 % (d, repo, rc, shlex.quote(d), repo))
            return False
    say("initialised %s" % d)
    return True


INIT_USAGE = "%s init [<repo> [<paths>...] [--drives <labels>...]]"


def _die_drives_missing(msg, wanted):
    warn(msg)
    _elsewhere_hint(wanted)
    sys.exit(1)


# init <new> [<paths>]: everything that costs nothing is checked first, then
# any claim, then the prompts, and the block goes in only after the passphrase
# is stored, so a failed run changes nothing and the same command runs again.
def _init_new(repo, paths, sawdrives, dr):
    _validate_segment("repo name", repo, cfg=False)
    _reject_reserved_name(repo)
    drives = "all"
    if sawdrives:
        if not dr:
            die_usage("--drives needs at least one drive label")
        drives = " ".join(dr)
        _validate_drives_list("--drives", dr, cfg=False)
    elif not ALL_DRIVES.split():
        die("creating %s puts it on every drive in ALL_DRIVES, which is empty in %s; set ALL_DRIVES, or name its "
            "drives: %s init %s <paths>... --drives <labels>..." % (repo, CONFIG_FILE, CMD, repo))
    else:
        _validate_drives_list("init", ["all"])
    # Every drive, so the config never promises copies the drives do not have.
    want = ALL_DRIVES.split() if drives == "all" else dr
    _require_pass_file("init", ask=False)
    if not paths and not _tty(0):
        die("creating %s with no folders asks you to confirm it; no terminal to prompt, so run it from a terminal"
            % repo)
    block, taken = _new_repo_block(repo, drives, paths)
    # Registered as the reader will read it back, so its cross-repo checks (a
    # restore_to landing on these folders, say) refuse now, not on every later run.
    REPOS[repo] = Repo(repo)
    REPOS[repo].src, REPOS[repo].drives = taken, want
    _require_restore_targets()
    missing = [d for d in want if not _mounted(d)]
    if missing:
        # A newcomer with fewer drives than the baked ALL_DRIVES names meets this
        # on the first init, so it says where the missing label came from.
        where = "" if sawdrives else (
            "; with no --drives a new repo goes on every drive in ALL_DRIVES (now: %s); set ALL_DRIVES=\"<your "
            "labels>\" in %s, or name them: %s init %s <paths>... --drives %s"
            % (ALL_DRIVES, CONFIG_FILE, CMD, repo, " ".join(d for d in want if _mounted(d)) or "<labels>"))
        _die_drives_missing("creating %s needs every one of its drives mounted, so all copies start together; "
                            "missing: %s (looked under %s)%s" % (repo, " ".join(missing), MOUNT_BASE, where), want)
    pairs = []
    for d in want:
        why = _init_blocker(repo, d)
        if why and why != "exists":
            die(why if why.startswith("nothing was created") else why + "; nothing was changed")
        pairs.append((d, _init_target_dir(d)))
    _require_replaceable(CONFIG_FILE)
    if not paths:
        # A typo'd name would otherwise make a junk repo on every drive.
        warn("no folders given: this creates '%s' as an awaiting-data repo on drives: %s" % (repo, " ".join(want)))
        if not _yes(_ask("create %s? [y/N] " % repo)):
            die("aborted; nothing changed")
    _require_pass_file("init")
    _init_pass_readable(repo)
    if not _tty(0) and not _repo_has_pass(repo):
        die("creating %s prompts for its passphrase; no terminal to prompt, so run it from a terminal" % repo)
    if not _repo_has_pass(repo):
        _pass_write_check()
    _require_writable("creating %s" % repo, "parent", pairs)
    if not _init_passphrase(repo, True, want):
        die("nothing was changed")
    _append_config_block(block)
    if not paths:
        say("added repo %s to %s (awaiting data; add 'backup_data <path>' lines to its block)" % (repo, CONFIG_FILE))
    else:
        say("added repo %s to %s, backing up:" % (repo, CONFIG_FILE))
        for line in block.split("\n"):
            if line.startswith("backup_data "):
                say("  " + line)
    return [repo], 0


# init [<repo>] for configured repos: a drive to claim is offered before any
# passphrase is typed; a repo whose passphrase cannot be settled is left out.
def _init_existing(repo):
    _require_repos_valid()
    todo = [repo] if repo is not None else list(REPOS)
    _init_pass_readable()
    if any(not _repo_has_pass(r) for r in todo):
        _require_pass_file("init")
        _pass_write_check()
    need_claim = {}
    for r in todo:
        for d in (d for d in REPOS[r].drives if _mounted(d)):
            rd = _repo_path(d, r)
            if os.path.isdir(rd):
                if not os.access(rd, os.X_OK):
                    need_claim[d] = rd
            elif not (os.access(_init_target_dir(d), os.W_OK) and os.access(_init_target_dir(d), os.X_OK)):
                need_claim[d] = _init_target_dir(d)
    for d, p in need_claim.items():
        warn("%s %s, so init cannot finish on %s" % (p, "cannot be entered" if not os.access(p, os.X_OK)
                                                      else "is not writable", d))
        _offer_claim(d, p)
    settled = [r for r in todo if _init_passphrase(r, False, REPOS[r].drives)]
    return settled, 0 if len(settled) == len(todo) else 1


def cmd_init(args):
    ensure_borg()
    repo, sawdrives, paths, dr = None, False, [], []
    for a in args:
        if a == "--drives":
            sawdrives = True
        elif a.startswith("--drives="):
            die_usage("use '--drives d1 d2'; '--drives=...' is not supported")
        elif a.startswith("-"):
            die_usage("unknown option: %s (usage: %s)" % (a, INIT_USAGE % CMD))
        elif a == "":
            die_usage("an empty argument is not a repo, a folder or a drive (usage: %s)" % (INIT_USAGE % CMD))
        elif sawdrives:
            if "/" in a:
                die_usage("'%s' comes after --drives, so it is read as a drive label; put the folders first" % a)
            dr.append(a)
        elif repo is None:
            repo = a
        else:
            paths.append(a)
    parse_config(passfile_warning=False)
    _refuse_env_passphrase("init")
    _acquire_lock()     # init writes the config and creates repos
    if repo is not None and repo not in REPOS:
        todo, rc = _init_new(repo, paths, sawdrives, dr)
    elif paths:
        die("repo %s is already in %s; edit its block by hand, or pick a new name" % (repo, CONFIG_FILE))
    elif sawdrives:
        die_usage("--drives only applies when creating a repo")
    else:
        todo, rc = _init_existing(repo)
    for r in todo:
        say("initialising repo %s..." % r)
        away = [x for x in REPOS[r].drives if not _mounted(x)]
        for drive in away:
            warn(_not_mounted(drive))
        available = [x for x in REPOS[r].drives if x not in away]
        if not available:
            warn("no drives available for %s" % r)
            rc = 1
            continue
        for drive in available:
            if not _init_one(r, drive):
                rc = 1
        # Completing a repo a drive at a time is fine, but not silently.
        if away:
            warn("%s may not be on all %d of its drives yet (%s not mounted); re-run '%s init %s' with %s mounted"
                 % (r, len(REPOS[r].drives), " ".join(away), CMD, r, "them" if len(away) > 1 else "it"))
            rc = 1
    sys.exit(rc)


## ─── archive: the default action ─────────────────────────────────────
def _fmt_duration(secs):
    h, m, s = secs // 3600, (secs % 3600) // 60, secs % 60
    return "%dh%dm%ds" % (h, m, s) if h else "%dm%ds" % (m, s) if m else "%ds" % s


# SI, as numfmt --to=si writes it, rounded to the nearest tenth: 2MB, not 2.0MB.
def _fmt_size(n):
    if n < 1000:
        return "%dB" % n
    for p, unit in enumerate("KMGTPEZY", 1):
        tenths = (n * 10 + 1000 ** p // 2) // 1000 ** p
        if tenths < 10000 or unit == "Y":
            s = "%d.%d" % divmod(tenths, 10)
            return (s[:-2] if s.endswith(".0") else s) + unit + "B"


# ", <count> <label> (name, name)", or nothing for an empty group.
def _group(label, items):
    return ", %d %s (%s)" % (len(items), label, _csv(items)) if items else ""


# The last line borg wrote, above the system description it ends a crash with.
def _last_line(text):
    lines = [line.strip() for line in (text or "").replace("\r", "\n").split("\n") if line.strip()]
    if lines and lines[-1].startswith("SSH_ORIGINAL_COMMAND:"):
        for i in range(len(lines) - 1, -1, -1):
            if lines[i].startswith("Platform:"):
                lines = lines[:i]
                break
    return lines[-1] if lines else ""


def _jget(j, *keys):
    for k in keys:
        j = j.get(k) if isinstance(j, dict) else None
    return j


def _jint(j, *keys):
    v = _jget(j, *keys)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


# A folder's path as borg's matcher sees it: no leading slash, and [ ] * ? made
# '?' so a folder like "My [Work]" does not turn every pattern on it inert.
def _matcher_root(f):
    return re.sub(r"[][*?]", "?", f[1:] if f.startswith("/") else f)


# exclude and include_only anchor identically: a bare glob means anywhere in
# the repo ('**/' after each folder's matcher root); an absolute one is a
# matcher path already, its folder part made a matcher root.
def _add_repo_wide_patterns(out, sign, globs, folders):
    for p in globs:
        if p.startswith("/"):
            rel = p[1:]
            for f in folders:
                if p == f or p.startswith(f + "/"):
                    rel = _matcher_root(f) + p[len(f):]
                    break
            out += ["--pattern", "%s sh:%s" % (sign, rel)]
        elif p:
            # A glob starting with a folder's own name is the path as the archive shows it.
            head, _, rest = p.partition("/")
            for f in folders:
                out += ["--pattern", "%s sh:%s/**/%s" % (sign, _matcher_root(f), p)]
                if rest and head == os.path.basename(f):
                    out += ["--pattern", "%s sh:%s/%s" % (sign, _matcher_root(f), rest)]


# borg's --pattern list (first match wins, unmatched kept). borg matches the
# source path without its leading slash, not the name /./ stores it under, so
# every pattern is anchored on a folder's matcher root. Excludes come first, so
# they beat any allowlist; then a repo-wide allowlist ('+' per glob, '- **'
# for the rest) or folder-scoped ones (anchored in their folder). Returns
# (all patterns, the allowlist's alone).
def _patterns(rp):
    excl, allow = [], []
    _add_repo_wide_patterns(excl, "-", rp.excludes, rp.src)
    if rp.includes:
        _add_repo_wide_patterns(allow, "+", rp.includes, rp.src)
        allow += ["--pattern", "- sh:**"]
    for f in rp.src:        # include_only_in; never beside include_only (refused at load)
        if rp.finclude.get(f):
            root = _matcher_root(f)
            for g in rp.finclude[f]:
                allow += ["--pattern", "+ sh:%s/%s" % (root, g)]
            allow += ["--pattern", "- sh:%s/**" % root]
    return excl + allow, allow


# An allowlist whose globs match nothing borg sees archives its folders whole
# and reports success, so borg's own matcher is asked first: one create
# --dry-run per filtered folder (no file data read, no key used), its listing
# counted in --log-json form. Refused: an allowlist that drops nothing, and a
# repo-wide one that keeps nothing. A folder that keeps nothing is reported,
# not refused. Returns (True, "", folders that kept nothing) or (False, why, []).
def _assert_filter_bites(rp, aopts, d):
    wide = bool(rp.includes)
    total_kept = total_dropped = checked = 0
    entry_only, empty = [], []
    for f in rp.src:
        if not wide and not rp.finclude.get(f):
            continue
        checked += 1
        rc, _, out = _borg(["create", "--dry-run", "--list", "--log-json"] + aopts
                           + ["::" + ARCHIVE_NAME, os.path.dirname(f) + "/./" + os.path.basename(f)],
                           at=d, key=rp.name, out=True, err=True)
        if rc != 0 and not _borg_warned(rc):
            warn("could not dry-run the filter for %s (borg exited %d), so its allowlist cannot be confirmed; nothing "
                 "is archived until it can" % (rp.name, rc))
            return False, "its allowlist could not be checked (borg exited %d)" % rc, []
        kept = dropped = 0
        for line in out.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("type") == "file_status":
                kept += rec.get("status") == "-"
                dropped += rec.get("status") == "x"
        total_kept += kept
        total_dropped += dropped
        if dropped == 1:
            entry_only.append(f)      # only the folder's own entry: it keeps every file
        if not wide and dropped == 0:
            why = "the include_only_in allowlist for %s dropped nothing" % f
            warn("%s: %s, so that folder would be archived whole; its globs are matching no path borg sees"
                 % (rp.name, why))
            warn("borg matches the source path with its leading slash removed, so a folder at /home/you/proj is "
                 "matched as home/you/proj/...; check the globs with 'borg create --list --dry-run'")
            return False, why, []
        if kept == 0:
            empty.append(f)
    if wide and total_dropped == 0:
        warn("%s has an allowlist but it dropped nothing, so the folders would be archived whole; the globs are "
             "matching no path borg sees" % rp.name)
        warn("borg matches the source path with its leading slash removed, so a folder at /home/you/proj is matched "
             "as home/you/proj/...; check the globs with 'borg create --list --dry-run'")
        return False, "its allowlist dropped nothing", []
    if wide and total_kept == 0:
        warn("%s has an allowlist and it kept nothing, so the archive would be empty; check the globs with 'borg "
             "create --list --dry-run'" % rp.name)
        return False, "its allowlist kept nothing", []
    if wide and len(entry_only) == checked:
        warn("%s: its allowlist drops nothing but each folder's own entry, so it keeps every file and the folders "
             "are archived whole; if that is not meant, check the globs with 'borg create --list --dry-run'"
             % rp.name)
    elif not wide and entry_only:
        warn("%s: the include_only_in allowlist for %s drops nothing but the folder's own entry, so it keeps every "
             "file there; if that is not meant, check its globs with 'borg create --list --dry-run'"
             % (rp.name, _csv(entry_only)))
    return True, "", empty


# Returns (borg's code, archives pruned). Deleting history deserves a word, so
# borg's --list is read; its lines are shown only when prune fails, as its reason.
def _prune_repo(rp, d):
    if rp.keep_value("last"):
        args = ["prune", "--keep-last", str(rp.keep_value("last"))]
    else:
        args = ["prune"] + [a for t in ("hourly", "daily", "weekly", "monthly", "yearly")
                            for a in ("--keep-" + t, str(rp.keep_value(t)))]
    rc, _, err = _borg(args + ["--list"], at=d, key=rp.name, err=True)
    if rc != 0 and err.strip():
        warn(err.rstrip("\n"))
    return rc, err.count("Pruning archive")


class _RepoRun:
    """What one archive run learns about a repo once, for all its drives."""

    def __init__(self, rp):
        self.rp = rp
        self.empty_src = [s for s in rp.src if _dir_nonempty(s) is False]
        self.unread_src = [s for s in rp.src if os.path.isdir(s) and not os.access(s, os.R_OK | os.X_OK)]
        self.has_files = any(_holds_file(s) for s in rp.src)
        self.damaged = False        # a verification that failed on the archive itself
        self.filter = None          # "ok", or why the allowlist was refused, once checked
        self.filter_empty = []
        self.added = None           # this run's growth of the repo, counted once
        self.drives = {}            # drive -> {"status", "verified", "detail", "repo_bytes", "added", "pruned"}

    def record(self, drive, status, verified=False, detail="", repo_bytes=None, added=None, pruned=0):
        rec = {"status": status, "verified": verified}
        if detail:
            rec["detail"] = detail
        if repo_bytes is not None:
            rec["repo_bytes"] = repo_bytes
        if added is not None:
            rec["added"] = added
        if pruned:
            rec["pruned"] = pruned
        self.drives[drive] = rec


# One repo to one drive: 0 archived and verified; 1 no archive written; 2
# written but not verified; 5 written but empty; 3 written and verified, but
# retention skipped or failed.
def _archive_one_drive(rr, drive):
    rp = rr.rp
    repo, mount = rp.name, MOUNT_BASE + "/" + drive
    if not _mounted(drive):
        warn(_not_mounted(drive))
        _note_issue("%s on %s: not mounted at %s" % (repo, drive, mount))
        rr.record(drive, "unmounted")
        return 1
    d = _repo_path(drive, repo)
    if not _repo_dir_on_drive(drive, d):
        _note_issue("%s on %s: %s is a symlink or leads off the drive, so nothing was written" % (repo, drive, d))
        rr.record(drive, "failed", detail="symlink")
        return 1
    if not os.path.isdir(d):
        warn("no %s repo on %s; create it with: %s init %s" % (repo, drive, CMD, repo))
        _note_issue("%s on %s: no repo directory at %s" % (repo, drive, d))
        rr.record(drive, "failed", detail="no repo")
        return 1
    if _repo_is_stub(d):
        warn("%s on %s: %s" % (repo, drive, _stub_remedy(repo, d)))
        _note_issue("%s on %s: %s" % (repo, drive, _stub_remedy(repo, d)))
        rr.record(drive, "failed", detail="half-created")
        return 1
    blocked = _first_blocked(d, os.W_OK)    # borg's first write is its lock file
    if blocked:
        warn("%s on %s is not writable (%s)" % (repo, drive, blocked))
        _unwritable_hint(d, drive)
        _note_issue("%s on %s: not writable (%s)" % (repo, drive, blocked))
        rr.record(drive, "failed", detail="not writable")
        return 1
    popts, aopts = _patterns(rp)
    if (rp.includes or rp.finclude) and rr.filter is None:     # checked once; its verdict holds for every drive
        ok, why, rr.filter_empty = _assert_filter_bites(rp, aopts, d)
        rr.filter = "ok" if ok else why or "its allowlist failed its check"
    if rr.filter not in (None, "ok"):
        _note_issue("%s on %s: %s, so nothing was archived" % (repo, drive, rr.filter))
        rr.record(drive, "failed", detail="allowlist refused")
        return 1
    if rp.compression:
        popts += ["--compression", rp.compression]

    # A warning (a file changed mid-run) still writes the archive. Without a
    # terminal borg's messages are kept too, so the summary can carry the last.
    log = not _tty(2)
    srcs = [os.path.dirname(p) + "/./" + os.path.basename(p) for p in rp.src]   # each at the archive root
    create_rc, cj, cerr = _borg(["create", "--json"] + ([] if log else ["--progress"]) + popts
                                + ["::" + ARCHIVE_NAME] + srcs, at=d, key=repo, out=True, tee=log)
    if create_rc != 0 and not _borg_warned(create_rc):
        warn("borg create failed for %s on %s (borg exited %d)" % (repo, drive, create_rc))
        _step_failed(create_rc, repo, d, drive)
        failed = "borg create failed (borg exited %d)" % create_rc
        if _last_line(cerr):
            failed += ": " + _last_line(cerr)
        # A drive too full for a backup stays that way, since prune waits for a
        # backup that verifies; the keep line is applied now instead.
        fail_detail = "full" if _out_of_space(create_rc, d) else "create failed"
        if _out_of_space(create_rc, d) and rp.keep is not None:
            warn("%s is too full for a backup of %s, so its keep line is applied now to make room for the next one"
                 % (drive, repo))
            (prc, pruned), crc = _prune_repo(rp, d), 0
            if prc == 0:
                crc, _, _ = _borg(["compact"], at=d, key=repo)
            if prc != 0 or crc != 0:
                warn("prune or compact failed too for %s on %s" % (repo, drive))
                failed += "; pruning to make room failed too (borg exited %d/%d)" % (prc, crc)
            elif pruned:
                failed += "; its keep line pruned %s to make room for the next run" % _n(pruned, "archive")
                fail_detail = "full (pruned %d)" % pruned
            else:
                failed += ("; its keep line was applied, but no archive was old enough to prune: free space on %s, "
                           "or tighten the keep line" % drive)
        _note_issue("%s on %s: %s" % (repo, drive, failed))
        rr.record(drive, "failed", detail=fail_detail)
        return 1
    # borg still wrote the archive: 100 is a file that changed while read and
    # 101 a pattern that matched nothing; 102-127 are files it could not read or
    # store, and 1 is more than one kind of warning at once.
    skipped = ""
    if _borg_warned(create_rc):
        warn("borg create finished with warnings for %s on %s; archive was still created" % (repo, drive))
        if create_rc == 1:
            skipped = "borg gave more than one kind of warning (its lines are above); check them, since the archive may be short of files"
        elif create_rc not in (100, 101):
            skipped = "borg could not read some files (its lines are above), so the archive is short of them"

    # borg's own figures: the archive's deduplicated size is what this archive
    # added to the repo (1.4.5 leaves the metadata stream out, so a repo that
    # grows a little shows +0B); unique_csize is the repo's size.
    try:
        j = json.loads(cj)
    except ValueError:
        j = {}
    added, repo_bytes = _jint(j, "archive", "stats", "deduplicated_size"), _jint(j, "cache", "stats", "unique_csize")
    size_note = ""
    if added is not None:
        rr.added = added if rr.added is None else max(rr.added, added)   # a copy that missed runs takes more
        size_note = " (+%s%s)" % (_fmt_size(added), ", repo %s" % _fmt_size(repo_bytes) if repo_bytes is not None
                                  else "")

    # Verify the archive this run wrote, by the name borg gave it (borg checks
    # nothing, and says ok, for a name that matches no archive); verified before
    # retention, so nothing known good is pruned for an archive that is not.
    name = _jget(j, "archive", "name")
    if not isinstance(name, str) or not name:
        warn("could not read the new archive's name from borg create --json for %s on %s, so it cannot be verified; "
             "retention skipped" % (repo, drive))
        _note_issue("%s on %s: archive written, but its name could not be read, so it was not verified" % (repo, drive))
        rr.record(drive, "unverified", detail="unverified")
        return 2
    check_rc, check_out, _ = _borg(["check", "--archives-only", "--glob-archives", name], at=d, key=repo, merge=True)
    if check_rc != 0:
        if check_out.rstrip("\n"):
            warn(check_out.rstrip("\n"))
        # A drive gone, a lock or a vanished repo says nothing about the archive.
        if _step_failed(check_rc, repo, d, drive) or check_rc == 13 or 70 <= check_rc <= 75:
            warn("archived %s on %s, but the new archive could not be verified (borg exited %d)" % (repo, drive, check_rc))
            issue = "archive written but not verified"
        else:
            rr.damaged = True
            warn("archived %s on %s but the new archive FAILED verification; run: %s check %s" % (repo, drive, CMD, repo))
            issue = "archive written but failed verification"
        warn("retention skipped for %s on %s; no archive was pruned" % (repo, drive))
        if _last_line(check_out):
            issue += ": " + _last_line(check_out)
        _note_issue("%s on %s: %s" % (repo, drive, issue))
        rr.record(drive, "unverified", detail="failed verify" if rr.damaged else "not verified")
        return 2

    # Folders this archive holds nothing of: none, normal; all, an empty
    # archive that is no backup; some, a backup without them, so retention
    # stays off rather than rotate out the archives that still hold them.
    said = ["%s (%s)" % (f, "an empty folder" if f in rr.empty_src else "it cannot be read" if f in rr.unread_src
                         else "its allowlist kept nothing there")
            for f in rp.src if f in rr.empty_src or f in rr.unread_src or f in rr.filter_empty]
    short, empty_archive, pruned = "", False, 0
    if len(said) == len(rp.src):
        empty_archive = True
        warn("archived %s on %s but the archive is EMPTY: its folders are empty or cannot be read, or its allowlist "
             "kept nothing in them; check the include_only globs with 'borg create --list --dry-run', or confirm "
             "the folders are not empty and are yours to read" % (repo, drive))
    elif _jint(j, "archive", "stats", "nfiles") == 0 and rr.has_files:    # borg counts regular files only
        empty_archive = True
        warn("archived %s on %s but the archive holds no files, though its folders do: its excludes or allowlist "
             "dropped every one; check them with 'borg create --list --dry-run'" % (repo, drive))
    elif said:
        short = "this archive holds nothing of %s%s" % (_csv(said), ", so retention was skipped" if rp.keep is not None
                                                        else "")
        if rr.empty_src:
            warn("%s on %s: %s; harmless for a folder meant to be empty, and older archives that hold it are kept"
                 % (repo, drive, short))
        else:
            warn("%s on %s: %s" % (repo, drive, short))
    elif rp.keep is not None:
        prc, pruned = _prune_repo(rp, d)
        if prc != 0:
            warn("prune failed for %s on %s" % (repo, drive))
            _step_failed(prc, repo, d, drive)
            short = "prune failed, so old archives were kept (borg's error is on stderr)"
        elif pruned:
            size_note = size_note[:-1] + ", %d pruned)" % pruned if size_note else " (%d pruned)" % pruned
    # Compact every time, keep line or not: it also frees what borg leaves on
    # its own (checkpoints, superseded metadata).
    crc, _, _ = _borg(["compact"], at=d, key=repo)
    if crc != 0:
        warn("compact failed for %s on %s" % (repo, drive))
        _step_failed(crc, repo, d, drive)
        short = short or "compact failed, so freed space was not reclaimed (borg's error is on stderr)"
    if empty_archive:
        warn("retention skipped for %s on %s; no archive was pruned" % (repo, drive))
        _note_issue("%s on %s: archive written but empty, so it is not counted as a backup" % (repo, drive))
        rr.record(drive, "empty", detail="empty archive")
        return 5
    say("archived %s on %s%s" % (repo, drive, size_note))
    short = short or skipped
    if short:
        _note_issue("%s on %s: archived, but %s" % (repo, drive, short))
        rr.record(drive, "partial", verified=True, detail="warn" if skipped and not said else "retention skipped",
                  repo_bytes=repo_bytes, added=added, pruned=pruned)
        return 3
    rr.record(drive, "ok", verified=True, repo_bytes=repo_bytes, added=added, pruned=pruned)
    return 0


# Whether a folder holds a regular file anywhere.
def _holds_file(s):
    def reg(p, is_dir=False):
        try:
            return not is_dir and stat.S_ISREG(os.lstat(p).st_mode)
        except OSError:
            return False
    return reg(s) or _walk_first(s, reg) is not None


# borg treats a missing source as a warning and stores a symlinked folder as
# the link alone, so either would make a short archive that reports as good.
def _src_blockers(rp):
    missing = [s for s in rp.src if not os.path.exists(s)]
    linked = ["%s (to %s)" % (s, os.path.realpath(s)) for s in rp.src if os.path.exists(s) and os.path.islink(s)]
    return missing, linked


# Padme obfuscation (spec 250) arrived in borg 1.4.1; checked at archive time
# rather than config load so extract, list and check still work on borg 1.4.0.
def _padme_blocked(rp):
    if rp.compression.startswith("obfuscate,250,") and St.borg_version is not None and St.borg_version < (1, 4, 1):
        return ("compression '%s' uses Padme obfuscation (spec 250), which needs borg 1.4.1 or newer "
                "(found %d.%d.%d)" % (rp.compression, St.borg_version[0], St.borg_version[1], St.borg_version[2]))
    return ""


# One repo across its drives: 0 verified on every drive; 3 verified on one at
# least, but a drive missed or failed; 4 written but verified nowhere; 1 none.
def _archive_repo(repo):
    rp = REPOS[repo]
    missing_src, linked_src = _src_blockers(rp)
    if missing_src:
        warn("repo %s not archived: configured folder(s) missing: %s" % (repo, _csv(missing_src)))
        warn("fix the path in %s or mount what holds it; existing archives are untouched" % CONFIG_FILE)
        _note_issue("%s: configured folder(s) missing: %s" % (repo, _csv(missing_src)))
        St.run_last = "block"
        return 1, 0, {"status": "failed", "reason": "missing folder", "drives": {}}
    if linked_src:
        warn("repo %s not archived: these backup_data folders are symlinks, which borg would store as the link "
             "alone, not the files: %s" % (repo, _csv(linked_src)))
        warn("list the folder each one points to in %s instead; archives written so far hold only the link"
             % CONFIG_FILE)
        _note_issue("%s: backup_data folder(s) are symlinks: %s" % (repo, _csv(linked_src)))
        St.run_last = "block"
        return 1, 0, {"status": "failed", "reason": "symlink folder", "drives": {}}
    if msg := _padme_blocked(rp):
        warn("repo %s not archived: %s" % (repo, msg))
        _note_issue("%s: %s" % (repo, msg))
        St.run_last = "block"
        return 1, 0, {"status": "failed", "reason": "needs borg 1.4.1+", "drives": {}}
    if St.run_last:
        say("")
    St.run_last = "block"
    say("archiving repo %s..." % repo)
    rr = _RepoRun(rp)
    start = int(time.time())
    results = [_archive_one_drive(rr, drive) for drive in rp.drives]
    dur_secs = int(time.time()) - start
    dur = _fmt_duration(dur_secs)
    added = rr.added or 0
    if any(r in (0, 3) for r in results):
        say("repo %s done in %s" % (repo, dur))
        code = 0 if all(r == 0 for r in results) else 3
        return code, added, {"status": "ok" if code == 0 else "partial", "added": added, "dur": dur_secs,
                             "drives": rr.drives}
    if any(r in (2, 5) for r in results):
        if all(r == 5 for r in results if r in (2, 5)):
            warn("repo %s: the archive written was empty on every drive that took one, so it is not counted as a "
                 "backup" % repo)
        elif rr.damaged:
            warn("repo %s: an archive was written but failed verification on every drive that took one; run: %s "
                 "check %s" % (repo, CMD, repo))
        else:
            warn("repo %s: an archive was written but could not be verified on any drive that took one (see above)"
                 % repo)
        return 4, added, {"status": "unverified", "added": added, "dur": dur_secs, "drives": rr.drives}
    warn("repo %s not archived to any drive" % repo)
    return 1, added, {"status": "failed", "added": added, "dur": dur_secs, "drives": rr.drives}


# Refuse a run that cannot succeed before any passphrase is touched. Mounted is
# not enough: archive has no read-only fallback. Drives whose repos belong to
# someone else are offered for claiming once, then looked at again.
def _archive_preflight_drives(repos):
    claimed = False
    for offer in (True, False):
        has_target = any_drive = any_dir = any_writable = False
        wanted, unwritable, unwritable_drives = [], [], {}       # drive -> the first path it cannot write
        for r in repos:
            if not _archives(r) or not REPOS[r].src:
                continue
            has_target = True
            for d in REPOS[r].drives:
                wanted.append(d)
                if not _mounted(d):
                    continue
                any_drive = True
                rdir, parent = _repo_path(d, r), _repo_parent(d)
                # A parent you cannot enter hides the repo: a drive to claim.
                if not os.access(MOUNT_BASE + "/" + d, os.X_OK) or (os.path.exists(parent) and
                                                                   not os.access(parent, os.X_OK)):
                    any_dir = True
                    unwritable.append("%s on %s (cannot enter %s)" % (r, d, parent))
                    blocked = parent
                elif not os.path.isdir(rdir):
                    continue
                else:
                    any_dir = True
                    if not _repo_dir_on_drive(d, rdir):
                        continue
                    if not _first_blocked(rdir, os.W_OK):
                        any_writable = True
                        continue
                    unwritable.append("%s on %s" % (r, d))
                    blocked = rdir
                unwritable_drives.setdefault(d, blocked)
        if not unwritable:
            break
        warn("repo directory not writable: %s" % _csv(unwritable))
        if not offer:
            break
        for d, blocked in unwritable_drives.items():
            claimed = _offer_claim(d, blocked) or claimed
        if not claimed:
            break
    if has_target and not any_drive:
        uniq = list(dict.fromkeys(wanted))
        St.non_error_exit = True
        _die_drives_missing("no drives mounted under %s for the repo(s) to back up (looked for: %s); plug one in and "
                            "re-run" % (MOUNT_BASE, " ".join(uniq)), uniq)
    if has_target and not any_dir:
        die("no repo to back up has its directory on a mounted drive yet (looked under %s); create them with: %s init"
            % (MOUNT_BASE, CMD))
    if has_target and not any_writable:
        die("no writable repo on any mounted drive; nothing can be archived, so the passphrase was not touched")
    if claimed and has_target:
        say("")
    return has_target


# Which repos have a passphrase this run. With no passphrase file at a terminal
# each one about to run is asked for now, before the long part (3.1); with a
# file, a repo without a line is skipped and said. Returns the repos skipped.
def _archive_pass_preflight(repos):
    if not PASSPHRASE_PATH and _tty(0):
        skipped = [] if _env_pass_set() else _ask_each([r for r in repos if _archives(r) and REPOS[r].src
                                                        and not any(_src_blockers(REPOS[r]))
                                                        and not _padme_blocked(REPOS[r])], need="write")
        for r in skipped:
            _note_issue("%s: skipped, 3 incorrect passphrases" % r)
        return skipped
    _load_pass_names()
    if _env_pass_set():     # serves every repo, or every repo without a line
        return []
    if St.pass_names_unreadable:
        die("refusing to archive: %s is present but unreadable, so every repo would be silently skipped; fix the "
            "cause in the warning above and re-run" % PASSPHRASE_PATH)
    missing = [r for r in repos if _archives(r) and REPOS[r].src and not _repo_has_pass(r)]
    if not missing:
        return []
    if not PASSPHRASE_PATH:
        warn("no passphrase file configured and no terminal to prompt; skipped this run: %s; to run unattended, set "
             "PASSPHRASE_PATH in %s, then store each passphrase with: %s init <repo>"
             % (" ".join(missing), CONFIG_FILE, CMD))
        why = "no passphrase file configured and no terminal to prompt"
    else:
        # A line that is there but unusable was said above; "add a line" is no remedy for it.
        bad = [r for r in missing if r in PASS_BAD_NAMES]
        if bad:
            warn("the set_pass line for %s cannot be used (see above); skipped this run; fix that line in %s"
                 % (" ".join(bad), PASSPHRASE_PATH))
        if len(bad) < len(missing):
            warn("no passphrase set for %s; skipped this run (add set_pass lines to %s)"
                 % (" ".join(r for r in missing if r not in bad), PASSPHRASE_PATH))
        why = ("no passphrase set in %s" % PASSPHRASE_PATH if os.path.exists(PASSPHRASE_PATH)
               else "no passphrase file at %s" % PASSPHRASE_PATH)
    for r in missing:
        _note_issue("%s: skipped, %s" % (r, "its set_pass line in %s cannot be used" % PASSPHRASE_PATH
                                         if r in PASS_BAD_NAMES else why))
    return missing


# One vertical summary layout for every archive run (1 drive or 5+ drives,
# always fits 80 columns, plain text without ANSI when piped or under cron).
def _print_vertical_summary(repo_records):
    if not repo_records:
        return
    say("summary")
    drive_w = max([len(d) for rec in repo_records.values() for d in rec.get("drives", {})] + [4])
    for repo, rec in repo_records.items():
        st = rec.get("status", "")
        if st == "off":
            say("  %-12s %s" % (repo, _c("2", "off")))
            continue
        if st == "awaiting":
            say("  %-12s %s" % (repo, _c("2", "awaiting data")))
            continue
        if st == "skipped":
            say("  %-12s %s" % (repo, _c("33", "! skipped (%s)" % rec.get("reason", "no passphrase"))))
            continue
        drives = rec.get("drives", {})
        if not drives and rec.get("reason"):
            say("  %-12s %s" % (repo, _c("31", "! %s" % rec["reason"])))
            continue
        meta = []
        if "added" in rec:
            meta.append("+" + _fmt_size(rec["added"]))
        if "dur" in rec:
            meta.append(_fmt_duration(rec["dur"]))
        say("  %s%s" % (repo, " (%s)" % ", ".join(meta) if meta else ""))
        for drive, drec in drives.items():
            dst = drec.get("status", "")
            if dst == "ok":
                parts = []
                if drec.get("repo_bytes") is not None:
                    parts.append(_fmt_size(drec["repo_bytes"]))
                if drec.get("pruned"):
                    parts.append("%d pruned" % drec["pruned"])
                cell = _c("32", "ok%s" % (" (%s)" % ", ".join(parts) if parts else ""))
            elif dst == "partial":
                parts = []
                if drec.get("repo_bytes") is not None:
                    parts.append(_fmt_size(drec["repo_bytes"]))
                if drec.get("detail"):
                    parts.append(drec["detail"])
                cell = _c("33", "! archived%s" % (" (%s)" % ", ".join(parts) if parts else ""))
            elif dst == "unmounted":
                cell = _c("2", "- unmounted")
            else:
                cell = _c("31", "! %s" % (drec.get("detail") or dst or "failed"))
            say("    %-*s  %s" % (drive_w, drive, cell))


def _run_has_real_error(repo_records):
    """True if anything failed beyond expected unmounted drives or archive-off repos."""
    for rec in repo_records.values():
        st = rec.get("status", "")
        if st in ("off", "awaiting"):
            continue
        if st in ("failed", "unverified", "skipped"):
            return True
        for drec in rec.get("drives", {}).values():
            if drec.get("status") not in ("ok", "unmounted"):
                return True
    return False


# Every ordinary outcome ends with a summary line on stdout, the backup log a
# cron line keeps; a run that died first says so there too, when stdout is not
# a terminal.
def cmd_archive(args):
    eject = False
    rest = []
    for a in args:
        if a == "--eject":
            eject = True
        elif a == "":
            die_usage("empty repo name; run '%s' with no arguments to back up every repo, or name a repo" % CMD)
        elif a.startswith("-"):
            die_usage("unknown option: %s (try: %s --help)" % (a, CMD))
        else:
            rest.append(a)
    if len(rest) > 1:
        die_usage("%s archives all repos, or one named repo; run '%s --help' for the subcommands" % (CMD, CMD))
    try:
        _archive_run(rest, eject=eject)
    except (SystemExit, Exception) as e:
        code = e.code if isinstance(e, SystemExit) else 1
        rc = code if isinstance(code, int) else (0 if code is None else 1)
        if not isinstance(e, SystemExit):
            # The traceback first, so "above" is true in a log that merges both streams.
            import traceback
            traceback.print_exc()
        if rc != 0 and not St.archive_reported:
            if not _tty(1):
                _out(sys.stdout, "%s failed before it could report; the reason is on stderr above (exit %d)\n" % (CMD, rc))
            if rc != 2 and not St.non_error_exit:
                if not isinstance(e, SystemExit):
                    reason = "%s: %s" % (type(e).__name__, e)
                elif rc >= 128:
                    reason = "%s (exit %d)" % (_STOPPED, rc)
                else:
                    reason = St.last_warn or ("exited %d" % rc)
                _record_history({
                    "ts": int(time.time()),
                    "rc": rc,
                    "has_real_error": True,
                    "only": rest[0] if rest else None,
                    "dur": 0,
                    "added": 0,
                    "repos": {},
                    "issues": [reason],
                })
        _release_lock()
        if isinstance(e, SystemExit):
            raise
        sys.exit(1)


def _archive_run(args, eject=False):
    if not _tty(1):
        say(_identity())        # a log names what wrote it, even when the run dies in the config
    only = args[0] if args else None
    ensure_borg()
    parse_config()
    _require_repos_valid()
    if only is not None and only not in REPOS:
        if only in ALL_DRIVES.split() or any(only in rp.drives for rp in REPOS.values()):
            die_usage("'%s' is a drive, not a repo; each repo is backed up to its own drives (try: %s, or %s <repo>)"
                      % (only, CMD, CMD))
        die_usage("%s is not a configured repo or a known subcommand; run '%s --help' for the list" % (only, CMD))
    run_repos = [only] if only is not None else list(REPOS)
    has_target = _archive_preflight_drives(run_repos)
    # Before the passphrase: a second run is turned away before it costs a token touch.
    _acquire_lock()
    if _env_pass_set():
        _env_pass_notice()
    skipped = _archive_pass_preflight(run_repos) if has_target else []

    backed_up, partial, unverified, failed, awaiting = [], [], [], [], []
    repo_records = {}
    added_total, St.run_last = 0, ""
    script_start = int(time.time())
    for repo in run_repos:
        if not _archives(repo) or not REPOS[repo].src:
            if St.run_last == "block":
                say("")
            if not _archives(repo):
                say("skipping archive-off repo %s" % repo)
                repo_records[repo] = {"status": "off", "drives": {}}
            else:
                say("skipping %s: no backup_data yet (awaiting data)" % repo)
                awaiting.append(repo)
                repo_records[repo] = {"status": "awaiting", "drives": {}}
            St.run_last = "skip"
            continue
        if repo in skipped:
            repo_records[repo] = {"status": "skipped", "reason": "no passphrase", "drives": {}}
            continue
        r, added, rec = _archive_repo(repo)
        repo_records[repo] = rec
        added_total += added
        {0: backed_up, 3: backed_up, 4: unverified}.get(r, failed).append(repo)
        if r == 3:
            partial.append(repo)

    # Anything short of a verified archive on every drive of every archived repo.
    rc = 1 if (failed or unverified or partial or skipped or (only is not None and awaiting)) else 0
    if not backed_up and not failed and not unverified and not skipped and not awaiting:
        if St.run_last:
            say("")
        St.archive_reported = True
        _release_lock()
        if only is not None:    # a cron line naming a repo should hear it was not backed up
            say("%s is archive-off, so nothing was backed up; set 'archive yes' or remove its 'archive no' line in %s"
                % (only, CONFIG_FILE))
            sys.exit(1)
        say("all configured repos are archive-off; nothing to back up")
        sys.exit(0)

    dur_secs = int(time.time()) - script_start
    extra = (_group("failed", failed) + _group("unverified", unverified) + _group("partial", partial)
             + _group("skipped", skipped) + _group("without backup_data", awaiting))
    if St.run_last:
        say("")
    _print_vertical_summary(repo_records)
    say("")
    # Why, right above the verdict, on the stream a log keeps; a clean run keeps its one line.
    if rc != 0 and St.issues:
        for issue in St.issues:
            say("  " + issue)
        say("")
    say("%s %d %s%s, +%s in %s%s, %s" % ("backed up and verified" if rc == 0
                                         else "completed with errors: backed up and verified",
                                         len(backed_up), "repo" if len(backed_up) == 1 else "repos",
                                         " (%s)" % _csv(backed_up) if backed_up else "", _fmt_size(added_total),
                                         _fmt_duration(dur_secs), extra,
                                         time.strftime("%a %d %b, %H:%M")))
    St.archive_reported = True
    _record_history({
        "ts": int(time.time()),
        "rc": rc,
        "has_real_error": _run_has_real_error(repo_records),
        "only": only,
        "dur": dur_secs,
        "added": added_total,
        "repos": repo_records,
        "issues": list(St.issues),
    })
    if eject:
        # Keep the lock held through non-interactive eject so cron cannot start
        # mid-unmount, then release once done.
        try:
            _post_run_eject(repo_records)
        finally:
            _release_lock()
    else:
        _release_lock()
    sys.exit(rc)


## ─── extract: restore ────────────────────────────────────────────────
IN_PLACE_WARNING = "in-place restore overwrites files at their original locations"


def _has_restore_to(repo):
    return any(REPOS[repo].restore_to.get(s) for s in REPOS[repo].src)


def _enterable(p):
    return os.path.isdir(p) and os.access(p, os.X_OK)


def _make_enter(p):
    try:
        os.makedirs(p, exist_ok=True)
    except OSError:
        return False
    return _enterable(p)


# The readable copies of repo, or the run ends naming why each drive was passed over.
def _candidates_or_exit(repo):
    cand = _extract_candidates(repo)
    if not cand:
        warn("no mounted drive has the %s repo" % repo)
        for why in _extract_candidates(repo, reasons=True):
            warn("  " + why)
        _elsewhere_hint(_drives(repo))
        sys.exit(1)
    return cand


# Every restore's borg extract, run in `cwd`. Returns (code, borg's stderr when
# keep_err): 0 clean; 1 when "never matched" is the only warning (the rest
# restored); 3 when borg finished but could not restore everything; 4 when the
# copy holds no archive of that name (nothing written; the next copy may);
# 2 when it failed. Progress shows only on a terminal.
def _borg_extract(args, d, key, cwd, lockopt, keep_err=False):
    rc, _, err = _borg(["extract"] + lockopt + (["--progress"] if _tty(2) else []) + args, at=d, key=key, cwd=cwd,
                       tee=keep_err)
    if rc in (0, 101, 31):
        return {0: 0, 101: 1, 31: 4}[rc], err
    return (3 if _borg_warned(rc) else 2), err


def _folder_warned(base, archive):
    warn("'%s' is not in archive %s (borg says it never matched), so none of it was restored; the archive is likely "
         "older than that folder's backup_data line" % (base, archive))


def _folder_incomplete(base, where):
    warn("'%s' was only partly restored into '%s': borg could not restore some of its files (its messages above say "
         "which and why)" % (base, where))


# No other copy is tried after this: the usual causes are at the destination.
def _restore_incomplete(what, check_cmd):
    warn("%s was only partly restored: borg could not restore every file, and its messages above say which and why"
         % what)
    warn("fix that (usually a full or unwritable destination) and restore again; if borg says the data is damaged, "
         "run '%s' and restore from another copy" % check_cmd)


# Read-only copies are said once, ahead of the restore's own lines.
def _warm_read_locks(repo, drives):
    for d in drives:
        _set_read_lock(_repo_path(d, repo), d)


# Where each folder lands when not in place: its restore_to parent, else dest.
def _restore_landings(repo, dest):
    rp = REPOS[repo]
    return ["%s/%s" % (rp.restore_to.get(s) or dest, os.path.basename(s)) for s in rp.src]


# A restore must not write into a repository (the one it reads among them):
# every mounted copy of every repo, compared with symlinks resolved.
def _overlapping_copy(dest):
    if St.copy_dirs is None:
        St.copy_dirs = [os.path.realpath(_repo_path(d, r)) for r in REPOS for d in _drives(r)
                        if _mounted(d) and os.path.exists(_repo_path(d, r))]
    real = os.path.realpath(dest)
    return next((q for q in St.copy_dirs if _path_within(real, q) or _path_within(q, real)), "")


def _require_clear_of_repos(dest, what):
    hit = _overlapping_copy(dest)
    if hit:
        die("%s %s is, holds, or lies inside the repository %s, so restoring there would write into a repository; "
            "restore somewhere else" % (what, dest, hit))


# Restoring over p would replace this tool's own inputs.
def _holds_tool_file(p):
    return bool(PASSPHRASE_PATH and _path_within(PASSPHRASE_PATH, p)) or _path_within(CONFIG_FILE, p)


def _require_restore_path():
    if not RESTORE_PATH:
        die("RESTORE_PATH is not set in %s" % CONFIG_FILE)
    if not os.path.isdir(RESTORE_PATH):
        die("RESTORE_PATH '%s' is not a directory; create it first" % RESTORE_PATH)
    if not (os.access(RESTORE_PATH, os.W_OK) and os.access(RESTORE_PATH, os.X_OK)):
        die("RESTORE_PATH '%s' is not writable, so nothing can be restored into it; fix its permissions or point "
            "RESTORE_PATH elsewhere" % RESTORE_PATH)


# A copy's archives, oldest first, as (name, start time borg recorded):
# (rc, archives, borg's last line when it failed).
def _list_archives(d, key, lockopt, args):
    rc, out, err = _borg(["list"] + lockopt + ["--json"] + args, at=d, key=key, out=True, err=True, env=NOSYS)
    if rc != 0:
        return rc, None, _last_line(err) or "borg exited %d" % rc
    try:
        return 0, [(a["name"], a.get("start") or "") for a in json.loads(out).get("archives", [])], ""
    except (ValueError, AttributeError, KeyError, TypeError):
        return 2, None, "borg's listing could not be read"


# The codes for a repository borg found damaged; only these make 'check' the next step.
def _damage(rc):
    return rc in (12, 15, 16, 17) or 90 <= rc <= 99


# A spec against the copy at d: "" or -1 the newest, -N N back, anything else a
# name passed through unverified. Returns (name, start, why, rc), why being
# 'list' (borg's reason in start), 'none' (no archives) or 'short' (count in start).
def _resolve_archive(spec, d, key, lockopt):
    m = re.fullmatch(r"-([0-9]+)", spec or "-1")
    if not m:
        return spec, "", "", 0
    n = int(m.group(1))
    rc, arcs, reason = _list_archives(d, key, lockopt, ["--last", str(n)])
    if rc != 0:
        return "", reason, "list", rc
    if not arcs and n == 1:
        return "", "", "none", 0
    if len(arcs) < n:
        return "", str(len(arcs)), "short", 0
    return arcs[0][0], arcs[0][1], "", 0


def _unresolved(spec, why, detail):
    if why == "list":
        return "could not list its archives (%s)" % detail.rstrip(".")
    if why == "none" or detail == "0":
        return "no archives there yet"
    return "it holds only %s, so %s is not there" % (_n(int(detail), "archive"), spec)


# The spec resolved on one drive's copy (a readable one: the candidates were
# filtered): (name, start), or None, said.
def _archive_on_drive(repo, drive, spec, tail="; skipping this copy"):
    d = _repo_path(drive, repo)
    name, start, why, rc = _resolve_archive(spec, d, repo, _set_read_lock(d, drive) or [])
    if why:
        warn("%s on %s: %s%s" % (repo, drive, _unresolved(spec, why, start), tail))
        _borg_failure_hint(rc, repo, d, drive)
        St.plan_causes.append(rc)
        return None
    return name, start


# The usable copies best first, as (archive, drive): newest recorded start
# time first, config order breaking ties. A copy whose -N will not resolve is
# dropped here, so a stub cannot win.
def _extract_plan(repo, spec, cands):
    ranked = []
    for d in cands:
        res = _archive_on_drive(repo, d, spec, "; skipping this copy" if len(cands) > 1 else "")
        if res:
            ranked.append((res[1], res[0], d))
    ranked.sort(key=lambda t: t[0], reverse=True)
    return [(name, d) for _, name, d in ranked]


# What arrived under dest of the archive paths asked for: the misses (a path
# borg says never matched, whatever already stood there, or one that is not
# there), or None when nothing arrived. The spelling hint is for a path borg
# never matched; one that failed to land has borg's own reason above.
def _report_arrivals(dest, hint, older, err, paths):
    misses = set((err or "").replace("\r", "\n").split("\n"))
    never = [p for p in paths if ("Include pattern '%s' never matched." % p) in misses]
    missing = [p for p in paths if p in never or not os.path.lexists(dest + "/" + p)]
    arrived = [p for p in paths if p not in missing]
    if missing:
        warn("nothing was restored for: %s" % _csv(missing))
        if never:
            warn(hint)
            warn("a path spelt right may be in an older archive only; %s" % older)
    if not arrived:
        return None
    say("restored into %s:" % dest)
    for p in arrived:
        say("  " + p)
    return missing


# Path mode: a repo named by its directory, extracted into the current
# directory; nothing is stored for it, so its passphrase is asked for. Returns
# the exit code: 2 when none of the paths asked for is in the archive.
def _borgex_path(repo, spec, paths):
    resolved = os.path.realpath(repo)
    if (lockopt := _set_read_lock(resolved)) is None:
        return 1
    if not _env_pass_set():
        if not _tty(0):
            die("a repo named by path has nothing stored, and there is no terminal to ask for the passphrase of %s "
                "on; run it from a terminal" % resolved)
        if not _typed(resolved, [(resolved, "")], notice=("a repo named by path has nothing stored", resolved)):
            return 1
    archive, detail, why, rc = _resolve_archive(spec, resolved, resolved, lockopt)
    if why:
        warn("%s: %s" % (resolved, _unresolved(spec, why, detail)))
        _borg_failure_hint(rc, resolved, resolved, resolved)
        return 1
    dest = _cwd()
    if paths:
        say("extracting %s from %s (archive: %s) into %s..." % (_n(len(paths), "path"), resolved, archive, dest))
        xrc, err = _borg_extract(["::" + archive] + ["pp:" + p for p in paths], resolved, resolved, dest, lockopt,
                                 keep_err=True)
    else:
        say("extracting %s (archive: %s) into %s..." % (resolved, archive, dest))
        xrc, err = _borg_extract(["::" + archive], resolved, resolved, dest, lockopt)
    if xrc == 4:
        warn("there is no archive named %s in %s; see the names with: borg list %s"
             % (archive, resolved, shlex.quote(resolved)))
        return 1
    if xrc == 2:
        warn("extraction from %s failed; see borg output above" % resolved)
        return 1
    missed = None
    if paths:
        missed = _report_arrivals(dest, "a path starts at a source folder's own name, case included; list the "
                                        "archive with: borg list '%s::%s'" % (resolved, archive),
                                  "see the archives with: borg list %s, then name one in place of %s"
                                  % (shlex.quote(resolved), spec or "-1"), err, paths)
        if missed is None:
            warn("nothing was restored from %s" % resolved)
            return 2
    if xrc == 3:
        _restore_incomplete(resolved, "borg check %s" % shlex.quote(resolved))
        return 1
    if not paths:
        say("restored %s into %s" % (resolved, dest))
    return 1 if missed else 0


# The archive's top-level names other than `named` (folders renamed or dropped
# from the config since), or [] when the listing failed, said.
def _archive_tops(repo, archive, drive, named):
    d = _repo_path(drive, repo)
    ex = ["--exclude", "re:^[^/]+/"] + [a for b in named for a in ("--exclude", "pp:" + b)]
    lrc, out, _ = _borg(["list"] + (_set_read_lock(d, drive) or []) + ["--short", "::" + archive] + ex, at=d, key=repo,
                        out=True)
    if lrc != 0:
        if lrc != 31:       # a missing archive: the extract itself says so, once
            warn("could not list archive %s to look for folders the config no longer names (borg exited %d)"
                 % (archive, lrc))
        return []
    return [b for b in out.split("\n") if b]


# After an in-place restore, the archive's top-level names no backup_data line
# placed, each with the command that restores it.
def _report_unplaced(repo, archive, placed, drive):
    for b in _archive_tops(repo, archive, drive, placed):
        warn("archive %s also holds '%s', which no backup_data line of %s names now, so it was not put back; to "
             "restore it into RESTORE_PATH: %s extract %s %s --path %s"
             % (archive, b, repo, CMD, repo, archive, shlex.quote(b)))


# A file's checksum by sha256sum in a child, so the passphrase file never passes
# through this process; "" when there is none.
def _sha(p):
    if not p or not os.path.exists(p):
        return ""
    r = _run(["sha256sum", "--", p], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    return r.stdout.split(" ")[0] if r.returncode == 0 else ""


# A folder that is SRC_HOME itself is stored under its own name: nothing to remap.
def _src_home_itself(repo):
    return next((s for s in REPOS[repo].src if s == SRC_HOME), "") if SRC_HOME else ""


# One repo's folders back to their parents, from the copy at d. Returns 0 all
# back; 1 borg failed on a folder (the next copy is tried); 3 some files not
# restored; 4 no archive of that name here; 5 some folders not in the archive;
# 6 none of them; 7 a folder's place cannot be written, which no copy changes.
def _restore_folders_in_place(repo, archive, drive, d, lockopt):
    say("restoring %s (archive: %s) in place from %s..." % (repo, archive, drive))
    rp = REPOS[repo]
    # Checked before anything is written. A missing parent is refused, not made:
    # it is usually an unmounted drive or share. The folder holding the
    # passphrase file or the config goes last, since borg reads the file on every call.
    order, last = [], []
    for src in rp.src:
        land = _inplace_landing(src)
        parent, base = os.path.dirname(land), os.path.basename(src)
        if not os.path.isdir(parent):
            warn("%s does not exist, so '%s' cannot be put back there; an unmounted drive or share is the usual "
                 "cause, and if that is where it goes, create it first; nothing was restored" % (parent, base))
            return 7
        if not os.path.exists(land) and not (os.access(parent, os.W_OK) and os.access(parent, os.X_OK)):
            warn("%s is not writable, so '%s', which is not there, cannot be created in it; nothing was restored"
                 % (parent, base))
            return 7
        (last if _holds_tool_file(land) else order).append(src)
    order += last
    cfg_before, pass_before = _sha(CONFIG_FILE), _sha(PASSPHRASE_PATH)
    rc, incomplete, placed, notin = 0, False, [], []
    St.inplace_failed = []
    for src in order:
        land = _inplace_landing(src)
        parent, base = os.path.dirname(land), os.path.basename(src)
        say("  %s -> %s/" % (base, parent))
        placed.append(base)
        if not _enterable(parent):
            warn("cannot enter %s, so '%s' and the folders after it were not put back" % (parent, base))
            return 7
        xrc, _ = _borg_extract(["::" + archive, "pp:" + base], d, repo, parent, lockopt)
        if xrc == 1:
            _folder_warned(base, archive)
            notin.append(base)
        elif xrc == 3:
            _folder_incomplete(base, parent)
            incomplete = True
        elif xrc == 4:
            return 4
        elif xrc != 0:
            warn("failed to restore '%s' into '%s'" % (base, parent))
            St.inplace_failed.append(base)
            rc = 1
    if rc == 0:
        _report_unplaced(repo, archive, placed, drive)
    if cfg_before != _sha(CONFIG_FILE):
        warn("this restore overwrote %s; this run still uses the config loaded at start, but re-check that file "
             "before your next run" % CONFIG_FILE)
    if pass_before != _sha(PASSPHRASE_PATH):
        warn("this restore overwrote %s, which borg reads on every call, so the folder holding it was restored last; "
             "check that it holds the passphrases your repos use now before the next run" % PASSPHRASE_PATH)
    if rc != 0:
        return 1
    if incomplete:
        return 3
    if len(notin) == len(order):
        warn("archive %s holds none of %s's folders, so nothing was restored" % (archive, repo))
        return 6
    if notin:
        warn("restored %s in place, except %s, which archive %s does not hold" % (repo, _csv(notin), archive))
        return 5
    say("restored %s in place (existing files overwritten, others left as-is)" % repo)
    return 0


# The one gate every overwriting extract goes through: -y proceeds, a terminal
# asks, and no terminal fails closed.
def _confirm(assume_yes, what):
    if assume_yes:
        return
    if not _tty(0):
        die("%s; re-run with -y to confirm (no terminal to prompt)" % what)
    if not _yes(_ask("%s; continue? [y/N] " % what)):
        die("aborted")


# None for no directory, or one that cannot be read (an archive run leaves that to borg).
def _dir_nonempty(p):
    if not os.path.isdir(p):
        return None
    try:
        with os.scandir(p) as it:
            return next(it, None) is not None
    except OSError:
        return None


# The mounted drives whose copy of repo can be read, in config order; with
# reasons=True, why each other drive was passed over instead. Nothing is said
# here: extract needs one good copy, and the reasons only when none is left.
def _extract_candidates(repo, reasons=False, only=None):
    out = []
    for d in _drives(repo):
        if only and d != only:
            continue
        parent, probe = _repo_parent(d), _repo_path(d, repo)
        if not _mounted(d):
            why = _not_mounted(d)
        elif not os.path.exists(parent):
            why = "no %s repo on %s (looked at %s)" % (repo, d, probe)
        elif not (os.access(parent, os.R_OK) and os.access(parent, os.X_OK)):
            why = "cannot look inside %s; take the drive with '%s claim %s'" % (parent, CMD, d)
        elif _repo_dir_blocker(d, probe):
            why = _repo_dir_blocker(d, probe)
        elif not os.path.isdir(probe):
            why = "no %s repo on %s (looked at %s)" % (repo, d, probe)
        else:
            blocked = _first_blocked(probe, os.R_OK)
            why = "cannot read %s; take the drive with '%s claim %s'" % (blocked, CMD, d) if blocked else ""
        if bool(why) == reasons:
            out.append(why or d)
    return out


# One restore attempt from one drive's copy, into dest or, in_place, back to
# the folders. Returns 0 done; 1 failed (try the next copy); 2 none of the
# paths is in the archive; 3 borg could not restore everything; 4 no archive of
# that name here; 5 and 6 as in place gives them; 7 the destination cannot be
# written; 8 a whole-repo restore left none of the repo's folders.
def _extract_from_drive(repo, drive, archive, in_place, dest, paths):
    d = _repo_path(drive, repo)
    lockopt = _set_read_lock(d, drive) or []        # a copy in the plan was read-checked already
    if in_place:
        return _restore_folders_in_place(repo, archive, drive, d, lockopt)
    try:
        os.makedirs(dest, exist_ok=True)
    except OSError:
        warn("cannot create %s" % dest)
        return 7
    if not _enterable(dest):
        warn("cannot cd to %s" % dest)
        return 7
    if paths:
        say("extracting %s from %s on %s (archive: %s) into %s..." % (_n(len(paths), "path"), repo, drive, archive, dest))
        xrc, err = _borg_extract(["::" + archive] + ["pp:" + p for p in paths], d, repo, dest, lockopt,
                                 keep_err=True)
        if xrc in (2, 4):
            return 1 if xrc == 2 else 4
        # The answer to a miss is where archive paths start: the repo's folder names.
        roots = [os.path.basename(s) for s in REPOS[repo].src]
        see = ("borg list %s" % shlex.quote(d + "::" + archive) if REPOS[repo].adopted
               else "%s list %s %s ::%s" % (CMD, repo, drive, archive))
        if roots:
            hint = "a path starts at one of this repo's own folder names, case included: %s" % _csv(roots)
        else:
            hint = "a path starts at a source folder's own name, case included; see what the archive holds with: " + see
        older = ("see the archives with: %s list %s %s, then name one (and that drive) in place of -N"
                 % (CMD, repo, drive))
        missed = _report_arrivals(dest, hint, older, err, paths)
        return 3 if xrc == 3 else 2 if missed is None else 5 if missed else 0
    # restore_to is folder-level, so only a whole-repo restore follows it.
    if _has_restore_to(repo):
        say("extracting %s from %s (archive: %s)..." % (repo, drive, archive))
        xrc = _restore_folders_to_targets(repo, archive, dest, d, lockopt)
        if xrc in (4, 7):
            return xrc
        if xrc not in (0, 3):
            return 1
    else:
        say("extracting %s from %s (archive: %s) into %s..." % (repo, drive, archive, dest))
        xrc, _ = _borg_extract(["::" + archive], d, repo, dest, lockopt)
        if xrc in (2, 4):
            return 1 if xrc == 2 else 4
    # An empty archive restores nothing and borg calls that success; here it
    # would read as a restore. Only folders the config names can be looked for.
    lands = _restore_landings(repo, dest)
    gone = [land for land in lands if not os.path.lexists(land)]
    if lands and len(gone) == len(lands):
        warn("none of %s's folders arrived from archive %s: it is empty, or holds only folders the config no longer "
             "names (see what it holds with: %s list %s <drive> ::%s)" % (repo, archive, CMD, repo, archive))
        return 8
    if xrc == 3:
        return 3
    if gone:
        warn("restored %s, except %s, which archive %s does not hold"
             % (repo, _csv(os.path.basename(g) for g in gone), archive))
        return 5
    say("restored %s" % repo if _has_restore_to(repo) else "restored %s into %s" % (repo, dest))
    return 0


# Each folder with a restore_to line into its parent, then everything else in
# one call into dest. Returns 1 a folder failed; 3 some files not restored;
# 4 no archive of that name; 7 a target could not be made or entered; else 0.
def _restore_folders_to_targets(repo, archive, dest, d, lockopt):
    rc, incomplete, skip = 0, False, []
    rp = REPOS[repo]
    for src in (s for s in rp.src if rp.restore_to.get(s)):
        base, target = os.path.basename(src), rp.restore_to[src]
        say("  %s -> %s/" % (base, target))
        if not _make_enter(target):
            warn("cannot create or enter %s, so '%s' was not restored" % (target, base))
            return 7
        xrc, _ = _borg_extract(["::" + archive, "pp:" + base], d, repo, target, lockopt)
        if xrc == 1:
            _folder_warned(base, archive)
        elif xrc == 3:
            _folder_incomplete(base, target)
            incomplete = True
        elif xrc == 4:
            return 4
        elif xrc != 0:
            warn("failed to restore '%s' into '%s'" % (base, target))
            rc = 1
        skip += ["--exclude", "sh:" + base, "--exclude", "sh:%s/**" % base]
    say("  the rest -> %s/" % dest)
    if not _make_enter(dest):
        warn("cannot create or enter %s, so the rest of %s was not restored" % (dest, repo))
        return 7
    xrc, _ = _borg_extract(skip + ["::" + archive], d, repo, dest, lockopt)
    if xrc == 3:
        _folder_incomplete("the rest of %s" % repo, dest)
        incomplete = True
    elif xrc == 4:
        return 4
    elif xrc not in (0, 1):
        warn("failed to restore the remainder of %s into %s" % (repo, dest))
        rc = 1
    return 1 if rc else 3 if incomplete else 0


# Each copy of the plan in turn until one restores. Returns 0 done; 1 every
# copy failed; 2 none of the paths is in the archive; 3 borg could not restore
# everything; 4 no copy holds that archive (said, with where to look); 5 to 8
# as _extract_from_drive gives them, already said.
def _restore_from_plan(repo, in_place, dest, plan, paths):
    lacking = []
    for i, (archive, drive) in enumerate(plan):
        nxt = plan[i + 1] if i + 1 < len(plan) else None
        drc = _extract_from_drive(repo, drive, archive, in_place, dest, paths)
        if drc in (0, 5, 6, 8):
            return drc
        if drc == 2:
            warn("none of the requested paths are in archive %s of %s; nothing was restored" % (archive, repo))
            return 2
        if drc == 3:
            _restore_incomplete("%s (from %s)" % (repo, drive), "%s check %s" % (CMD, repo))
            return 3
        if drc == 4:
            lacking.append(drive)       # nothing was written, so the next copy starts clean
            warn("there is no archive named %s on %s%s" % (archive, drive, "; trying %s" % nxt[1] if nxt else ""))
            continue
        if drc == 7:
            warn("the restore of %s stopped there: a copy cannot change where it is written to, so no other copy was "
                 "tried" % repo)
            return 7
        warn("extraction of %s from %s failed; see borg output above" % (repo, drive))
        if in_place:
            warn("not put back from %s: %s%s" % (drive, _csv(St.inplace_failed), "; the other folders of %s are in place"
                                                   % repo if len(St.inplace_failed) < len(REPOS[repo].src) else ""))
        else:
            warn("%s may now hold a partial %s tree" % (dest, repo))
        if nxt:
            # Each copy resolves its own archive, so the next may be another point in time.
            warn("falling through to %s (archive: %s); it overwrites what the failed attempt left" % (nxt[1], nxt[0]))
    if lacking and len(lacking) == len(plan):
        if len(plan) == 1 and len(_drives(repo)) > 1:
            warn("each copy names its archives by its own clock; see %s's with: %s list %s %s"
                 % (plan[0][1], CMD, repo, plan[0][1]))
        else:
            warn("no copy of %s holds an archive named %s; see the names on a drive with: %s list %s <drive> (%s has: "
                 "%s)" % (repo, plan[0][0], CMD, repo, repo, _csv(_drives(repo))))
        return 4
    return 1


# extract --all: every repo with a mounted drive and a passphrase, whole,
# from its newest archive, in place (-i) or each into RESTORE_PATH/<repo>.
# `archive no` gates backups, not restores.
def _extract_all_repos(in_place, assume_yes, args):
    # -N counts on one drive and no drive holds every repo; -1 is the default.
    if args:
        if len(args) > 1:
            # The repo may be among the words in the wrong place; a word that is not one is not guessed.
            named = [a for a in args if a in REPOS]
            die_usage("name the repo first: %s extract %s %s"
                      % (CMD, named[0] if named else "<repo>", " ".join(a for a in args if a not in named[:1])))
        if args[0] == "-1":
            die_usage("restoring every repo always uses the newest archive, which is what -1 means; drop it")
        die_usage("restoring every repo always uses the newest archive; name the repo to choose another: %s extract "
                  "<repo> %s" % (CMD, args[0]))
    parse_config()
    if not REPOS and not in_place:
        die("no repos are configured; name the one to restore, which is read from a mounted drive without a config: "
            "%s extract <repo>" % CMD)
    _require_repos_valid()
    if not in_place:
        _require_clear_of_repos(RESTORE_PATH, "RESTORE_PATH")
        _require_restore_path()
    if _env_pass_set():
        _env_pass_notice()
    typed_mode = not PASSPHRASE_PATH and _tty(0) and not _env_pass_set()
    if not typed_mode and not _env_pass_set():
        if not PASSPHRASE_PATH:
            die("refusing to restore: no passphrase file configured and no terminal to prompt, so every repo would "
                "be skipped; run it from a terminal, or set PASSPHRASE_PATH in %s" % CONFIG_FILE)
        if not os.path.exists(PASSPHRASE_PATH):
            die("refusing to restore: no passphrase file at %s, so every repo would be skipped; make it available, or "
                "fix PASSPHRASE_PATH in %s" % (PASSPHRASE_PATH, CONFIG_FILE))
    # One omitted word is the difference between one repo and all of them, so
    # both forms ask, before any passphrase is touched.
    if in_place:
        _confirm(assume_yes, "restoring every configured repo (%d) in place: %s" % (len(REPOS), IN_PLACE_WARNING))
    else:
        _confirm(assume_yes, "restoring every configured repo (%d), each into %s/<repo>%s"
                 % (len(REPOS), RESTORE_PATH, ", and folders with a restore_to line into their own targets"
                    if any(_has_restore_to(r) for r in REPOS) else ""))
    if _pass_source_kind() != "none":
        _load_pass_names()
        if St.pass_names_unreadable and not _env_pass_set():
            die("refusing to restore: %s is present but unreadable, so every repo would be skipped as if it had no "
                "passphrase; fix the cause in the warning above, or restore one repo at a time and type its "
                "passphrase" % PASSPHRASE_PATH)
    # In place, the repo holding the passphrase file or the config goes last.
    held = [r for r in REPOS if in_place and any(_holds_tool_file(_inplace_landing(s)) for s in REPOS[r].src)]
    order = [r for r in REPOS if r not in held] + held
    # With nothing stored, every passphrase is asked for now, before the long
    # part; each repo is still checked just before its own restore, since an
    # earlier one can fill the place a later one would land in.
    refused = set()
    if typed_mode:
        # Not asked for a repo the loop below is bound to skip.
        def asked(r):
            rdest = RESTORE_PATH + "/" + r
            if in_place:
                return REPOS[r].src and not _src_home_itself(r)
            return not _restore_hits_repo(r, False, rdest) and (assume_yes or not (_dir_nonempty(rdest)
                                                                                      or _taken_target(r, rdest)))
        refused = set(_ask_each([r for r in order if asked(r)]))
    rc, no_drive, attempted = 0, False, False
    restored, failed, skipped = [], [], []
    for r in order:
        rdest = RESTORE_PATH + "/" + r
        if in_place and not REPOS[r].src:
            skipped.append("%s (no backup_data folders to put back)" % r)      # how its config reads, not a failure
            continue
        rcand = _extract_candidates(r)
        if in_place and _src_home_itself(r):
            why = ("SRC_HOME is its folder %s itself, which the archive stores under its own name, so it cannot be "
                   "remapped in place" % _src_home_itself(r))
        elif not rcand:
            rwhy = _extract_candidates(r, reasons=True)
            no_drive = no_drive or any("is not mounted at" in w for w in rwhy)
            why = _csv(rwhy)
        elif r in refused:
            why = "3 incorrect passphrases"
        elif not typed_mode and not _env_pass_set() and not _repo_has_pass(r):
            why = "no set_pass line in %s" % PASSPHRASE_PATH
        elif hit := _restore_hits_repo(r, in_place, rdest):
            why = "it would restore into the repository %s" % hit
        elif not in_place and not assume_yes and _dir_nonempty(rdest):
            why = "target %s not empty; leftovers there would look like part of the restore, -y to accept" % rdest
        elif not in_place and not assume_yes and (taken := _taken_target(r, rdest)):
            why = "its restore_to target %s already exists; -y to overwrite" % taken
        else:
            _warm_read_locks(r, rcand)
            rplan = _extract_plan(r, "", rcand)
            why = "" if rplan else "no usable archive on any copy; the reason for each is above"
        if why:
            skipped.append("%s (%s)" % (r, why))
            rc = 1
            continue
        attempted = True
        prc = _restore_from_plan(r, in_place, rdest, rplan, [])
        if prc == 0:
            restored.append(r)
            continue
        rc = 1
        fact = {3: "only partly restored",
                5: "partly restored: some of its folders are not in the archive",
                6: "nothing was restored: the archive holds none of its folders",
                7: "its destination could not be written",
                8: "none of its folders arrived: the archive is empty, or holds only folders the config no longer "
                   "names"}.get(prc, "")
        failed.append(r + (" (%s)" % fact if fact else ""))
    if attempted:
        say("")
    say("restored %s: %s" % ("in place" if in_place else "under %s" % RESTORE_PATH, " ".join(restored) or "none"))
    if failed:
        warn("failed: %s (see output above)" % " ".join(failed))
    if skipped:
        warn("skipped: %s" % " ".join(skipped))
    # Said once: a config from another machine misses every drive at once.
    if no_drive:
        warn("drives are looked for under %s; if they are mounted somewhere else, that is MOUNT_BASE in %s"
             % (MOUNT_BASE, CONFIG_FILE))
        _elsewhere_hint([d for r in REPOS for d in _drives(r)])
    if not restored and not failed:
        die("nothing was restored; every repo was skipped for the reason listed against it above")
    sys.exit(rc)


# The repository a repo's restore would write into, or "".
def _restore_hits_repo(r, in_place, rdest):
    lands = [_inplace_landing(s) for s in REPOS[r].src] if in_place else [rdest] + _restore_landings(r, rdest)
    return next((hit for hit in map(_overlapping_copy, lands) if hit), "")


# A restore_to landing outside rdest that exists already, or "".
def _taken_target(r, rdest):
    return next((land for land in _restore_landings(r, rdest)
                 if not land.startswith(rdest + "/") and os.path.exists(land)), "")


# Path mode: the rescue route, so it never reads the config.
def _extract_by_path(in_place, assume_yes, args, paths):
    if in_place:
        die_usage("--in-place needs a configured repo, not a repo path")
    repo, spec = args[0], ""
    if len(args) >= 2:
        if "/" in args[1]:
            die_usage("path mode extracts one repo at a time; '%s' looks like a second path" % args[1])
        spec = args[1]
    if len(args) > 2:
        die_usage("path mode takes one repo path and at most one archive spec; got %d" % len(args))
    here = _cwd()
    if not os.path.isdir(repo):
        if repo.startswith("/"):
            die("no directory at %s" % repo)
        die("no directory at %s (relative to the current directory, %s)" % (repo, here))
    if not (os.access(here, os.W_OK) and os.access(here, os.X_OK)):
        die("path mode restores into the current directory, %s, and it is not writable; cd somewhere that is, then "
            "re-run" % here)
    rreal, preal = os.path.realpath(repo), os.path.realpath(here)
    if _path_within(rreal, preal) and rreal != preal:
        # Every bare word lands here: a name with no slash is always under the current directory.
        die("path mode restores into the current directory, %s, which holds the repository being read (%s), so the "
            "restore would write into it; cd to a directory outside the repository, then name the repository by "
            "its path, as in: cd ~/restored && %s extract %s" % (here, rreal, CMD, shlex.quote(rreal)))
    inside = _repo_holding(preal)
    if inside:
        die("path mode restores into the current directory, %s, which is or lies inside the repository %s, so the "
            "restore would write into it; cd somewhere else, then re-run" % (here, inside))
    # With --path the collisions are known without asking borg; without it,
    # "is the directory empty" stands in for another listing.
    if paths:
        present = [p for p in paths if os.path.exists(here + "/" + p)]
        if present:
            _confirm(assume_yes, "%s already contains: %s, which this restore overwrites" % (here, _csv(present)))
    elif _dir_nonempty(here):
        _confirm(assume_yes, "%s is not empty, and extracting here overwrites whatever the archive also holds" % here)
    sys.exit(_borgex_path(repo, spec, paths))


# The borg repository that p is or lies inside (its config names a repository
# section and it has a data directory), or "". Path mode knows no config, so
# this is how it keeps out of every repo, not only the one it reads.
def _repo_holding(p):
    while True:
        try:
            with open(p + "/config", "rb") as f:
                if b"[repository]" in f.read(4096) and os.path.isdir(p + "/data"):
                    return p
        except OSError:
            pass
        up = os.path.dirname(p)
        if up == p:
            return ""
        p = up


# Label mode: a configured (or adopted) repo, into RESTORE_PATH or, with -i,
# back where it came from.
def _extract_by_label(in_place, assume_yes, args, paths):
    _require_repos_valid()
    if _env_pass_set():
        _env_pass_notice()
    repo, spec, drive_arg = args[0], "", ""
    # Everything after the repo by what it is, not where it sits.
    for tok in args[1:]:
        if "/" in tok:
            die_usage("'%s' is not an archive name (those never hold a /); to restore that path: %s extract %s --path %s"
                      % (tok, CMD, repo, shlex.quote(tok)))
        if not re.fullmatch(r"-[0-9]+", tok) and tok in _drives(repo):
            if drive_arg:
                die_usage("extract takes one drive; got '%s' and '%s'" % (drive_arg, tok))
            drive_arg = tok
            continue
        if not re.fullmatch(r"-[0-9]+", tok) and tok in ALL_DRIVES.split():
            _require_repo_drive(repo, tok)      # a drive, but not one of this repo's
        if spec:
            die_usage("extract takes one archive spec; got '%s' and '%s'" % (spec, tok))
        spec = tok
    # Counting back is per copy (a drive away for a run holds fewer archives),
    # so -2 and lower name the copy they count on.
    m = re.fullmatch(r"-([0-9]+)", spec)
    if m and int(m.group(1)) >= 2 and not drive_arg:
        die_usage("'%s' counts back from the newest, and each copy counts separately; name the drive, as in '%s "
                  "extract %s %s <drive>' (%s has: %s)" % (spec, CMD, repo, spec, repo, _csv(_drives(repo))))

    dest = RESTORE_PATH
    if in_place:
        if paths:
            die_usage("--in-place restores whole folders to their origins; drop --path")
        if not REPOS[repo].src:
            die("%s has no backup_data folders, so there is nothing to put back; restore it under %s instead by "
                "dropping -i" % (repo, RESTORE_PATH))
        if src := _src_home_itself(repo):
            die("SRC_HOME cannot remap '%s': the archive stores it as '%s', so in place it would restore to '%s', "
                "not under your home; restore it without -i, into RESTORE_PATH, instead"
                % (src, os.path.basename(src), src))
        for src in REPOS[repo].src:
            _require_clear_of_repos(_inplace_landing(src), "the in-place restore of")
    else:
        _require_clear_of_repos(dest, "RESTORE_PATH")     # before "create it first" could say so inside a repo
        _require_restore_path()
        if not paths:
            for land in _restore_landings(repo, dest):
                _require_clear_of_repos(land, "the restore_to target")

    if drive_arg and drive_arg not in _extract_candidates(repo):
        if not _mounted(drive_arg):
            die("%s; plug it in and re-run" % _not_mounted(drive_arg))
        pin_why = _extract_candidates(repo, reasons=True, only=drive_arg)
        die(pin_why[0] if pin_why else "no %s repo on %s (%s)" % (repo, drive_arg, _repo_path(drive_arg, repo)))
    cand = [drive_arg] if drive_arg else _candidates_or_exit(repo)

    if not (_env_pass_set() or _repo_has_pass(repo)):
        if not _tty(0):
            die("%s, and no terminal to ask for it on; run it from a terminal" % _nopass_reason(repo))
        if not _typed(repo, [(_repo_path(c, repo), c) for c in cand], notice=(_nopass_reason(repo), repo)):
            sys.exit(1)
    _warm_read_locks(repo, cand)
    plan = _extract_plan(repo, spec, cand)
    if not plan:
        if drive_arg:
            die("%s on %s holds no usable archive (the reason is above)" % (repo, drive_arg))
        if any(_damage(c) for c in St.plan_causes):
            die("no copy of %s holds a usable archive; run: %s check %s" % (repo, CMD, repo))
        die("no copy of %s holds a usable archive; the reason for each copy is above" % repo)

    if in_place:
        _confirm(assume_yes, IN_PLACE_WARNING)
    else:
        # RESTORE_PATH is shared with whatever else lives there, so only a name
        # this restore would overwrite is asked about, where it will land: the
        # config's folders, and the archive's other top-level names. A repo with
        # no folders named gets the "not empty" question instead.
        present = []
        if paths:
            present = [dest + "/" + sp for sp in paths if os.path.exists(dest + "/" + sp)]
        elif not REPOS[repo].src:
            if _dir_nonempty(dest):
                _confirm(assume_yes, "%s is not empty, and extracting here overwrites whatever the archive also holds"
                         % dest)
        else:
            present = [sp for sp in _restore_landings(repo, dest) if os.path.exists(sp)]
            named = [os.path.basename(sp) for sp in REPOS[repo].src]
            present += [dest + "/" + b for b in _archive_tops(repo, plan[0][0], plan[0][1], named)
                        if os.path.exists(dest + "/" + b)]
        if present:
            _confirm(assume_yes, "these already exist: %s; files the archive also holds are overwritten, and anything "
                                 "else in them stays" % _csv(present))

    rc = _restore_from_plan(repo, in_place, dest, plan, paths)
    if rc == 1:
        if in_place and St.inplace_failed:
            warn("no copy of %s could put back %s; the other folders are in place" % (repo, _csv(St.inplace_failed)))
        else:
            warn("no copy of %s could be restored" % repo)
    sys.exit(rc if rc in (0, 2) else 1)


def cmd_extract(args):
    ensure_borg()
    paths, rest, in_place, assume_yes, all_repos = [], [], False, False, False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-i", "--in-place"):
            in_place = True
        elif a in ("-y", "--yes"):
            assume_yes = True
        elif a == "--all":
            all_repos = True
        elif a == "--path":
            if i + 1 >= len(args):
                die_usage("--path needs a value")
            v = args[i + 1]
            if not v:
                die_usage("--path value must not be empty")
            # Archive paths start at a folder's name, which never starts with '-'.
            if v.startswith("-"):
                die_usage("--path value '%s' starts with '-'; an archive path starts at a folder's own name" % v)
            p = v.rstrip("/") or "/"
            if "/./" in "/%s/" % p or "/../" in "/%s/" % p:
                die_usage("--path value '%s' has a '.' or '..' part; give the path as the archive stores it, from "
                          "the folder's own name" % v)
            if p not in paths:
                paths.append(p)
            i += 1
        elif a.startswith("--path="):
            die_usage("use '--path <value>'; '--path=value' is not supported")
        elif re.match(r"-[0-9]", a):
            if not re.fullmatch(r"-[0-9]+", a):
                die_usage("unknown option: %s" % a)
            if not re.fullmatch(r"-[1-9][0-9]*", a):
                die_usage("invalid archive spec %s: -1 is the newest archive, -2 the one before it, written with no "
                          "leading zero" % a)
            rest.append(a)
        elif a.startswith("-"):
            die_usage("unknown option: %s" % a)
        elif a == "":
            die_usage("an empty argument is not a repo, a drive or an archive; run '%s --help' for extract's "
                      "arguments" % CMD)
        else:
            rest.append(a)
        i += 1
    if all_repos:
        if paths:
            die_usage("--all restores whole repos; name a repo to use --path: %s extract <repo> --path <path>" % CMD)
        if rest and not (len(rest) == 1 and re.fullmatch(r"-[0-9]+", rest[0])):
            die_usage("cannot combine --all with '%s'; use '%s extract --all' or '%s extract <repo>'"
                      % (" ".join(rest), CMD, CMD))
        if in_place:
            _acquire_lock()     # it writes over the folders a backup reads
        _extract_all_repos(in_place, assume_yes, rest)
    if not rest:
        die_usage("extract needs a repo name (or path), or --all to restore every configured repo "
                  "(usage: %s extract <repo> [...] | %s extract --all [-i] [-y])" % (CMD, CMD))
    if re.fullmatch(r"-[0-9]+", rest[0]):
        if len(rest) > 1:
            die_usage("name the repo first: %s extract %s %s"
                      % (CMD, rest[1], " ".join([rest[0]] + rest[2:])))
        die_usage("extract needs a repo name first: %s extract <repo> %s (or '%s extract --all' for every repo's "
                  "newest archive)" % (CMD, rest[0], CMD))
    if in_place:
        _acquire_lock()     # it writes over the folders a backup reads
    # A slash means a repo path, taken before the config is read, so a restore
    # works when the config is absent or broken. A declared repo beats a
    # same-named directory here.
    if "/" in rest[0]:
        _extract_by_path(in_place, assume_yes, rest, paths)
    parse_config()
    if rest[0] in REPOS:
        pass
    elif os.path.isdir(rest[0]):
        _extract_by_path(in_place, assume_yes, rest, paths)
    elif _adopt_drive_repo(rest[0]):
        pass
    elif rest[0] in ALL_DRIVES.split():
        die_usage("'%s' is a drive, not a repo; a drive says which copy to read, not what to restore (try: %s extract "
                  "<repo> %s)" % (rest[0], CMD, rest[0]))
    elif not REPOS:
        die("no repos are configured, and there is no directory at '%s' (relative to the current directory, %s); add "
            "repo_name blocks to %s, or give the repo's path" % (rest[0], _cwd(), CONFIG_FILE))
    else:
        die("'%s' is not a configured repo (check %s), and there is no directory of that name here either (relative "
            "to the current directory, %s)" % (rest[0], CONFIG_FILE, _cwd()))
    _extract_by_label(in_place, assume_yes, rest, paths)


## ─── list: what the copies hold, printed by borg ─────────────────────
# With a repo named, everything after the drive goes to borg untouched (--last,
# --sort-by, --json...), and borg's output and exit code are the answer. With
# none, one line per copy: how many archives, and the newest.
LIST_USAGE = "%s list [<repo> [<drive>] [borg list flags...]]"


def _list_all():
    if _pass_source_kind() != "none":
        _load_pass_names()
    rc, shown, gave_up = 0, [False], set()

    def passphrase(r, d, drive):
        """True once borg can be given r's passphrase, asked for at the first copy that needs it."""
        if _env_pass_set() or r in TYPED or _repo_has_pass(r):
            return True
        if not _tty(0):
            warn("%s on %s: not listed: %s, and no terminal to ask on" % (r, drive, _nopass_reason(r)))
            return False
        if r not in gave_up:
            if PASSPHRASE_PATH:
                notice = (_nopass_reason(r), r)
            else:
                notice = None if shown[0] else ("no passphrase file configured", r if len(REPOS) == 1 else "each repo")
                shown[0] = True
            # Checked on this copy first, then the others: a locked or damaged
            # copy cannot settle a typo for the whole run.
            if _typed(r, [(d, drive)] + [c for c in _readable_copies(r) if c[0] != d], notice=notice):
                return True
            gave_up.add(r)
        warn("%s on %s: not listed" % (r, drive))
        return False

    for r in REPOS:
        for drive in REPOS[r].drives:
            d = _repo_path(drive, r)
            if not _mounted(drive):
                warn("%s on %s: not mounted at %s" % (r, drive, MOUNT_BASE + "/" + drive))
                continue
            if not _repo_dir_on_drive(drive, d):
                warn("%s on %s: not listed" % (r, drive))
            elif _hidden_by(drive):
                warn("%s on %s: not listed: cannot look inside %s, so whether it holds the repo cannot be told; take "
                     "the drive with '%s claim %s'" % (r, drive, _hidden_by(drive), CMD, drive))
            elif not os.path.isdir(d):
                warn("%s on %s: no repo directory at %s" % (r, drive, d))
            elif (lockopt := _set_read_lock(d, drive)) is None:
                warn("%s on %s: not listed" % (r, drive))
            elif passphrase(r, d, drive):
                lrc, arcs, reason = _list_archives(d, r, lockopt, [])
                if lrc == 0:
                    if not arcs:
                        say("%s on %s: no archives yet" % (r, drive))
                    else:
                        say("%s on %s: %d archive%s, newest %s" % (r, drive, len(arcs), "" if len(arcs) == 1
                                                                   else "s", arcs[-1][0]))
                    continue
                warn("%s on %s: could not list it (%s)" % (r, drive, reason))
                _borg_failure_hint(lrc, r, d, drive)
            rc = 1
    return rc


def cmd_list(args):
    # The repo and the drive come first, so a leading flag is a mistake, not a repo.
    if args and args[0].startswith("-"):
        die_usage("%s list takes the repo and the drive first: %s list <repo> <drive> [borg list flags...]"
                  % (CMD, CMD))
    if "" in args[:2]:
        die_usage("an empty argument is not a repo or a drive; usage: " + LIST_USAGE % CMD)
    ensure_borg()
    parse_config()
    _require_repos_valid()
    if _env_pass_set():
        _env_pass_notice()
    if not args:
        sys.exit(_list_all())
    repo = args[0]
    _require_declared_repo(repo, "list")
    if len(args) == 1 or args[1].startswith("-"):
        # No drive named: the first copy that can be read, said on stderr so stdout stays borg's.
        drive, flags = _candidates_or_exit(repo)[0], args[1:]
        warn("listing the copy on %s" % drive)
    else:
        drive, flags = args[1], args[2:]
        _require_repo_drive(repo, drive)
        if flags and flags[0] in REPOS[repo].drives:   # it would reach borg as a repo path
            die_usage("list reads one copy at a time; for the copy on %s, run: %s list %s %s"
                      % (flags[0], CMD, repo, flags[0]))
        if not _mounted(drive):
            die("%s; plug it in and re-run" % _not_mounted(drive))
    d = _repo_path(drive, repo)
    if not _repo_dir_on_drive(drive, d):
        sys.exit(1)
    if not os.path.isdir(d):
        die("no %s repo on %s (%s)" % (repo, drive, d))
    nopass = not _repo_has_pass(repo) and not _env_pass_set()
    if nopass and not _tty(0):
        die("%s, and no terminal to ask for it on; run it from a terminal" % _nopass_reason(repo))
    if (lockopt := _set_read_lock(d, drive)) is None:
        sys.exit(1)
    if nopass and not _typed(repo, [(d, drive)], notice=(_nopass_reason(repo), repo)):
        sys.exit(1)
    rc, _, _ = _borg(["list"] + lockopt + flags, at=d, key=repo, modern=False, stop=False)
    sys.exit(rc)        # borg's own answer


## ─── check: deep-verify a repo on every drive ────────────────────────
# Each copy is "ok", "FAILED", or "not checked" with why: only damage borg
# found is a failure. A copy it could not read, on a read-only mount (borg
# check rewrites the repo's config), that no passphrase opens or that is locked
# was not checked at all. Each is still a non-zero exit, as is a mounted drive
# of the repo that holds no copy.
def cmd_check(args):
    if len(args) > 2:
        die_usage("usage: %s check [repo [drive]]" % CMD)
    if "" in args:
        die_usage("an empty argument is not a repo or a drive; usage: %s check [repo [drive]]" % CMD)
    ensure_borg()
    parse_config()
    _require_repos_valid()
    _acquire_lock()         # borg check holds the repo's lock for a long time; a backup meanwhile would only fail
    if _env_pass_set():
        _env_pass_notice()
    if _pass_source_kind() != "none":
        _load_pass_names()
    if args:
        _require_declared_repo(args[0], "check")
    todo = [args[0]] if args else list(REPOS)
    want_drive = args[1] if len(args) == 2 else ""
    if want_drive:
        _require_repo_drive(todo[0], want_drive)
    # Why borg has no passphrase for a repo; asked for up front at a terminal,
    # since checking is slow.
    nopass = {repo: _nopass_reason(repo) for repo in todo if not _env_pass_set() and not _repo_has_pass(repo)}
    if _tty(0):
        for repo in _ask_each(list(nopass), why=(lambda r: nopass[r]) if PASSPHRASE_PATH else None,
                              only=want_drive or None, need="check"):
            nopass[repo] = "3 incorrect passphrases"
    rc = 0
    for repo in todo:
        checked = False
        for drive in REPOS[repo].drives:
            if want_drive and drive != want_drive:
                continue
            if not _mounted(drive):
                warn(_not_mounted(drive))
                continue
            d = _repo_path(drive, repo)
            if not _repo_dir_on_drive(drive, d):
                warn("%s on %s: not checked" % (repo, drive))
                rc, checked = 1, True
            elif _hidden_by(drive):
                warn("%s on %s: not checked: cannot look inside %s, so whether it holds the repo cannot be told; take "
                     "the drive with '%s claim %s'" % (repo, drive, _hidden_by(drive), CMD, drive))
                rc, checked = 1, True
            elif not os.path.isdir(d):
                warn("no %s repo on %s" % (repo, drive))
                rc = 1
            else:
                checked = True
                if not _check_copy(repo, drive, d, nopass):
                    rc = 1
        if not checked and not want_drive:      # with a drive named, its own line said why
            warn("no mounted drive had the %s repo to check" % repo)
            _elsewhere_hint(REPOS[repo].drives)
        rc = rc if checked else 1
    sys.exit(rc)


# One copy, said as ok, FAILED or not checked (with why); True only for ok.
def _check_copy(repo, drive, d, nopass):
    if d not in St.read_block:
        St.read_block[d] = _first_blocked(d, os.R_OK)
    if St.read_block[d]:
        warn("%s on %s: not checked, since %s cannot be read; take the drive with '%s claim %s'"
             % (repo, drive, St.read_block[d], CMD, drive))
        return False
    m = _mount_of(d)
    if m and _ro(m[1]):
        warn("%s on %s: not checked, since its drive is mounted read-only and borg check rewrites the repo's "
             "config and nonce; to check it, remount it read-write:  sudo mount -o remount,rw %s"
             % (repo, drive, shlex.quote(MOUNT_BASE + "/" + drive)))
        return False
    if repo in nopass and repo not in TYPED:
        warn("%s on %s: not checked: %s%s"
             % (repo, drive, nopass[repo], "" if _tty(0) else ", and no terminal to ask on"))
        return False
    if _repo_is_stub(d):
        warn("%s on %s: not checked: %s" % (repo, drive, _stub_remedy(repo, d)))
        return False
    say("checking %s on %s (reads the whole repo, may be slow)..." % (repo, drive))
    crc, _, _ = _borg(["check"] + (_set_read_lock(d, drive) or []) + [d], at=d, key=repo, env=NOSYS)
    if crc == 0:
        say("%s on %s: ok" % (repo, drive))
        return True
    # borg check reports damage it found with 1; any other code is borg refusing
    # or failing to check at all, and FAILED for that would send you after
    # corruption that may not exist.
    if crc == 1:
        warn("%s on %s: FAILED check" % (repo, drive))
        _damaged_hint(repo, d, "borg found damage in this copy (its lines are above)")
    elif crc == 52:
        warn("%s on %s: not checked" % (repo, drive))
        _borg_failure_hint(crc, repo, d, drive)
    elif crc in (50, 51):
        warn("%s on %s: not checked: borg could not get a passphrase for it (its reason is above)" % (repo, drive))
    else:
        warn("%s on %s: not checked (borg exited %d)" % (repo, drive, crc))
        _borg_failure_hint(crc, repo, d, drive)
    return False


## ─── pass-change: rotate a repo's passphrase ─────────────────────────
# The drives holding a copy of repo to change: all must be mounted and seen
# into (unseen is not absent: a copy there would be left behind), and for a
# rename the new name must be free on each.
def _copies_to_change(repo, new=None):
    ready, unmounted, no_repo, collide = [], [], [], []
    for drive in REPOS[repo].drives:
        d, nd = _repo_path(drive, repo), _repo_path(drive, new or repo)
        if not _mounted(drive):
            unmounted.append(drive)
        elif _hidden_by(drive):
            die("cannot look inside %s, so whether it holds %s cannot be told; take it with '%s claim %s', then "
                "re-run; nothing was changed" % (_hidden_by(drive), repo, CMD, drive))
        elif not _repo_dir_on_drive(drive, d) or (new and not _repo_dir_on_drive(drive, nd)):
            die("nothing was changed")
        elif not os.path.isdir(d):
            no_repo.append(drive)
        elif new and os.path.lexists(nd):
            collide.append(drive)
        else:
            ready.append(drive)
    if unmounted:
        die("all drives for %s must be mounted; missing: %s (looked under %s)"
            % (repo, " ".join(unmounted), MOUNT_BASE))
    if collide:
        die("new name %s already exists on: %s; pick another" % (new, " ".join(collide)))
    if no_repo:
        warn("drives without a %s repo (skipped): %s" % (repo, " ".join(no_repo)))
    return ready


# What costs nothing first, then reading the file (a decrypt), any claim, the
# check that every copy opens, and the prompts last.
def cmd_pass_change(args):
    if len(args) != 1 or not args[0]:
        die_usage("usage: %s pass-change <repo>" % CMD)
    repo = args[0]
    ensure_borg()
    parse_config(passfile_warning=False)
    _require_repos_valid()
    _require_declared_repo(repo, "pass-change")
    _refuse_env_passphrase("pass-change")
    if not _tty(0):
        die("pass-change prompts for the new passphrase; no terminal to prompt, so run it from a terminal")
    _require_pass_file("pass-change", "a set_pass %s '<its current passphrase>' line" % repo)
    _acquire_lock()
    ready = _copies_to_change(repo)
    if not ready:
        die("no drives have a %s repo; nothing to rotate" % repo)
    # A copy on a drive the repo does not list keeps the old passphrase; say where.
    stray = [d for d in ALL_DRIVES.split() if d not in REPOS[repo].drives and _mounted(d)
             and os.path.isfile(_repo_path(d, repo) + "/config")]
    if stray:
        warn("%s also has a copy on %s, which is not one of its backup_drives, so it is not rotated and keeps the old "
             "passphrase" % (repo, " ".join(stray)))
    _load_pass_names()
    if St.pass_names_unreadable:
        die("pass-change reads and rewrites %s, and it could not be read (see above); nothing was changed"
            % PASSPHRASE_PATH)
    if repo in PASS_BAD_NAMES:
        die("the set_pass line for %s in %s cannot be used (see above); fix it, then re-run; nothing was changed"
            % (repo, PASSPHRASE_PATH))
    if not _repo_has_pass(repo):
        die("no passphrase set for %s (add set_pass lines to %s)" % (repo, PASSPHRASE_PATH))
    # The line must be rewritable and the file writable before any drive is touched.
    _pass_edit_value(repo, "")
    _pass_write_check()
    # Every copy writable first: a rotation on some drives only splits the repo.
    _require_writable("rotating the passphrase for %s" % repo, "repo", [(x, _repo_path(x, repo)) for x in ready])
    warn("will rotate passphrase for %s on: %s" % (repo, " ".join(ready)))
    refused, closed = [], []
    for drive in ready:
        d = _repo_path(drive, repo)
        orc = _opens(d, key=repo)
        if orc == 52:
            refused.append(drive)
        elif orc != 0:
            closed.append(drive)
            if _repo_is_stub(d):
                warn("%s was left %s" % (d, _stub_remedy(repo, d)))
            else:
                _borg_failure_hint(orc, repo, d, drive)
    if refused:
        warn("the stored passphrase for %s does not open its copy on: %s; fix its set_pass line, or move that copy away "
             "if it was made with another passphrase" % (repo, " ".join(refused)))
    if closed:
        warn("could not open %s's copy on: %s (borg's reason is above)" % (repo, " ".join(closed)))
    if refused or closed:
        die("nothing was changed")
    new_pass = _ask_secret("new passphrase: ")      # exactly as typed
    if not new_pass:
        die("empty passphrase; nothing was changed")
    if _ask_secret("confirm new passphrase: ") != new_pass:
        die("passphrases did not match; nothing was changed")
    _require_plain_pass(new_pass, "nothing was changed")
    # The new file is made ready first, so nothing that could stop it (a key gpg
    # cannot reach, a full disk) is found with the drives already rotated.
    ct = _or_die(_pass_cleartext, "could not read %s; nothing was changed" % PASSPHRASE_PATH)
    cur = _pass_parse(ct)[0].get(repo, "")
    tmp = _pass_prepare(_pass_edit_value(repo, new_pass))

    # From the first rotation on, a signal waits until the file or the remedy is written.
    Sig.defer = True
    rotated, failed, held = [], [], False
    for drive in ready:
        d = _repo_path(drive, repo)
        if Sig.pending:
            failed.append(drive)
            held = True
            continue
        # The current passphrase goes by pipe, so borg runs no helper while it
        # holds the new one, which has to sit in its environment.
        rrc, _, _ = _borg(["key", "change-passphrase", d], at=d, pw=cur, env={"BORG_NEW_PASSPHRASE": new_pass},
                          stop=False)
        if rrc == 0:
            say("rotated on %s" % drive)
            rotated.append(drive)
        elif rrc >= 128:
            warn("rotation on %s was interrupted (exit %d)" % (drive, rrc))
            failed.append(drive)
            Sig.pending = rrc
        else:
            warn("rotation failed on %s" % drive)
            _borg_failure_hint(rrc, repo, d, drive)
            failed.append(drive)
    new_pass = cur = None
    if failed:
        _discard(tmp)
        if held:
            warn("interrupted: the drives after that point were not rotated")
        if not rotated:
            warn("no drive was rotated, and %s was not changed%s" % (PASSPHRASE_PATH, "" if held else
                                                                      "; fix the cause above and re-run"))
        else:
            # Putting the rotated drives back makes the file true again; borg asks for both passphrases itself.
            warn("rotated: %s; rotation failed or did not run on: %s" % (" ".join(rotated), " ".join(failed)))
            warn("%s was not changed, so it still holds the old passphrase, which the rotated drives no longer accept"
                 % PASSPHRASE_PATH)
            warn("put each rotated drive back first; borg asks for the current passphrase (give the new one), then "
                 "for the new one (give the old one):")
            for drive in rotated:
                warn("  BORG_REPO=%s borg key change-passphrase" % shlex.quote(_repo_path(drive, repo)))
            warn("then run '%s pass-change %s' again" % (CMD, repo))
        sys.exit(Sig.pending or 1)
    _commit(tmp, PASSPHRASE_PATH, "every copy of %s is now on the new passphrase, but %s could not be updated and "
            "still holds the old one; replace its set_pass line for %s by hand before the next run"
            % (repo, PASSPHRASE_PATH, repo))
    Sig.defer, Sig.pending = False, 0       # the file matches the drives: nothing left to stop
    say("done; %s is on the new passphrase on %s, passphrase file updated" % (repo, _n(len(rotated), "drive")))


## ─── rename: rename a repo across drives ─────────────────────────────
def cmd_rename(args):
    if len(args) != 2 or "" in args:
        die_usage("usage: %s rename <old-repo> <new-name>" % CMD)
    old, new = args
    if old == new:
        die_usage("old and new names are the same: %s" % old)
    _validate_segment("new repo name", new, cfg=False)
    _reject_reserved_name(new)
    parse_config(passfile_warning=False)
    _require_repos_valid()
    _require_declared_repo(old, "rename")
    if new in REPOS:
        die("%s is already a configured repo; pick a different new name" % new)
    if new in ALL_DRIVES.split() or any(new in rp.drives for rp in REPOS.values()):
        die("%s is a drive label; pick a repo name that is not one" % new)
    # A configured file that is not there may be on a volume not mounted now.
    if PASSPHRASE_PATH and not os.path.exists(PASSPHRASE_PATH):
        die('PASSPHRASE_PATH names %s, which is not there, so the set_pass line for %s could not be renamed with the '
            'repo; make the file available, or set PASSPHRASE_PATH="" if no passphrase is stored, then re-run; nothing '
            'was changed' % (PASSPHRASE_PATH, old))
    _acquire_lock()
    ready = _copies_to_change(old, new)
    # Needs the directory holding the repo writable, on every drive, before the first rename.
    if ready:
        _require_writable("renaming %s to %s" % (old, new), "parent", [(d, _repo_parent(d)) for d in ready])
    # Both files are edited in memory now, after any claim and before the first
    # rename, so whatever can refuse does so with nothing changed. A set_pass
    # line left for the new name would sit beside the moved one and spoil both.
    new_cfg = _config_renamed(old, new)
    new_pass_ct, relabel = "", False
    if _pass_source_kind() != "none":
        _load_pass_names(new)
        if St.pass_names_unreadable:
            die("renaming %s moves its set_pass line, and %s could not be read (see above); nothing was changed"
                % (old, PASSPHRASE_PATH))
        if _repo_has_pass(new) or new in PASS_BAD_NAMES:
            die("%s already has a set_pass line for %s, probably left from a removed repo; delete that line, then "
                "re-run; nothing was changed" % (PASSPHRASE_PATH, new))
        if _repo_has_pass(old) or old in PASS_BAD_NAMES:
            new_pass_ct, relabel = _pass_edit_label(old, new), True
        else:
            warn("no set_pass line for %s in %s; nothing to relabel there" % (old, PASSPHRASE_PATH))
    _require_replaceable(CONFIG_FILE)
    if relabel:
        _pass_write_check()
    # Both files are written now, so no write can fail once a drive is renamed:
    # after the renames only their swaps remain.
    ctmp = _config_prepare(new_cfg)
    tmp = _pass_prepare(new_pass_ct) if relabel else None
    if ready:
        say("will rename %s -> %s on: %s" % (old, new, " ".join(ready)))
    else:
        say("no copy of %s is on a mounted drive; renaming it in %s%s only"
            % (old, CONFIG_FILE, " and the passphrase file" if relabel else ""))

    # From the first rename on, a signal waits until the files or the way back are written.
    Sig.defer = True
    renamed, failed, held = [], [], False
    for drive in ready:
        od, nd = _repo_path(drive, old), _repo_path(drive, new)
        if Sig.pending:
            failed.append(drive)
            held = True
            continue
        try:
            os.rename(od, nd)
            say("renamed on %s" % drive)
            renamed.append(drive)
        except OSError as e:
            warn("cannot move '%s' to '%s': %s" % (od, nd, e.strerror))
            warn("rename failed on %s" % drive)
            failed.append(drive)
    if failed:
        _discard(ctmp)
        _discard(tmp)
        if held:
            warn("interrupted: the drives after that point were not renamed")
        if not renamed:
            warn("no drive was renamed, and neither %s nor the passphrase file was changed%s"
                 % (CONFIG_FILE, "" if held else "; fix the cause above and re-run"))
            sys.exit(Sig.pending or 1)
        # All or nothing: the drives already renamed go back, so the config stays true.
        stuck = []
        for drive in renamed:
            od, nd = _repo_path(drive, old), _repo_path(drive, new)
            try:
                os.rename(nd, od)
            except OSError as e:
                warn("cannot move '%s' back to '%s': %s" % (nd, od, e.strerror))
                stuck.append(drive)
        if stuck:
            warn("drives still on the new name: %s" % " ".join(stuck))
            warn("config and passphrase file NOT updated; rename those back with:")
            for drive in stuck:
                warn("  mv %s %s" % (shlex.quote(_repo_path(drive, new)), shlex.quote(_repo_path(drive, old))))
        else:
            warn("renamed back on: %s; nothing was changed" % " ".join(renamed))
        sys.exit(Sig.pending or 1)
    try:
        _commit(ctmp, CONFIG_FILE, "the drives now say %s, but %s could not be updated and still says %s; change its "
                "'repo_name %s' line to 'repo_name %s' by hand%s" % (new, CONFIG_FILE, old, old, new,
                ", and the set_pass line for %s in %s likewise" % (old, PASSPHRASE_PATH) if relabel else ""))
    except SystemExit:
        _discard(tmp)
        raise
    if relabel:
        _commit(tmp, PASSPHRASE_PATH, "the drives and %s now say %s, but %s could not be updated and still says %s; "
                "rename its set_pass line by hand" % (CONFIG_FILE, new, PASSPHRASE_PATH, old))
    Sig.defer, Sig.pending = False, 0       # everything says the new name: nothing left to stop
    say("done; renamed on %s; config%s updated" % (_n(len(renamed), "drive"), " and passphrase file" if relabel else ""))


## ─── edit: edit and validate the config ─────────────────────────────
def _pick_editor():
    for var in ("VISUAL", "EDITOR"):
        raw = os.environ.get(var, "").strip()
        if not raw:
            continue
        try:
            argv = shlex.split(raw)
        except ValueError as e:
            die("%s cannot be split (%s); fix it or set EDITOR=nano" % (var, e))
        if not argv:
            continue
        if not shutil.which(argv[0]):
            die("%s names '%s', which is not on PATH; fix %s or install it" % (var, argv[0], var))
        return argv
    for cand in ("sensible-editor", "nano", "vi"):
        if shutil.which(cand):
            return [cand]
    die("no editor found (tried VISUAL, EDITOR, sensible-editor, nano, vi); set EDITOR, then re-run")


def _starter_config():
    return (
        "# borgdrive config (%s)\n"
        "# Uncomment and adjust any setting below; omitted lines keep the built-in default.\n"
        "#\n"
        "# MOUNT_BASE=\"%s\"\n"
        "# ALL_DRIVES=\"%s\"\n"
        "# RESTORE_PATH=\"$HOME/Downloads\"\n"
        "# PASSPHRASE_PATH=\"$HOME/.borg-pass\"\n"
        "# REPO_SUBDIR=\"\"\n"
        "# SRC_HOME=\"\"\n"
        "#\n"
        "# Example repo block (or run: %s init docs ~/Documents ~/Notes):\n"
        "# repo_name docs\n"
        "# backup_data ~/Documents ~/Notes\n"
        "# backup_drives all\n"
        "# keep daily=7 weekly=4 monthly=-1 yearly=-1\n"
        "# exclude '**/cache/**' '**/node_modules/**'\n"
        "# compression auto,zstd,10\n"
    ) % (CONFIG_FILE, MOUNT_BASE, ALL_DRIVES, CMD)


# Hidden child used by `edit` so validation runs the exact real parser without
# mutating the parent process's globals or os.environ.
def _validate_config(args):
    if len(args) != 1:
        die_usage("_validate-config needs <file>")
    # Skip os.path.isdir(MOUNT_BASE) during syntax validation: udisks creates
    # /media/<you> only on the first mount, so a fresh install must still save.
    parse_config(passfile_warning=False, cfg_path=args[0], check_mount_base=False)
    if REPOS:
        _require_repos_valid()
    sys.exit(0)


def _validate_draft(draft_path):
    r = _run(_self_cmd("_validate-config", draft_path),
             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="surrogateescape")
    msg = (r.stderr or "").replace(draft_path, CONFIG_FILE)
    return r.returncode, msg


def _read_raw(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        die("cannot read %s: %s" % (path, e.strerror))


def _ask_choice(prompt, choices):
    while True:
        ans = _ask(prompt).lower()
        for key, aliases in choices:
            if ans in aliases:
                return key


# Open a temp copy of ~/.borg-config in $EDITOR, validate on save via a child
# running the real parser, and commit atomically under the lock. The lock is
# not held while the editor is open (so cron isn't blocked); concurrent changes
# are caught before commit and the draft is kept so neither edit is lost.
def cmd_edit(args):
    if args:
        die_usage("usage: %s edit" % CMD)
    if not _tty(0):
        die("edit needs a terminal; run it from a terminal")
    cfg = CONFIG_FILE
    if os.path.islink(cfg) and not os.path.exists(cfg):
        die("%s is a symlink to %s, which is not there; mount or restore it, then re-run" % (cfg, os.readlink(cfg)))
    existed = os.path.exists(cfg)
    if existed:
        require_private(cfg)
        before = _read_raw(cfg)
        initial = before
    else:
        before = None
        initial = _starter_config().encode("utf-8", "surrogateescape")
    _require_replaceable(cfg)
    editor = _pick_editor()

    target = os.path.realpath(cfg)
    try:
        fd, edit_tmp = tempfile.mkstemp(prefix=os.path.basename(target) + ".edit.", dir=os.path.dirname(target))
    except OSError as e:
        die("could not create a temp file beside %s: %s" % (cfg, e.strerror))
    keep_tmp = False
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(initial)
        os.chmod(edit_tmp, 0o600)
        while True:
            # Ctrl-C is caught with a do-nothing Python handler, not SIG_IGN,
            # so Ctrl-C still works inside the editor without killing edit.
            prev_int = signal.signal(signal.SIGINT, lambda *_: None)
            Sig.child = True
            try:
                er = subprocess.run(editor + [edit_tmp])
            except OSError as e:
                die("could not start editor '%s': %s" % (editor[0], e.strerror))
            finally:
                Sig.child = False
                signal.signal(signal.SIGINT, prev_int)
            if Sig.pending:
                warn(_STOPPED)
                sys.exit(Sig.pending)
            if er.returncode != 0:
                warn("editor exited %d; nothing was changed" % er.returncode)
                sys.exit(1)
            if not os.path.isfile(edit_tmp):
                die("the edit draft was removed; nothing was changed")
            try:
                os.chmod(edit_tmp, 0o600)   # atomic editor saves can widen mode under umask
            except OSError:
                pass
            after = _read_raw(edit_tmp)
            if after == initial:
                say("no changes; nothing written")
                return
            vrc, vmsg = _validate_draft(edit_tmp)
            if vrc != 0:
                if vmsg.strip():
                    warn(vmsg.rstrip("\n"))
                choice = _ask_choice("not saved; [e]dit again or [d]iscard? [e/d] ",
                                     (("e", ("e", "edit")), ("d", ("d", "discard"))))
                if choice == "e":
                    continue
                warn("discarded; %s was not changed" % cfg)
                sys.exit(1)
            if vmsg.strip():
                warn(vmsg.rstrip("\n"))
                choice = _ask_choice("config is valid, with the warnings above; [s]ave, [e]dit again, or [d]iscard? [s/e/d] ",
                                     (("s", ("s", "save")), ("e", ("e", "edit")), ("d", ("d", "discard"))))
                if choice == "e":
                    continue
                if choice == "d":
                    warn("discarded; %s was not changed" % cfg)
                    sys.exit(1)
            break

        # Once the user has a validated draft, preserve it if locking or saving fails.
        keep_tmp = True
        if not _try_acquire_lock():
            warn("another backup operation is in progress; %s was not modified" % cfg)
            warn("your edited draft was kept at %s (chmod 600)" % edit_tmp)
            sys.exit(1)
        now_exists = os.path.exists(cfg)
        now_bytes = _read_raw(cfg) if now_exists else None
        if now_exists != existed or now_bytes != before:
            warn("%s changed while the editor was open; nothing was overwritten" % cfg)
            warn("your edited draft was kept at %s (chmod 600)" % edit_tmp)
            sys.exit(1)
        _write_config(after.decode("utf-8", "surrogateescape"))
        keep_tmp = False
        _release_lock()
        say("saved %s" % cfg)
    finally:
        _release_lock()
        if not keep_tmp:
            _discard(edit_tmp)


## ─── history and offline status ──────────────────────────────────────
FRESH_SECS = 86400            # a drive verified within 24h reads as up to date
OVERDUE_SECS = 14 * 86400     # 14 days without a verified copy flags a repo/drive overdue


def _history_path():
    return _xdg_dir("XDG_STATE_HOME", ".local/state") + "/borgdrive/history.jsonl"


def _record_history(entry):
    """Append one compact run record to history.jsonl. Best-effort: never fails a verified backup."""
    path = _history_path()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            data = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8", "surrogateescape")
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    except OSError as e:
        warn("could not record run history at %s: %s" % (path, e.strerror))


def _read_history():
    """Read history.jsonl, skipping any blank or corrupt lines."""
    path = _history_path()
    if not os.path.exists(path):
        return []
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and isinstance(rec.get("ts"), (int, float)):
                    rows.append(rec)
    except OSError:
        return []
    return rows


def _fmt_age(secs):
    if secs is None:
        return "never"
    secs = max(0, int(secs))
    if secs < 60:
        return "just now"
    if secs < 3600:
        return "%dm ago" % (secs // 60)
    if secs < 86400:
        return "%dh ago" % (secs // 3600)
    return "%dd ago" % (secs // 86400)


def _fmt_age_short(secs):
    if secs is None:
        return "—"
    secs = max(0, int(secs))
    if secs < 3600:
        return "0d"
    if secs < 86400:
        return "%dh" % (secs // 3600)
    return "%dd" % (secs // 86400)


# Compute offline freshness from history.jsonl + /proc/self/mountinfo.
# Unplugged freshness is ALWAYS the stalest active repo's newest verified copy,
# so a forgotten repo can never hide behind a recently backed-up one.
def _compute_freshness(rows, now=None):
    now = int(time.time()) if now is None else int(now)
    pair_ts = {}         # (repo, drive) -> newest verified unix ts
    last_run = rows[-1] if rows else None

    for rec in rows:
        ts = int(rec["ts"])
        repos = rec.get("repos")
        if not isinstance(repos, dict):
            continue
        for rname, rrec in repos.items():
            if not isinstance(rrec, dict):
                continue
            drives = rrec.get("drives")
            if not isinstance(drives, dict):
                continue
            for dname, drec in drives.items():
                if isinstance(drec, dict) and drec.get("verified"):
                    prev = pair_ts.get((rname, dname))
                    if prev is None or ts > prev:
                        pair_ts[(rname, dname)] = ts

    active_repos = [r for r in REPOS if _archives(r) and REPOS[r].src]
    repo_info = {}
    for r in REPOS:
        rp = REPOS[r]
        if not _archives(r):
            repo_info[r] = {"state": "off", "newest": None, "drives": {}}
            continue
        if not rp.src:
            repo_info[r] = {"state": "awaiting", "newest": None, "drives": {}}
            continue
        dmap = {d: pair_ts.get((r, d)) for d in (rp.drives or [])}
        verified_ts = [t for t in dmap.values() if t is not None]
        newest = max(verified_ts) if verified_ts else None
        repo_info[r] = {"state": "active", "newest": newest, "drives": dmap}

    # Stalest active repo: None (never verified) is strictly staler than any timestamp.
    stalest_repo, stalest_ts = None, None
    for r in active_repos:
        ts = repo_info[r]["newest"]
        if stalest_repo is None:
            stalest_repo, stalest_ts = r, ts
        elif ts is None and stalest_ts is not None:
            stalest_repo, stalest_ts = r, None
        elif ts is not None and stalest_ts is not None and ts < stalest_ts:
            stalest_repo, stalest_ts = r, ts

    mounted_targets = {row[0] for row in _mountinfo()}
    all_drives = _configured_drives()
    drive_info = {}
    for d in all_drives:
        assigned = [r for r in active_repos if d in (REPOS[r].drives or [])]
        ts_list = [pair_ts.get((r, d)) for r in assigned]
        if not assigned:
            oldest_ts = newest_ts = None
            fresh = True
        else:
            newest_vals = [t for t in ts_list if t is not None]
            newest_ts = max(newest_vals) if newest_vals else None
            oldest_ts = None if any(t is None for t in ts_list) else min(ts_list)
            fresh = oldest_ts is not None and (now - oldest_ts) < FRESH_SECS
        try:
            is_mnt = os.path.realpath(MOUNT_BASE + "/" + d) in mounted_targets
        except OSError:
            is_mnt = False
        drive_info[d] = {
            "mounted": is_mnt,
            "assigned": assigned,
            "oldest": oldest_ts,
            "newest": newest_ts,
            "fresh": fresh,
            "overdue": bool(assigned) and (oldest_ts is None or (now - oldest_ts) >= OVERDUE_SECS),
        }

    return {
        "now": now,
        "active_repos": active_repos,
        "repos": repo_info,
        "stalest_repo": stalest_repo,
        "stalest_ts": stalest_ts,
        "drives": drive_info,
        "last_run": last_run,
    }


def _status_one_line(info):
    now, lr = info["now"], info["last_run"]
    if _lock_held_elsewhere():
        return "running"
    if lr and lr.get("has_real_error"):
        return "error"
    mounted = [d for d, di in info["drives"].items() if di["mounted"] and di["assigned"]]
    need_bak = [d for d in mounted if not info["drives"][d]["fresh"]]
    if mounted:
        return "needs backup (%s)" % _csv(need_bak) if need_bak else "ok (%s)" % _csv(mounted)
    if not info["active_repos"]:
        return "no active repos"
    ts = info["stalest_ts"]
    if ts is None:
        return "never (%s)" % info["stalest_repo"]
    age = now - ts
    if age >= OVERDUE_SECS:
        return "overdue %s (%s)" % (_fmt_age_short(age), info["stalest_repo"])
    return "ok %s" % _fmt_age_short(age)


def cmd_status(args):
    one_line = False
    if args == ["--line"]:
        one_line = True
    elif args:
        die_usage("usage: %s status [--line]" % CMD)
    parse_config(passfile_warning=False, check_mount_base=False)
    if REPOS:
        _require_repos_valid()
    rows = _read_history()
    info = _compute_freshness(rows)
    if one_line:
        say(_status_one_line(info))
        return
    now = info["now"]

    say("%s  (offline status)" % _identity())
    if _lock_held_elsewhere():
        say(_c("33", "backup currently in progress"))
    if not REPOS:
        say("no repos configured in %s" % CONFIG_FILE)
        return

    say("")
    say("repos")
    rw = max(len(r) for r in REPOS)
    for r in REPOS:
        ri = info["repos"][r]
        if ri["state"] == "off":
            say("  %-*s  %s" % (rw, r, _c("2", "off")))
            continue
        if ri["state"] == "awaiting":
            say("  %-*s  %s" % (rw, r, _c("2", "awaiting data")))
            continue
        ts = ri["newest"]
        if ts is None:
            say("  %-*s  %s" % (rw, r, _c("33", "never backed up")))
            continue
        age_secs = now - ts
        verified_drives = [d for d, t in ri["drives"].items() if t is not None]
        label = "verified %s (%s)" % (_fmt_age(age_secs), _csv(verified_drives))
        if age_secs >= OVERDUE_SECS:
            say("  %-*s  %s" % (rw, r, _c("33", label + "  [overdue]")))
        else:
            say("  %-*s  %s" % (rw, r, _c("32", label)))

    drives = info["drives"]
    if drives:
        say("")
        say("drives")
        dw = max(len(d) for d in drives)
        for d, di in drives.items():
            mstate = _c("32", "mounted  ") if di["mounted"] else _c("2", "unmounted")
            if not di["assigned"]:
                note = _c("2", "no active repos")
            elif di["oldest"] is None:
                if di["newest"] is not None:
                    note = _c("33", "partial (last %s; missing repo copy)" % _fmt_age(now - di["newest"]))
                else:
                    note = _c("33", "never backed up" + ("  - plug in next" if not di["mounted"] else "  - ready"))
            else:
                age = now - di["oldest"]
                if di["mounted"] and di["fresh"]:
                    note = _c("32", "verified %s  (up to date)" % _fmt_age(age))
                elif di["mounted"]:
                    note = _c("33", "verified %s  (ready to back up)" % _fmt_age(age))
                elif di["overdue"]:
                    note = _c("33", "verified %s  - plug in next" % _fmt_age(age))
                else:
                    note = "verified %s" % _fmt_age(age)
            say("  %-*s  %s  %s" % (dw, d, mstate, note))

    lr = info["last_run"]
    say("")
    if lr is None:
        say("last run: none recorded yet")
    else:
        when = time.strftime("%a %d %b, %H:%M", time.localtime(int(lr["ts"])))
        verdict = "error" if lr.get("has_real_error") else ("clean" if lr.get("rc") == 0 else "partial (unmounted)")
        say("last run: %s (%s, +%s in %s)" % (when, verdict, _fmt_size(int(lr.get("added", 0))),
                                              _fmt_duration(int(lr.get("dur", 0)))))
        for issue in lr.get("issues") or []:
            say("  " + issue)


## ─── eject: safely unmount and power off configured backup drives ────
def _eject_drive(drive):
    """Unmount and power off one configured backup drive under MOUNT_BASE."""
    mount = MOUNT_BASE + "/" + drive
    try:
        real = os.path.realpath(mount)
    except OSError:
        warn(_not_mounted(drive))
        return False
    rows = _mountinfo()
    hits = [r for r in rows if r[0] == real]
    if not hits:
        warn(_not_mounted(drive))
        return False
    top = hits[-1]
    source = top[3]
    mroot = top[4] if len(top) >= 5 else "/"
    if real == "/":
        warn("%s is not a standalone drive mountpoint; refusing to eject" % mount)
        return False
    if not source.startswith("/dev/"):
        warn("%s is mounted from %s, not a /dev/ block device; refusing to eject" % (drive, source or "unknown"))
        return False
    others = [r[0] for r in rows if r[3] == source and r[0] != real]
    if others:
        warn("%s (%s) is also mounted at %s; unmount those first" % (drive, source, _csv(others)))
        return False
    if len(hits) > 1:
        warn("%s has multiple mounts stacked on %s; refusing to eject" % (drive, mount))
        return False
    if top[1] == "btrfs":
        raw_sv = next((o[7:] for o in top[2].split(",") if o.startswith("subvol=")), None)
        sv = ("/" + raw_sv.lstrip("/")) if raw_sv else None
        is_bind = mroot != "/" and mroot != sv
    else:
        is_bind = mroot != "/"
    if is_bind:
        warn("%s is a bind mount (%s); refusing to eject" % (drive, mroot))
        return False
    if not shutil.which("udisksctl"):
        warn("udisksctl not found; install udisks2, or unmount %s by hand:  sudo umount %s"
             % (drive, shlex.quote(mount)))
        return False
    os.sync()
    r_um = _run(["udisksctl", "unmount", "-b", source], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, errors="replace")
    if r_um.returncode != 0:
        reason = _last_line(r_um.stderr) or _last_line(r_um.stdout) or ("udisksctl exited %d" % r_um.returncode)
        warn("could not unmount %s (%s): %s" % (drive, source, reason))
        return False
    r_po = _run(["udisksctl", "power-off", "-b", source], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, errors="replace")
    if r_po.returncode != 0:
        reason = _last_line(r_po.stderr) or _last_line(r_po.stdout) or ("udisksctl exited %d" % r_po.returncode)
        say("unmounted %s (power-off skipped: %s)" % (drive, reason))
        return True
    say("ejected %s (%s)" % (drive, source))
    return True


def _post_run_eject(repo_records):
    """Eject configured mounted backup drives that verified, while holding the lock."""
    configured = _configured_drives()
    mounted = [d for d in configured if _mounted(d)]
    if not mounted:
        return
    # Automatic --eject skips any mounted drive that had a failed/unverified
    # write this run so the user can inspect it first.
    bad_drives = {
        d for rec in repo_records.values() for d, drec in rec.get("drives", {}).items()
        if drec.get("status") not in ("ok", "partial", "unmounted")
    }
    good_drives = {
        d for rec in repo_records.values() for d, drec in rec.get("drives", {}).items()
        if drec.get("verified")
    }
    targets = [d for d in mounted if d in good_drives and d not in bad_drives]
    skipped = [d for d in mounted if d in bad_drives]
    if skipped:
        warn("not auto-ejecting %s because a backup failed there (run '%s eject %s' to eject anyway)"
             % (_csv(skipped), CMD, " ".join(skipped)))
    if not targets:
        return
    took_lock = False
    if St.lock_fd is None:
        if not _try_acquire_lock():
            warn("another %s run started meanwhile; skipping eject" % CMD)
            return
        took_lock = True
    try:
        for d in targets:
            _eject_drive(d)
    finally:
        if took_lock:
            _release_lock()


def cmd_eject(args):
    if any(a.startswith("-") for a in args) or "" in args:
        die_usage("usage: %s eject [drive...]" % CMD)
    parse_config(passfile_warning=False)
    configured = _configured_drives()
    if args:
        targets = []
        for d in args:
            _validate_segment("drive", d, cfg=False)
            if d not in configured:
                die("'%s' is not a configured backup drive (configured: %s)" % (d, _csv(configured) or "none"))
            if d not in targets:
                targets.append(d)
    else:
        targets = [d for d in configured if _mounted(d)]
        if not targets:
            say("no configured backup drives mounted under %s" % MOUNT_BASE)
            return
    _acquire_lock()
    rc = 0
    try:
        for d in targets:
            if not _eject_drive(d):
                rc = 1
    finally:
        _release_lock()
    sys.exit(rc)


## ─── help and dispatch ───────────────────────────────────────────────
# The version is line 2 of this file, so the name, the header and `version` agree.
def _identity():
    line = ""
    try:
        with open(SELF, encoding="utf-8", errors="replace") as f:
            f.readline()
            line = f.readline().rstrip("\n")
    except OSError:
        pass
    line = line.removeprefix("#").removeprefix(" ")
    return line or "borgdrive, version unknown (could not read line 2 of %s)" % SELF


def cmd_version(args):
    if args:
        die_usage("usage: %s version" % CMD)
    say(_identity())


def usage():
    cfg = "~" + CONFIG_FILE[len(HOME):] if CONFIG_FILE.startswith(HOME + "/") else CONFIG_FILE
    text = """\
{c}: encrypted, versioned borg backups to USB drives.
Each repo is written to every one of its drives, so any single drive on its
own can restore it. What to back up, and to which drives, is set in the
config file, {cfg}.

commands
  {c} [--eject]            back up every repo (optionally eject drives)
  {c} <repo> [--eject]     back up that one repo
  {c} init [...]           set up a repo, or create configured ones
  {c} extract <repo> [...] restore folders from a repo (or --all)
  {c} list [repo [drive]]  show the archives the copies hold
  {c} check [repo [drive]] verify copies against their hashes
  {c} claim <drive>        take ownership of a drive's repo directories
  {c} pass-change <repo>   change a repo's passphrase everywhere
  {c} rename <old> <new>   rename a repo everywhere
  {c} edit                 open the config in your editor and check it
  {c} status [--line]      offline repo and drive backup freshness
  {c} eject [drive...]     unmount and power off mounted backup drives
  {c} version              name and version of this tool    (--version)
  {c} help                 print this text                  (--help, -h)

init, rename and edit are the only commands that write to the config file.
    {c} init <repo> <path>...  write the repo's block, store a passphrase,
                                then create it on each of its drives
    {c} init <repo>            create an already-configured repo, or a new
                                one with no folders yet, after asking
    {c} init                   the same, for every configured repo
    --drives <label>...         which drives a new repo lives on, default
                                every drive in ALL_DRIVES; every word after
                                it is read as a drive label, so put it last
    Creating a repo needs all of its drives mounted and writable, so every
    copy starts together; completing an existing repo does not.

extract puts a repo's folders under RESTORE_PATH, or back where they
came from with -i. Everything after the repo comes in any order. With --all
(and no repo named) it restores every configured repo that has a mounted
drive and a passphrase, whole, each into RESTORE_PATH/<repo> (or in place
with -i), and asks first; --all always uses the newest archive.
    --all                  restore every configured repo (newest archive)
    -N                     which archive: -1 newest, -2 the one before it,
                           default -1
    <drive>                which copy to read; needed for -2 and lower,
                           since each drive counts back separately
    <archive>              an archive name from list, instead of -N
    --path <path>          restore only that path, a folder or a file,
                           under RESTORE_PATH even for a folder with a
                           restore_to line; repeat for more
    -i, --in-place         put folders back where they came from
    -y, --yes              overwrite without asking first
    <repo-path>            a repo directory, written with a / in it, instead
                           of a repo name (/media/you/d1/docs, say): no config
                           needed, asks for its passphrase, files land here, so
                           run it from an empty folder outside the repo

claim is for a drive whose files belong to another user, which borg cannot
write to. It takes the drive's mountpoint and its repo directories, never
the whole drive, and shows what it will take before asking. It needs a
terminal, so it never runs under cron.

list on its own shows every copy of every repo, one line each: how many
archives it holds, and the newest. With a repo and no drive it reads the
first mounted copy, and says which. With a drive it hands borg everything
after the drive, so --last 20, --sort-by, --json and the rest work exactly
as borg documents them.

edit opens a copy of {cfg} in $VISUAL or $EDITOR, checks every setting and
repo block on save, and refuses to write a broken config; nothing changes
if you discard or if the file was modified meanwhile.

status reads only ~/.local/state/borgdrive/history.jsonl and the kernel
mount table (never borg or gpg) to show how fresh each repo and drive is;
--line prints a single compact line for prompts, bars or scripts (for
example as an XFCE genmon command: {c} status --line).

eject unmounts and powers off configured backup drives under MOUNT_BASE
with udisksctl while holding the lock; --eject does the same after an
archive run, skipping any drive that failed.

examples
    {c} init docs ~/Documents ~/Notes
        set up a repo named docs holding those two folders
    {c}
        back up every repo now
    {c} list docs d1
        what the docs copy on d1 holds
    {c} extract docs -2 d1 --path Notes
        restore just Notes into RESTORE_PATH, taking the archive one
        back from newest on d1; count on the same drive you listed
    {c} extract docs -i
        put every folder of docs back where it came from
    {c} claim d2
        take ownership of d2's repo directories after a permission error

config, {cfg}
    Per repo: repo_name, backup_data, backup_drives, keep, exclude,
    include_only, include_only_in, restore_to, compression, archive.
    Above the blocks, one per line as NAME="value":
      MOUNT_BASE       the folder your drives mount under (default
                       /media/<you>); a drive's label is its folder name
                       there, so d1 is MOUNT_BASE/d1
      ALL_DRIVES       the labels 'backup_drives all' and a new repo mean
                       (default "d1 d2 d3 d4")
      RESTORE_PATH     where extract puts files (default ~/Downloads)
      PASSPHRASE_PATH  the passphrase file, written by init: one line
                       set_pass <repo> '<passphrase>' per repo; with none
                       set, every run asks for each passphrase once
      REPO_SUBDIR      optional subfolder on each drive holding the repos
      SRC_HOME         foreign home prefix (say /home/alice) remapped to
                       your $HOME during an in-place restore (-i)
    To remove a repo, delete its block; its archives and its set_pass
    line stay. See README.md for setup, bare-metal recovery and cron use.
"""
    return text.replace("{c}", CMD).replace("{cfg}", cfg)


DISPATCH = {
    "init": cmd_init, "extract": cmd_extract, "list": cmd_list, "check": cmd_check, "claim": cmd_claim,
    "pass-change": cmd_pass_change, "rename": cmd_rename, "edit": cmd_edit, "status": cmd_status,
    "eject": cmd_eject, "version": cmd_version,
}


# Hidden self-test: every subcommand has a handler and a line in the help's commands block.
def _selfcheck():
    rc = 0
    help_text = usage()
    for w in SUBCOMMANDS:
        if not callable(DISPATCH.get(w)):
            warn("no handler for subcommand '%s'" % w)
            rc = 1
        if not re.search(r"(?m)^  %s %s\b" % (re.escape(CMD), re.escape(w)), help_text):
            warn("subcommand '%s' missing from the help banner's commands block" % w)
            rc = 1
    if set(DISPATCH) != set(SUBCOMMANDS):
        warn("the dispatch table and SUBCOMMANDS disagree")
        rc = 1
    if rc == 0:
        say("selfcheck ok (%d subcommands)" % len(SUBCOMMANDS))
    return rc


def main(argv):
    first = argv[0] if argv else None
    if first in HIDDEN:
        # Run inside borg and gone in a moment: a signal ends them where they
        # stand, and what borg was given to key a repo with is borg's alone.
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_DFL)
        Sig.hidden = True
        for v in ("BORG_NEW_PASSPHRASE", "BORG_PASSPHRASE", "BORG_PASSCOMMAND", "BORG_PASSPHRASE_FD"):
            os.environ.pop(v, None)
        if first == "_emit-pass":
            _emit_pass(argv[1:])
        if first == "_pass-names":
            _pass_names(argv[1:])
        if first == "_validate-config":
            _validate_config(argv[1:])
        sys.exit(_selfcheck())
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, _on_signal)
    try:
        locale.setlocale(locale.LC_TIME, "")
    except locale.Error:
        pass
    if _FD_UNREAD:
        warn("BORG_PASSPHRASE_FD is set but cannot be read as an open descriptor; ignored")
    if not argv:
        cmd_archive([])     # bare invocation backs up everything, no questions
    if first in ("-h", "--help", "help"):
        _out(sys.stdout, usage())
        sys.exit(0)
    if first in ("version", "--version"):
        cmd_version(argv[1:])
        sys.exit(0)
    if first in DISPATCH:
        if argv[1:2] in (["-h"], ["--help"]):      # '<command> --help' asks for the help
            _out(sys.stdout, usage())
            sys.exit(0)
        DISPATCH[first](argv[1:])
        sys.exit(0)
    if first == "":         # an unset "$REPO" in a cron line is a mistake, not a full run
        die_usage("empty repo name; run '%s' with no arguments to back up every repo, or name a repo" % CMD)
    if first == "--eject":
        cmd_archive(argv)
        sys.exit(0)
    if first.startswith("-"):
        die_usage("unknown option: %s (try: %s --help)" % (first, CMD))
    cmd_archive(argv)


if __name__ == "__main__":
    main(sys.argv[1:])
