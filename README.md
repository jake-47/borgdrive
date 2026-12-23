# borgdrive

Encrypted, versioned local backups across one or more USB drives on Linux—in one command, with zero cloud accounts, background daemons, or lock-in.

`borgdrive` is built for Linux users who want reliable encrypted USB backups without learning backup plumbing or writing shell scripts. Plug in a USB drive, run `borgdrive --eject`, and unplug it once powered off. Each configured repository is mirrored independently to every drive assigned to it using standard [BorgBackup](https://www.borgbackup.org/) 1.4 repositories, so any single drive can restore your files on its own—with `borgdrive` or directly with raw `borg`.

borgdrive was built with AI assistance: early iterations ran on Anthropic Claude (Claude Opus and occasional Claude Fable passes) before development moved off Claude over degraded, regression-prone output and unannounced capability throttling, with the full behavioral audit, test suites, and v0.1.0 release hardening completed on Google Gemini (first Gemini Neon, then Gemini 4 Carbon at high thinking effort). Every repository it creates is an unmodified BorgBackup 1.4 repository readable directly with raw borg without borgdrive installed, and releases are gated under python3 -I -B -W error against a zero-root unit suite and a real-Borg root integration suite. It is distributed under the AGPLv3 without warranty; verify a restore with borgdrive extract before relying on it for real data.

## Why `borgdrive`? (`borgdrive` vs. `borgmatic` and raw `borg`)

Raw `borg` operates on one repository at a time and knows nothing about rotating physical USB drives, mount tables, or drive power-off. `borgmatic` is an excellent declarative YAML wrapper for always-on SSH backup servers and database dumps, where repositories are treated as URLs rather than removable hardware.

| Capability | `borgdrive` | `borgmatic` |
| :--- | :--- | :--- |
| **Target workflow** | Rotating 1–4 physical USB drives on a Linux desktop/laptop | Always-on SSH servers, NAS targets, and database hooks |
| **One-command multi-drive setup** | `borgdrive init docs ~/Documents` writes config, stores passphrase, and creates independent repos across drives | Manual YAML authoring + manual external credential encryption + `repo-create` |
| **Unplugged drives in a drawer** | Skips unmounted drives automatically and backs up to whichever drives are plugged in | Fails unless custom `findmnt \|\| exit 75` shell hooks are wired per mount |
| **Passphrase rotation & repo rename** | `pass-change` and `rename` update every drive, `~/.borg-config`, and your GPG/plaintext passphrase file atomically | External passphrase files must be decrypted, edited, and re-encrypted by hand |
| **Multi-drive restore** | `extract <repo>` picks the mounted drive with the newest snapshot (with failover) and restores into `~/Downloads` or `-i` in place | Requires specifying `--repository` when multiple repos exist |
| **Offline drive freshness (`status --line`)** | Instant offline status from local run history + `/proc/self/mountinfo` (zero USB or `gpg-agent` wakeups) | Requires mounting media and unlocking repos to query archive state |
| **Safe USB eject & UID recovery** | Built-in `udisksctl` `--eject` (refusing bind/shared mounts under lock) and `claim` for post-reinstall UID mismatches | Custom shell hooks / manual `chown` |
| **Runtime footprint** | Single executable Python 3.11+ stdlib file (`#!/usr/bin/python3 -I`, zero PyPI packages) | Multi-package Python + YAML/JSON-Schema dependency stack |

**When to choose `borgmatic` instead:** Use `borgmatic` if you back up primarily over `ssh://` to remote servers (BorgBase, rsync.net, or a headless NAS) or need built-in PostgreSQL/MariaDB/SQLite dump hooks. Because both tools use standard Borg 1.4 repositories, there is zero format lock-in either way.

## Requirements & Install

- **OS:** Linux (`/proc/self/mountinfo`)
- **Python:** 3.11 or newer (standard library only)
- **BorgBackup:** `1.4.x` (below `2.0`)
- **Optional:** `gpg` (for GPG-encrypted passphrase files), `udisks2` (`udisksctl`, for `eject` / `--eject`), `sudo` (used only by interactive `claim`)

Install `borgbackup` from your package manager and symlink `borgdrive.py` onto your `PATH` (under `borgdrive` or a short alias like `bbu`—help and diagnostics automatically reflect the command name you invoke):

```bash
sudo apt install borgbackup
git clone 'https://github.com/jake-47/borgdrive.git'
mkdir -p ~/.local/bin
chmod +x borgdrive/borgdrive.py
ln -s "$PWD/borgdrive/borgdrive.py" ~/.local/bin/borgdrive
```

*(Debian 12 / Devuan 5 and Ubuntu 24.04 ship Borg 1.2.x in default `apt`: on Debian 12 / Devuan 5 install from `bookworm-backports` / `daedalus-backports` via `sudo apt -t bookworm-backports install borgbackup`, or place Borg's official [1.4.x standalone binary](https://github.com/borgbackup/borg/releases) at `/usr/local/bin/borg`.)*

Verify the install:

```bash
borgdrive --version
borgdrive _selfcheck
```

## 5-Step Quickstart (Runnable End-to-End)

### 1. Configure your drive labels and passphrase file
Plug in your USB drive(s) and check the folder name(s) they mount under (typically `/media/$USER/<label>`). You can give drives short filesystem labels (`d1`, `d2`) or use their existing mount folder names or UUIDs (`Samsung_T7`, `4A2F-9C10`).

Open the validated config editor:

```bash
borgdrive edit
```

Uncomment and set `ALL_DRIVES` and `PASSPHRASE_PATH` at the top of `~/.borg-config` (keep `MOUNT_BASE` commented unless your system mounts USB drives outside `/media/$USER`):

```sh
# MOUNT_BASE="/media/alice"      # default: /media/$USER
ALL_DRIVES="d1 d2"
PASSPHRASE_PATH="$HOME/.borg-pass"
```

*(To use a GPG-encrypted passphrase file instead of plaintext, create an empty encrypted file to your GPG key first: `printf '' | gpg --encrypt -r <your-key-id> -o ~/.borg-pass.gpg && chmod 600 ~/.borg-pass.gpg`, and point `PASSPHRASE_PATH` at `~/.borg-pass.gpg`. `borgdrive` detects GPG vs. plaintext from the file's bytes, regardless of filename.)*

### 2. Initialize your first repository
With your configured drives (`d1`, `d2`) mounted, create a repository backing up one or more folders:

```bash
borgdrive init docs ~/Documents ~/Notes
```

`init` prompts twice for `docs`'s passphrase, stores it in `PASSPHRASE_PATH` (`chmod 600`), appends the `repo_name docs` block to `~/.borg-config`, and initializes independent encrypted Borg repositories (with 50 MiB segments) on each drive.

### 3. Run a backup and power off the USB drive
Run `borgdrive` (or `borgdrive --eject` to unmount and power off drives whose backups verified):

```bash
borgdrive --eject
```

Every new archive is verified with `borg check --archives-only` by exact archive name *before* any `keep` pruning runs, followed by `borg compact` and a per-drive vertical summary.

### 4. Check offline backup freshness (drives unplugged)
Even with all USB drives sitting in a drawer, check freshness without touching `borg` or `gpg-agent`:

```bash
borgdrive status
borgdrive status --line
```

`borgdrive status --line` prints a single compact state (`ok 0d`, `needs backup (d1)`, `overdue 16d (docs)`, `running`, or `error`) suitable for desktop panels (such as XFCE `genmon`) or shell prompts.

### 5. Verify by restoring a folder
Plug any single drive back in and test extracting a folder into `RESTORE_PATH` (default `~/Downloads`):

```bash
borgdrive extract docs --path Notes
ls -la ~/Downloads/Notes
```

## What to Back Up

Focus on irreplaceable user state rather than OS packages or regenerable caches:

- **Personal & work trees:** `~/Documents`, notes, ledgers, writing, photos, code repositories, and local project directories.
- **Application configs:** Keep important application configs inside `~/Documents/` (or include specific `~/.config/<app>` directories) and exclude noisy browser/build caches (`exclude '**/cache/**' '**/node_modules/**'`).
- **Keys & credentials:** `~/.ssh`, `~/.gnupg`, password manager databases, and `~/.borg-config`.
- **Single-drive `borg key export` warning:** When you mirror across 2+ USB drives, each drive holds an independent `repokey` repository, so metadata corruption on one USB stick never threatens the others. If you use **only one** USB drive (`ALL_DRIVES="d1"`), export a copy of the Borg repo key off-drive right after `init`:
  ```bash
  borg key export /media/"$USER"/d1/docs ~/borg-docs-key.txt
  chmod 600 ~/borg-docs-key.txt
  ```
  Store `borg-docs-key.txt` somewhere independent of that USB stick (printed paper or a separate password manager); without the repo key, a damaged `config` file on a single drive makes its encrypted segments permanently unreadable even when you know the passphrase.

## Everyday Commands

```text
borgdrive [--eject]              back up every active repo (optionally eject drives)
borgdrive <repo> [--eject]       back up one named repo
borgdrive init [...]             create a new repo across drives, or finish missing copies
borgdrive extract <repo> [...]   restore into RESTORE_PATH (or -i in place)
borgdrive extract --all [-i]     restore every configured repo (newest archive)
borgdrive list [repo [drive]]    summarize all copies, or pass flags straight to borg list
borgdrive check [repo [drive]]   deep-verify repository and archive hashes
borgdrive claim <drive>          take ownership of a drive's repo dirs (the only sudo path)
borgdrive pass-change <repo>     rotate a repo's passphrase across all drives + passfile
borgdrive rename <old> <new>     rename a repo across all drives, config, and passfile
borgdrive edit                   edit ~/.borg-config in $VISUAL/$EDITOR with syntax validation
borgdrive status [--line]        offline repo and drive backup freshness
borgdrive eject [drive...]       safely sync, unmount, and power off configured drives
borgdrive version | help         print version or full command reference
```

### Passphrase Modes
1. **GPG-encrypted file (`PASSPHRASE_PATH="$HOME/.borg-pass.gpg"`):** Recommended. Decrypted through an in-memory pipe via short-lived helper processes (`_emit-pass`); unlocking `gpg-agent` once covers all repos and drives.
2. **Plaintext file (`PASSPHRASE_PATH="$HOME/.borg-pass"`, `chmod 600`):** Required for fully unattended `cron` runs without an unlocked `gpg-agent`. Holds `set_pass <repo> '<passphrase>'` lines; parsed as data, never executed as shell code.
3. **Interactive prompt (`PASSPHRASE_PATH=""`):** Nothing stored on disk. At a terminal, `borgdrive` asks once per repo per run and feeds `borg` through anonymous file descriptors (`strace`-verified never to appear in `argv` or `environ`).

### Configuration Reference (`~/.borg-config`)

`~/.borg-config` (`chmod 600`) uses familiar shell-style quoting, comments, `~`, `$VAR`, and `export NAME="value"` (for forwarding variables like `BORG_BASE_DIR` to `borg`), but is parsed strictly as data—shell commands, `$(...)`, backticks, pipes, and arrays are refused with line numbers.

```sh
# MOUNT_BASE="/media/alice"      # default: /media/$USER
ALL_DRIVES="d1 d2 d3 d4"
RESTORE_PATH="$HOME/Downloads"
PASSPHRASE_PATH="$HOME/.borg-pass.gpg"
# REPO_SUBDIR=""                 # optional subfolder on each drive holding repos
# SRC_HOME=""                    # foreign home (e.g. /home/olduser) remapped on extract -i

repo_name docs
backup_data ~/Documents ~/Notes
backup_drives all
keep daily=7 weekly=4 monthly=-1 yearly=-1
exclude '**/cache/**' '**/node_modules/**' '*.tmp'
# include_only '**/*.md' '**/*.pdf'                 # repo-wide allowlist (fail-closed)
# include_only_in ~/Documents 'taxes/**' '*.odt'    # single-folder allowlist
# restore_to ~/Notes /mnt/scratch                   # custom non-in-place parent
compression auto,zstd,10
# archive yes                                       # 'archive no' pauses backups only
```

### Cron & Local Folder Bind-Mount Testing
- **Unattended `cron`:** With a plaintext `0600` `PASSPHRASE_PATH` (or primed keyring), add a cron entry such as `0 20 * * * "$HOME/.local/bin/borgdrive" >> "$HOME/.local/state/borgdrive/cron.log" 2>&1`. When drives are unplugged, `borgdrive` exits cleanly without polluting `status --line` with false errors.
- **Testing with a local directory or secondary internal disk:** `borgdrive` requires `MOUNT_BASE/<drive>` to be a real kernel mountpoint in `/proc/self/mountinfo` so an unplugged USB drive's empty mount directory can never silently fill your root filesystem. To target a directory on a secondary disk (or test locally without a USB stick), bind-mount it:
  ```bash
  mkdir -p /mnt/ssd2/backups /media/"$USER"/local1
  sudo mount --bind /mnt/ssd2/backups /media/"$USER"/local1
  ```
  (`eject` automatically refuses bind mounts while normal backup, check, list, and extract commands work normally.)

## Bare-Metal Recovery & Zero Lock-In

### Fresh-Machine Recovery
On a brand-new Linux install with your backup USB drive plugged in at `/media/$USER/d1`:

1. Install Borg 1.4 and extract your bootstrap repo directly by path (no `~/.borg-config` needed; `borgdrive` prompts once for that repo's passphrase and extracts into the current directory):
   ```bash
   sudo apt install borgbackup
   mkdir -p ~/rescue && cd ~/rescue
   /path/to/borgdrive.py extract /media/"$USER"/d1/docs
   ```
2. Once `~/.borg-config` (and your passphrase file / `~/.gnupg` keys, if used) are placed back in `$HOME`, restore every configured repository in place:
   ```bash
   /path/to/borgdrive.py extract --all -i
   ```

### Raw `borg` Access & Browsing Snapshots (`borg mount`)
Every repository created by `borgdrive` is a 100% standard Borg 1.4 repository at `<MOUNT_BASE>/<drive>/[<REPO_SUBDIR>/]<repo>` with clean top-level folder names. You can inspect, mount, or extract any drive without `borgdrive` installed:

```bash
# List archives or extract directly with raw borg
borg list /media/"$USER"/d1/docs
borg extract /media/"$USER"/d1/docs::<archive-name>

# Browse all historical snapshots read-only in a file manager or terminal (requires FUSE)
mkdir -p ~/mnt-borg && borg mount /media/"$USER"/d1/docs ~/mnt-borg
borg umount ~/mnt-borg
```

## Running the Test Suites

`borgdrive` ships with two standard-library `unittest` suites, both clean under `-B -W error`:

```bash
# Fast zero-root unit suite (mocked mounts and borg subprocesses)
PYTHONWARNINGS=error python3 -B -W error ./borgdrive-unit.py

# Root integration suite (real Borg 1.4+, rw/ro bind mounts, ext4 & btrfs loopback, PTY, GPG, strace)
sudo PYTHONWARNINGS=error python3 -B -W error ./borgdrive-tests.py
```

## History

borgdrive began on 14 April 2026 as a short Bash script that read a config file, made Git commits, and backed up folders to USB drives with Borg. Those first drafts missed existing folders, failed to detect mounted drives, and exposed the Borg passphrase in process arguments. In May 2026, extraction lived in a separate script (borgex.sh), fixed one error at a time before gaining --archive selection. By 20–21 June 2026, the main script—then called backup—reached v80 and v84 with its own config format, seventeen subcommands, encrypted passphrases, and per-repo retention rules, though the v84 review uncovered that repo-wide include_only filtering had never worked. By September 2026, restore had been folded in and the script had grown into borg-simple, roughly 3,100 lines of Bash governed by a 58-rule written specification alongside a 174-line borg-super-simple core.

In early October 2026, the Bash script was frozen at v194 as a behavioral reference and ported to Python so Borg 1.4 would handle archive mechanics directly, reaching borg-simple_v197.py in December. The iterations produced up to that point with Anthropic's Claude Opus and occasional Claude Fable runs were actively counterproductive: the port ballooned toward 6,000 lines for a small set of backup operations, churned regressions across working code, and reflected a wider 2026 pattern widely documented by developers on X and later partly confirmed in Anthropic's own postmortems—silently lowering reasoning effort, dropping turn-to-turn thinking state, and deploying invisible response-weakening safeguards that effectively sabotage sustained engineering work without warning the user. Development moved in December 2026 to Google Gemini—first Gemini Neon, then Gemini 4 Carbon at high thinking effort across v198 through v206—to audit the code against the Bash reference, cut dead weight, build the zero-root unit suite and real-Borg root integration suite, add validated config editing (edit), offline freshness checks (status --line), lock-held drive power-off (eject), and explicit whole-suite restores (extract --all), and publish the initial public release as borgdrive v0.1.0. Subsequent history is tracked in Git.

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).

