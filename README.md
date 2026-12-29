# borgdrive

`borgdrive` backs up your folders to rotating encrypted USB drives, `ssh://` servers, or both
using unmodified BorgBackup `1.4.x` (`repokey`) repositories. Every backup is a standard Borg 1.4
repository you can list, mount, or restore directly with raw `borg`—no lock-in, no background
daemon, and no third-party Python dependencies.

## Requirements & Install

- **Linux** with **Python 3.11+** and **BorgBackup 1.4.x** (`>= 1.4.0, < 2.0`; **`>= 1.4.5`
  recommended** for `CVE-2026-62268` archive defense-in-depth).
- **Optional tools:** `gpg` (for `pass.toml.gpg`), `ssh` (for `ssh://` targets), and `udisksctl`
  (for `-e` / `eject` safe USB power-off and LUKS lock).

```sh
sudo apt-get install borgbackup gnupg openssh-client udisks2
mkdir -p ~/.local/bin
install -m 0755 borgdrive ~/.local/bin/borgdrive
~/.local/bin/borgdrive _selfcheck
```

Ensure `~/.local/bin` is on your `PATH`.

## 5-Step USB Quickstart

### 1. Plug in a USB drive and initialize

Mount your USB drive at `/run/media/$USER/d1` (or `/media/$USER/d1` via your desktop file manager
or `udisksctl mount -b /dev/sdX1`), then run:

```sh
borgdrive init
```

Answer the prompts (drive labels `d1, d2`, optional `ssh://` URL, first repo name `docs`, source
folders `~/Documents`, and a strong passphrase). `borgdrive` writes `0600` config files under
`~/.config/borgdrive/` and initializes plugged-in drives (`50 MiB` USB segments on newly created
repos). When you plug in `d2` later, run `borgdrive init` again to initialize the second drive.

### 2. Export a paper recovery key

Borg `repokey` stores the encrypted key inside the repository. Store a paper backup offline beside
your passphrase so a damaged repository header does not lock you out:

```sh
borg key export --paper "/run/media/$USER/d1/docs"
```

### 3. Run your daily backup and power off USB drives

```sh
borgdrive -e
```

`borgdrive -e` backs up active repositories to plugged-in USB drives first and reachable `ssh://`
servers second, reports deduplicated added size, repo total size, and duration per target, verifies
the new archive's metadata before pruning old snapshots, syncs writes, unmounts, locks any LUKS
container, and powers off the USB port. Unplugged USB drives and offline servers skip cleanly.

### 4. Check backup freshness offline

```sh
borgdrive status
borgdrive status --line
```

`status` inspects `~/.local/state/borgdrive/history.jsonl` and `/proc/self/mountinfo` offline
without unlocking repositories or opening SSH (`--line` fits status bars and panel widgets).

### 5. Verify by restoring a snapshot

```sh
borgdrive extract docs
```

Restores the newest `docs` snapshot (local USB wins timestamp ties over `ssh://`) into an atomic
subfolder `~/Downloads/docs-<archive>/` without touching your live `~/Documents`.

## Adding a Home Server (`ssh://`) in 4 Steps

1. **Install Borg 1.4.x and SSH key auth on the server:**
   ```sh
   ssh-copy-id backup@nas.lan
   ssh backup@nas.lan "borg --version"
   ```
2. **Add `[ssh]` and target labels in `config.toml`:**
   ```sh
   borgdrive edit
   ```
   Add `nas = "ssh://backup@nas.lan:22/srv/borg"` under `[ssh]` and update `[repos.docs]` to
   `targets = ["usb", "nas"]` (or `["all"]`).
3. **Upgrade stored passphrases to GPG and initialize the server:**
   ```sh
   borgdrive init --gpg "YOUR_GPG_KEY_ID"
   ```
   Encrypts `pass.toml` into `pass.toml.gpg` (`0600`), verifies round-trip decryption, initializes
   `nas`, and prints a `shred -u` / `rm` command so you can remove plaintext `pass.toml` once
   verified.
4. **Back up everywhere with one command:**
   ```sh
   borgdrive -e
   ```
   `gpg-agent` decrypts `pass.toml.gpg` once per run; `borgdrive` pipes secrets to each `borg`
   invocation over an anonymous kernel descriptor.

## Configuration (`config.toml` & `pass.toml`)

Configuration lives in `~/.config/borgdrive/` (`0700` directory; `pass.toml[.gpg]` requires `0600`
inside a non-symlink, non-group-writable directory, while non-secret `config.toml` also permits
user/root-owned dotfile symlinks and `BORGDRIVE_CONFIG` overrides without moving default passfiles):

```toml
drives = ["d1", "d2"]
restore_path = "~/Downloads"

[ssh]
nas = "ssh://backup@nas.lan/srv/borg"

[repos.docs]
paths = ["~/Documents", "~/Notes"]
targets = ["usb", "nas"]
keep = { daily = 7, weekly = 4, monthly = 12, yearly = "all" }
exclude = ["**/__pycache__", "*.tmp"]
compression = "zstd,3"
```

### Passphrase Modes

1. **`pass.toml.gpg` (`0600`/`0400`, recommended):** Created or upgraded via
   `borgdrive init --gpg "KEY_ID"`. Decrypted once per run into memory and piped to `borg` via
   `BORG_PASSPHRASE_FD`.
2. **`pass.toml` (`0600`/`0400`):** Flat `repo = 'passphrase'` TOML file for full-disk-encrypted
   machines running unattended `cron` jobs without `gpg-agent`.
3. **Interactive prompt or caller `BORG_PASSPHRASE*`:** Set `passphrase_file = ""` (or omit a repo
   key) to type passphrases interactively or pass `BORG_PASSPHRASE`, `BORG_PASSCOMMAND`, or
   `BORG_PASSPHRASE_FD` (`fd` not `1` or `2`) on `archive`, `extract`, `list`, and `check`. (`init`
   and `pass-change` refuse caller `BORG_*` secret environment variables.)

### `config.toml` Options Reference

| Key | Scope | Purpose & Default |
| :--- | :--- | :--- |
| `mount_base` | top | USB mount parent (probes `/run/media/$USER`, `/media/$USER`). |
| `drives` | top | USB labels under `mount_base` (default `["d1","d2","d3","d4"]`). |
| `restore_path` | top | Safe staging parent for `extract` (default `"~/Downloads"`). |
| `repo_subdir` | top | Optional relative folder on each target (default `""`). |
| `passphrase_file` | top | Path to `pass.toml[.gpg]`, or `""` for prompt/env-only mode. |
| `[ssh]` | top | Table of `label = "ssh://[user@]host[:port]/abs/path"`. |
| `[env]` | top | Allowlisted non-secret `BORG_*` settings (such as `BORG_RSH`). |
| `paths` | repo | Source directories (unique basenames, no symlinks). |
| `targets` | repo | Target list: `"usb"`, `"ssh"`, `"all"`, or specific labels. |
| `keep` | repo | Retention (`last`, `hourly`, `daily`, `weekly`, `monthly`, `yearly`). |
| `exclude` | repo | Skip patterns (`*.tmp`, `**/dir`, `<root>/sub`, `/abs`, or `re:`; no `pf:`). |
| `include_only` | repo | Wildcard allowlist (no unanchored `*`/`**`); fails closed on `0` files. |
| `compression` | repo | Borg codec (`lz4`, `zstd,3`, `zlib,6`, `lzma,6`, `obfuscate`, `none`). |
| `archive` | repo | Set `false` to pause backups while keeping `list`/`extract`. |

## Everyday Commands, Exit Codes & Unattended Cron

| Command | Action |
| :--- | :--- |
| `borgdrive [-e] [repo]` | Back up active repos (or one repo); `-e` powers off USBs. |
| `borgdrive init [--gpg KEY]` | Setup wizard, GPG upgrade, or init newly attached targets. |
| `borgdrive init REPO PATH...` | Add `REPO` (`--targets LABEL...`, default `usb`) and init. |
| `borgdrive status [--line]` | Offline freshness check (`--line` for bar/panel widgets). |
| `borgdrive list [REPO[::ARCH]]` | List snapshots across targets or files inside one snapshot. |
| `borgdrive extract REPO ...` | Restore (`-1` older index, `--path SUB`, `-i` in-place, `-y`). |
| `borgdrive extract --all` | Restore newest snapshot of all repos (prompts `[y/N]` unless `-y`). |
| `borgdrive check [--verify-data]` | Verify repo integrity (`--verify-data` hashes data chunks). |
| `borgdrive pass-change REPO` | Atomically rotate passphrase across all targets + passfile. |
| `borgdrive edit` | Edit and validate `config.toml` in `$VISUAL` or `$EDITOR`. |
| `borgdrive eject [DRIVE...]` | Sync, unmount, lock LUKS, and power off configured USBs. |

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success (all requested operations completed cleanly; offline targets skipped). |
| `1` | Operational error or partial/warning completion (target, repo, lock, or file warning). |
| `2` | CLI usage or `config.toml` validation error. |
| `128 + N` | Terminated by signal `N` (`130` `SIGINT`, `143` `SIGTERM`, `129` `SIGHUP`). |

`status --line` priority order: `running` -> `error` -> `needs backup (d1)` -> `never (repo)` ->
`overdue never (repo:ssh)` -> `overdue 15d (repo)` -> `ok (d1)` -> `paused` -> `ok 0d`.

```sh
# Unattended cron example (every 4 hours)
15 */4 * * * "$HOME/.local/bin/borgdrive" >/dev/null
```

## Bare-Metal Recovery & Zero Lock-In

On a fresh machine without `config.toml`, restore directly into an empty directory from a local
USB repository path or remote `ssh://` URL:

```sh
mkdir -p ~/rescue && cd ~/rescue
borgdrive extract "/run/media/$USER/d1/docs"
borgdrive extract "ssh://backup@nas.lan/srv/borg/docs" -1 --path Documents/notes.md
```

Or inspect and mount any repository directly with raw `borg`:

```sh
borg list "/run/media/$USER/d1/docs"
mkdir -p /tmp/borg-view && borg mount "/run/media/$USER/d1/docs" /tmp/borg-view
borg umount /tmp/borg-view
```

## Security & Scope Boundaries

- **Process & memory isolation:** Runs under `#!/usr/bin/python3 -IB` with `umask 0077` (restoring
  caller `umask` for public `restore_path` creation), `RLIMIT_CORE=(0, 0)`, and
  `prctl(PR_SET_DUMPABLE, 0)`.
- **Passphrase isolation & encrypted-repo floor:** Zero secrets in `argv`. Stored passfiles decrypt
  once per run and feed `borg` via `<= 4 KiB` anonymous pipes (`BORG_PASSPHRASE_FD`), while
  `pass-change` passes the rotated key via `BORG_NEW_PASSPHRASE` (Borg 1.4 has no FD equivalent for
  new keys). `BORG_*` secret env vars are scrubbed before `$EDITOR`, `gpg`, or `udisksctl`, and
  unencrypted (`encryption=none`) repositories are refused on write commands and warned on reads.
- **Cloned-drive nonce safety & local USB relocation:** Pins 64-hex USB `repo_id` values in
  `history.jsonl` and refuses writes if two USB drives share a `repokey` ID (`cp -a` or `dd`
  clone); local USB invocations set `BORG_RELOCATED_REPO_ACCESS_IS_OK=yes` (unless overridden in
  `[env]`) so mount-point shifts do not stall headless runs while `repo_id` pinning blocks clones.
- **Verify-before-prune:** Requires `borg create` `rc == 0`, `nfiles > 0`, and
  `borg check --archives-only` on the exact new archive before `borg prune` runs.
- **Signal & lock durability:** Uses non-blocking `fcntl.flock` whole-file locking on an
  `O_CLOEXEC` descriptor, reaps non-interactive `borg` process groups (`SIGTERM` + `10s` grace ->
  `SIGKILL`), terminates `borg list` immediately on broken pipes, and defers signals across
  `pass-change` while probing uncertain targets before claiming rollback.
- **Parser quotas & terminal hygiene:** Enforces byte ceilings on `config.toml`, `pass.toml`,
  `mountinfo`, and JSON streams, and strips terminal control/BiDi escapes from untrusted strings.
- **Fail-closed LUKS eject:** Refuses device-mapper eject unless `/sys/block/<dm>/dm/uuid` starts
  with `CRYPT-` over a single non-nested backing block device, and refuses shared or bind mounts.
- **Scope boundaries:** Does not defend against same-UID/root compromise while unlocked,
  unencrypted OS swap without full-disk encryption, or malicious remote root deleting a
  non-append-only `ssh://` repository (`borg serve --append-only` is recommended on servers).

## Verification

```sh
python3 -IB -W error ./borgdrive --help
python3 -IB -W error ./borgdrive _selfcheck
```

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [`LICENSE`](LICENSE).
