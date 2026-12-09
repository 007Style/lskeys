<div align="center">

# 🔑 lskeys

### *Every SSH and GPG key you own — how strong, how old, and whether anyone locked it*

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Go](https://img.shields.io/badge/built%20with-Go-00ADD8)
[![Download](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20Download-latest%20release-brightgreen)](https://github.com/007Style/lskeys/releases/latest)

**That key from 2019 with no passphrase? Yeah. Let's talk about it. 🙈**

</div>

---

## ✨ What is lskeys?

Keys pile up in `~/.ssh`: the laptop key from three jobs ago, the 1024-bit RSA key you generated in a tutorial, the one you never put a passphrase on. `lskeys` reads **every key on the machine** and shows its type, size, **whether the private key is encrypted**, its age, whether **ssh-agent** has it loaded, which **hosts** reference it in `~/.ssh/config` — and what is wrong with it. It also audits `authorized_keys` for weak keys others use to get in.

- **Passphrase check** without asking for it: reads the key's header, never the secret itself
- Understands OpenSSH, legacy PEM, PKCS#8, EC, DSA, FIDO hardware keys and PuTTY `.ppk`
- **Fingerprints match `ssh-keygen -l`** — and `ssh-add -l` output is matched to show what is loaded
- Maps keys to **hosts** via `IdentityFile` in ssh_config (follows `Include`)
- `-w` shows only problems and exits `1` — use it as a pre-flight or CI check
- Includes GPG secret keys (type, size, expiry) when gpg is installed
- **Read-only.** It never changes, moves or deletes a key

---

## 🖥️ Platform support

| Platform | Support | Notes |
|---|---|---|
| macOS | ✅ Full | ~/.ssh scan, ssh-agent, ssh_config and GPG (if installed) |
| Linux | ✅ Full | Same as macOS, plus the permission check |
| Windows | 🟡 Partial | ~/.ssh, ssh-agent (OpenSSH for Windows), PuTTY .ppk and GPG; the permission check is skipped |

> Honest status: each build is cross-compiled for all six targets (macOS / Linux / Windows × amd64 / arm64), but it is **only run live on the platform marked as tested** in the release notes. Platforms marked Partial/n/a say so at runtime instead of failing mysteriously.

## 🎭 When you would reach for it

| Situation | What happens |
|---|---|
| 🔓 "Do any of my keys have no passphrase?" | `lskeys -w` flags `no-passphrase` keys, and `loose-perms` ones readable by other users. |
| 🦖 "Which of these old keys can I delete?" | `old` plus an empty HOSTS column is a good hint a key is unused. |
| 🚪 "Who can log in to this server?" | `lskeys -k authorized` lists every key in `authorized_keys` and flags weak ones. |
| ⏳ "My GPG key is about to expire." | `expiring` fires 30 days ahead and `expired` after the fact. |
| 🤔 "Is this key loaded in my agent?" | The AGENT column says `loaded` when its fingerprint is in `ssh-add -l`. |

---

## ⚡ Install

**Download** a prebuilt binary from the [latest release](https://github.com/007Style/lskeys/releases/latest) — no runtime required:

| Platform | File |
|---|---|
| macOS (Apple Silicon) | `lskeys-1.0.0-darwin-arm64.tar.gz` |
| macOS (Intel) | `lskeys-1.0.0-darwin-amd64.tar.gz` |
| Linux (x86-64) | `lskeys-1.0.0-linux-amd64.tar.gz` |
| Linux (ARM64) | `lskeys-1.0.0-linux-arm64.tar.gz` |
| Windows (x86-64) | `lskeys-1.0.0-windows-amd64.zip` |
| Windows (ARM64) | `lskeys-1.0.0-windows-arm64.zip` |

```sh
# macOS / Linux example
tar -xzf lskeys-1.0.0-darwin-arm64.tar.gz
sudo mv lskeys-1.0.0-darwin-arm64/lskeys /usr/local/bin/
```

**Or build from source** (Go 1.21+):

```sh
git clone https://github.com/007Style/lskeys.git
cd lskeys && go build -o lskeys .
```

Verify downloads against `SHA256SUMS.txt` in the release.

---

## 🛠️ Usage

```
lskeys [-w] [-d DIR] [-age DAYS] [-k KIND] [-c TEXT] [-v] [-no-gpg]
```

| Flag | Description |
|---|---|
| `-w` | Only keys with warnings; exit 1 if any |
| `-d DIR` | Scan DIR (comma-separated) instead of ~/.ssh |
| `-age N` | "Old" threshold in days (default 730) |
| `-k KIND` | One kind: `ssh`, `authorized` or `gpg` |
| `-c TEXT` | Name, host or fingerprint contains TEXT |
| `-v` | Show full fingerprints |
| `-no-gpg` | Skip GPG |
| `-V / -h` | Version / help |

---

## 📋 Examples

**All keys**

```sh
lskeys
```
```
KIND        KEY                    TYPE     BITS  PASS  AGE    AGENT   HOSTS                WARNING
authorized  ~/.ssh/authorized_keys:2 (ancient)  rsa  1024  -  -  -  -    weak-key
ssh         ~/.ssh/id_ed25519      ed25519   256  yes   8mo    loaded  (default: any host)
ssh         ~/.ssh/id_github       ed25519   256  yes   1.2y   -       github.com
ssh         ~/.ssh/id_old_rsa      rsa      1024  NO    6.9y   -       -                    no-passphrase,weak-key,old
```

**Only problems (scriptable)**

```sh
lskeys -w
```
```
KIND  KEY                 TYPE  BITS  PASS  AGE   AGENT  HOSTS  WARNING
ssh   ~/.ssh/id_old_rsa   rsa   1024  NO    6.9y  -      -      no-passphrase,weak-key,old

! 1 key(s) with warnings
```

**Who can log in here?**

```sh
lskeys -k authorized
```

---

## 🔍 How it works

```
lskeys
  │
  ├─ ~/.ssh/*        PEM / OpenSSH / PKCS#8 / PPK header → type, bits, encrypted?
  │                  (OpenSSH format: cipher name "none" = no passphrase)
  │                  sibling .pub fills in what an encrypted key hides
  ├─ ssh_config      Host + IdentityFile (follows Include) → hosts per key
  ├─ ssh-add -l      fingerprints → "loaded"
  ├─ authorized_keys public key lines → weak-key check
  └─ gpg --list-secret-keys --with-colons → type, size, expiry
        │
        ▼
  SHA256 fingerprint (same as ssh-keygen) → analyse → table
```

---

## ⚠️ Limits (read these)

- **AGE is the file's modification time**, not the key's creation date. Copying or restoring a key resets it.
- A passphrase-protected PKCS#8 / legacy key is reported `yes`; the **strength of the passphrase** is of course unknowable.
- Encrypted legacy-PEM keys hide their size; `lskeys` uses the sibling `.pub` when there is one, otherwise shows `?`.
- GPG keys live in gpg-agent, so PASS shows `?` for them. `lskeys` also will not run gpg when no keyring exists, because gpg would create `~/.gnupg` as a side effect.
- `ssh-add -l` only works when an agent is running; with no agent, the AGENT column is simply empty.
- **Live-tested on macOS** against real `ssh-keygen` output: ed25519, RSA 1024/2048/3072 (OpenSSH and PEM), ECDSA, an `authorized_keys` file, an `ssh_config`, and a real `ssh-agent`. This Mac had no keys or gpg of its own, so those were generated into a scratch directory. The GPG parser is fixture-tested only, as are Linux and Windows.

---

## 🧪 Testing

```sh
go vet ./...
go test ./...      # parser tests run on fixtures — no special OS needed
go build -o lskeys .
./lskeys -h
```

---

## 📁 Project structure

```
lskeys/
├── main.go          ← the tool
├── common.go        ← shared helpers (tables, colour, exec)
├── main_test.go     ← parser tests
├── build.sh         ← cross-compile + package for 6 targets
├── LICENSE          ← MIT
└── README.md        ← you are here
```

---

## 🎉 Fun fact

In an OpenSSH private key, whether a passphrase is set is stored in plain sight: the cipher name in the file header reads `none` when the key is unencrypted — so `lskeys` can tell without ever being given (or guessing) your passphrase.

---

## 🔗 See also

| Tool | What it does |
|---|---|
| [`lsperm`](https://github.com/007Style/lsperm) | Which apps have which privacy permissions (macOS TCC) |
| [`lssign`](https://github.com/007Style/lssign) | Code-signing and notarization status of running processes |
| [`lsboot`](https://github.com/007Style/lsboot) | Audit everything that starts automatically |
| [`lsenv`](https://github.com/007Style/lsenv) | Inspect and diff process environments |

---

## 📄 License

MIT © 2026 Daneyand. See [LICENSE](LICENSE).

---

<div align="center">

> *From the minds of IBM Bob & Daneyand*

</div>
