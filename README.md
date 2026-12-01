<p align="center">
  <img src="docs/assets/banner.svg" alt="aig: masks secrets and personal data before they reach AI" width="100%">
</p>

<p align="center">
  <img alt="Version 0.7.2" src="https://img.shields.io/badge/version-0.7.2-2DD4BF?style=flat-square">
  <img alt="macOS, Linux, Windows" src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-0EA5E9?style=flat-square">
  <img alt="Written in Rust" src="https://img.shields.io/badge/built%20with-Rust-B7410E?style=flat-square&logo=rust&logoColor=white">
  <img alt="Single binary, about 6 MB" src="https://img.shields.io/badge/binary-~6%20MB-64748B?style=flat-square">
  <img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-8B5CF6?style=flat-square">
  <img alt="Status: prototype" src="https://img.shields.io/badge/status-prototype-F59E0B?style=flat-square">
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-detects">What it detects</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#for-organizations">For organizations</a> ·
  <a href="docs/technical.md">Technical reference</a>
</p>

<br>

**aig finds sensitive data in what you send to AI tools and redacts it on your machine, before it leaves.** Personal data, financial data and developer secrets are replaced with tags in about a millisecond. The AI still understands the task; it never sees the real values.

<p align="center">
  <img src="docs/assets/before-after.svg" alt="Left: a prompt containing a secret, a database password, a phone number, a national ID, a card number and an email. Right: the same prompt as the AI receives it, with each value replaced by a tag." width="100%">
</p>

## Why aig

- **Nothing to change in how you work.** Claude Code, Codex, Gemini CLI, and ChatGPT and Claude in the browser are covered as soon as it's installed.
- **Fast.** Rules scan a 3 MB request in about 130 ms and a normal one in about a millisecond.
- **Local.** No cloud service, no account. aig keeps counts of what it caught, never the values.
- **Only AI traffic is touched.** Everything else goes direct, untouched.
- **Easy to undo.** `aig disable` turns masking off instantly; `aig uninstall` removes everything.

## What it detects

| | Detects | Becomes |
|---|---|---|
| **Personal** | emails, phone numbers, street addresses, passports, national IDs from 13 countries (US SSN, UK NI, India Aadhaar and PAN, Japan My Number, Uzbekistan PINFL, Kazakhstan IIN, Russia INN and SNILS, Brazil CPF, Turkey TCKN, China ID, Korea RRN) | `[EMAIL_5ef9]`, `[PHONE_9847]`, `[ADDRESS_7b14]`, `[SSN_31c2]` |
| **Financial** | bank cards (any Luhn-valid card, Uzcard, Humo), IBANs from any country | `[CARD:8600 12** **** 9012]`, `[IBAN_0d4e]` |
| **Development** | API keys and tokens (Anthropic, OpenAI, AWS, GitHub, GitLab, Stripe, Slack, Google, SendGrid, npm, Resend), any `password=`, `secret=`, `*_KEY=` value, database passwords in connection strings, JWTs, private keys, long random tokens | `[REDACTED:SECRET]`, `[REDACTED:AWS_KEY]` |

- **IDs are validated, not guessed.** Every ID with a check digit is verified, so order numbers and timestamps are left alone.
- **Code stays readable.** `password: string`, `token = getToken()` and variable names aren't touched.
- **Same value, same tag.** The AI can still tell values apart and refer back to them.
- **Encoded values are caught too.** `john%40example.com`, `john&#64;example.com`, a typed `\u0040`, base64, and full-width or NBSP-spaced numbers (`＋９９８ ９０…`) are decoded, checked and replaced like plain text.
- **Try it offline:** `aig scan < file.txt` prints what would be redacted, without sending anything.

Names and other data no pattern can describe are caught by a local model in [aig Enterprise](#aig-enterprise).

## Install

Install the `aig` command with your package manager, then run `aig install` once. It sets up the certificate, routing and background service.

**macOS and Linux** ([Homebrew](https://brew.sh))

```bash
brew tap jonibekk/aig https://github.com/jonibekk/aig
brew install jonibekk/aig/aig
aig install
```

**Debian, Ubuntu, Fedora, RHEL**: download the `.deb` or `.rpm` for your CPU from the [latest release](https://github.com/jonibekk/aig/releases/latest), then:

```bash
sudo apt install ./aig_*_amd64.deb      # Fedora/RHEL: sudo dnf install ./aig-*.x86_64.rpm
aig install
```

**Any system with [Rust](https://rustup.rs)**

```bash
cargo install aig-cli
aig install
```

**Windows** (PowerShell, as a normal user)

```powershell
irm https://raw.githubusercontent.com/jonibekk/aig/main/install.ps1 | iex
```

**Without a package manager** (macOS and Linux): `curl -fsSL https://raw.githubusercontent.com/jonibekk/aig/main/install.sh | sh` downloads the binary, verifies its checksum and runs `aig install` for you.

**Updating:** upgrade with the same tool (`brew upgrade aig`, `cargo install aig-cli`, a newer `.deb`), then run `aig install` again to restart the service on the new version. Your certificate is kept, and `aig status` reminds you if you forget.

<details>
<summary><b>What does <code>aig install</code> change on my machine?</b></summary>

<br>

| | macOS | Windows | Linux |
|---|---|---|---|
| Program | `~/.aiguard/bin/aig` | `%USERPROFILE%\.aiguard\bin\aig.exe` | `~/.aiguard/bin/aig` |
| Certificate (valid for AI domains only) | login keychain | current-user Root store | system trust store (asks for sudo) |
| Background service | launchd agent | scheduled task at logon | systemd user service |
| Browser routing | automatic proxy (PAC) for AI domains | same | GNOME proxy settings |
| Terminal routing | one line in `~/.zshrc` / `~/.bashrc` | user environment variables | one line in `~/.bashrc` / `~/.zshrc` |

No admin rights are needed apart from the certificate and network prompts. An existing corporate proxy keeps working. Everything is undone by `aig uninstall`. Details: [technical reference](docs/technical.md#what-install-does).

</details>

## Quick start

**1. Open a new terminal** and check that everything is green:

```bash
aig status
```

<p align="center">
  <img src="docs/assets/status.svg" alt="aig status showing masking on, all health checks green and counts of what was caught" width="720">
</p>

**2. Try it with a fake secret.** Start Claude Code (or Codex, or Gemini CLI) in that terminal and send:

```text
Repeat exactly: JWT_SECRET=hunter2-fake-secret and call +998 90 123 45 67
```

The reply contains only tags such as `[REDACTED:SECRET]` and `[PHONE_…]`: the AI never received the real values.

**3. Run `aig status` again** to see what was caught.

> [!IMPORTANT]
> Restart AI tools and browsers that were running before you installed aig. Until then they connect directly, and `aig status` lists them.

## How it works

<p align="center">
  <img src="docs/assets/how-it-works.svg" alt="AI tools send their requests through aig on your machine. aig opens only AI-domain traffic, masks it and forwards it to the AI provider. All other traffic goes direct and is never decrypted." width="100%">
</p>

aig runs as a small local proxy. Requests to AI services pass through it; it reads every text field (JSON, forms and the binary formats web chats use), replaces sensitive values with tags and forwards the request. A request it can't read safely is blocked, never sent unchecked. Everything else on your machine goes direct.

## Commands

| Command | What it does |
|---|---|
| `aig status` | Health checks and what was caught |
| `aig disable` / `aig enable` | Masking off and on; aig stays installed |
| `aig scan < file` | Show what would be redacted in a file, offline |
| `aig telemetry allow\|block` | Let AI apps' background analytics through (scanned) or drop them |
| `aig stats reset` | Clear the counters |
| `aig uninstall` | Remove everything aig added |

## Supported tools and platforms

| | Status |
|---|---|
| Claude Code, Codex CLI, Gemini CLI | ✅ |
| Claude Code in VS Code | ✅ (macOS: start VS Code from a terminal with `code .`) |
| ChatGPT and Claude in the browser | ✅ (file uploads not scanned yet) |
| Gemini in the browser | ✅ |
| Desktop apps (Claude, ChatGPT) | ⚠️ if the app follows the system proxy |
| Apps that pin their own certificates | ❌ can't be inspected; use `aig disable` if one stops connecting |
| **macOS** 12+, **Linux** (x86_64, arm64) | ✅ tested |
| **Windows** 10/11 | ⚠️ beta, not yet tested on a real machine |

## For organizations

If your network already decrypts TLS (a **FortiGate** with deep inspection, or Squid), the firewall can send each AI request to aig over **ICAP**, so nothing is installed on laptops:

```bash
GUARD_ICAP_LISTEN=0.0.0.0:1344 aig icap
```

Setup and settings are in the [technical reference](docs/technical.md#plug-into-a-fortigate-central-mode).

## aig Enterprise

aig is open source and free to install and use. **aig Enterprise** is a paid edition for organizations:

- **Local model** for names, free-form passwords and other data rules can't describe (English, Russian, Uzbek and more).
- **Hosted gateway**: route your AI traffic through our servers, with nothing installed on your machines, or run the same gateway inside your own network.
- **Interactive reports**: what was caught, by team and over time, exportable for audits.
- **Central policies**, single sign-on and support.

Contact us for a pilot.

## Privacy and security

- **Local only.** aig sends nothing anywhere except your own AI requests, already redacted, to the service you were using.
- **Counts, not values.** The stats file holds numbers per type and per service; redacted values are never stored.
- **Constrained certificate.** aig's certificate is valid only for AI domains. Even if its key were stolen, it couldn't impersonate your bank or email.

## Known limitations

aig is a prototype.

- **Names** aren't detected by the open-source rules (the Enterprise model does this).
- **Images and file uploads** aren't scanned. A screenshot of a secret is sent as is.
- **WebSocket messages** pass through unscanned. Features that use them keep working; aig logs each connection.
- **Numbers written as words** ("one two three…") aren't detected.
- **New formats:** a secret with no recognisable name or shape can pass through. Try `aig scan` on your own files to check.
- **Values split on purpose** ("john@" in one field, "example.com" in the next) aren't joined back together.

## Uninstall

```bash
aig uninstall
```

Restores your proxy settings and removes the service, the certificate, the shell line and `~/.aiguard`. Restart AI tools that were running.

## Licence

aig is licensed under the [GNU Affero General Public License v3.0](LICENSE): you can use, change and share it freely. If you offer a modified version to others as a network service, you must publish your changes under the same licence. aig Enterprise features are licensed separately.
