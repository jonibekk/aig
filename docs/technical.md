# aig technical reference

How aig works in detail: what `install` changes, the security model, network modes, settings and test results. For installation and everyday use, see the [README](../README.md).

## What `install` does

| Step | macOS | Windows | Linux |
|---|---|---|---|
| Copy binary | `~/.aiguard/bin/aig` | `%USERPROFILE%\.aiguard\bin\aig.exe` | `~/.aiguard/bin/aig` |
| Create CA, **valid only for AI domains** | name-constrained X.509 CA, key `chmod 600` | same | same |
| Trust it | login keychain (`security add-trusted-cert`) | current-user Root store (`certutil -user`) | system store (`update-ca-certificates` / `update-ca-trust`, via sudo) |
| Background service | launchd agent `uz.aiguard` | scheduled task at logon | systemd user service; else a background process |
| Browsers | PAC on every network service (`networksetup`) | `AutoConfigURL` in the registry | GNOME proxy settings |
| CLI tools | `~/.aiguard/env.sh`, sourced from `.bashrc`/`.zshrc` | user env vars (`setx`) | same as macOS |

The PAC file sends **only AI domains** to aiguard; everything else goes direct, so aiguard never sees the user's other browsing. Install keeps the user's existing setup: a corporate `HTTPS_PROXY` becomes aiguard's upstream, and an existing `NODE_EXTRA_CA_CERTS` is merged into the bundle. `uninstall` puts back the previous browser proxy setting and removes the rc-file line, the service, the trusted CA and the folder.

## Why the CA is safe to install

The CA carries X.509 **name constraints**: it's only valid for the AI domains. Tested: certificates for `api.anthropic.com` and `chatgpt.com` signed with its key verify, while certificates for `github.com` and `mybank.uz` signed with the **same key** are rejected. So even if malware stole `ca.key`, it couldn't impersonate the user's bank or email. Adding a domain to the list means running `aig install` again to reissue the CA.

## enable / disable

`disable` doesn't stop the daemon. It switches to pass-through: nothing is decrypted, and AI hosts are tunneled like any other site. Terminals that are already open keep working; new terminals and browsers aren't routed at all. `enable` turns it back on.

## Stats: counts only

The daemon records how many requests were scanned and masked, the counts per data type and per AI service, blocked requests, and the last 8 events, in `~/.aiguard/stats.json`. **Values are never stored**, so the stats file can't leak what it caught.

## Tested in v0.3 (Linux)

- Full lifecycle: `install` → `status` → real traffic → `disable` → `enable` → `uninstall`.
- After `uninstall`: daemon stopped, CA gone from the system store **and** the system bundle, `.bashrc` restored to its original contents, folder deleted, port closed.
- curl in a "new terminal" (sandbox overrides cleared) trusted aiguard through the **OS store** and reached the real Anthropic API through it, with 11 values masked.
- Name constraints enforced by OpenSSL (see above).
- Non-AI host (`github.com`) tunneled with its own certificate. Compressed body blocked (415).
- `disable`: an open terminal's request passed through with the real certificate; a new terminal had no proxy set.

**Not run yet:** the macOS and Windows code paths (they compile, but each `security`/`certutil`/`networksetup`/`reg`/`launchctl`/`schtasks` step needs testing on a real machine), and GNOME browser routing on a real desktop session.

## Advanced: bank network and manual modes

| Command | Where it runs | Who decrypts TLS | Use when |
|---|---|---|---|
| `aig icap` | a server next to the firewall | **the firewall** (FortiGate, Squid…) | the network already does TLS inspection |
| `aig run` | the laptop (what the service runs) | **aiguard**, with its own CA | no inspection, or off the bank network |
| `aig reverse` | the laptop | nobody (the tool sends plain HTTP to us) | quick test with `ANTHROPIC_BASE_URL` |
| `aig detect [host…]` | anywhere | n/a | does this network re-sign TLS? |
| `aig auto` | the laptop | decides | central scanner present → do nothing, else local proxy |

## Why "reuse the firewall's CA" means ICAP

The Fortinet's CA private key never leaves the Fortinet, so a laptop can't decrypt with it. Reusing its inspection means **the firewall decrypts and then sends each AI request to aiguard over ICAP** (RFC 3507, REQMOD). aiguard sends back the masked request, "unchanged" (204), or a 403 block.

## What `auto` decides

| Network | Central aiguard ICAP scanner answers? | Result |
|---|---|---|
| TLS inspection detected | yes (`GUARD_CENTRAL_ICAP=host:1344`) | nothing to do: the firewall + scanner already cover this machine |
| TLS inspection detected | no | local MITM, **chained** behind the firewall (aiguard trusts the OS store, so the corporate CA is accepted upstream) |
| no inspection | n/a | local MITM with aiguard's own CA |
| chain not trusted at all | n/a | stop and report: something is re-signing traffic with a CA this machine doesn't trust |

Inspection being present is not enough. A firewall decrypts for malware scanning, not for PINFL numbers, so `auto` checks that *our* scanner is actually connected.

## Tested in v0.2 (detect, ICAP, MITM)

Everything below ran in a sandbox whose own network does TLS inspection, so detection and chaining were tested on real traffic.

- **detect**: caught both an explicit inspecting proxy (`github.com`, re-signed by "CCR agent-proxy interception CA") and transparent inspection on what looked like a direct connection (`api.anthropic.com`, re-signed by an egress gateway CA). A Fortinet in transparent mode looks like the second case.
- **ICAP behind Squid acting as the Fortinet**: `curl → Squid (ssl-bump with a "corporate" CA) → ICAP → aiguard → mock api.anthropic.com`. The client saw Squid's CA. Squid used preview 0, so aiguard answered 100 Continue. aiguard masked 11 values in 1.8 ms, and the upstream received only masks.
- **ICAP edge cases** (`examples/icap_edge_tests.py`, all on one keep-alive connection): OPTIONS; a non-AI host → 204; nothing to mask → 204; firewall disallows 204 → request echoed unchanged; secret → rewritten; gzip body → 403 block; broken JSON → 403 block.
- **MITM**: an AI host was decrypted with "aiguard local CA" over HTTP/2 and masked. A non-AI host was blindly tunneled, and the client saw the server's own certificate.
- **MITM chained to the real API**: `curl → aiguard mitm → sandbox inspecting gateway → api.anthropic.com` returned the real API's `401 invalid x-api-key` after the request was masked.
- **auto**: both branches (inspection without a central scanner → starts MITM; inspection with the scanner answering → stays out).

## Manual run (without install)

```bash
cargo build --release
./target/release/aig detect            # is the bank network re-signing TLS?
GUARD_KEY="long-random-string" ./target/release/aig auto
```

If it starts the MITM, it prints the lines to paste:

```bash
export HTTPS_PROXY=http://127.0.0.1:8788
export NODE_EXTRA_CA_CERTS=~/.aiguard/ca.pem     # Claude Code, Gemini CLI
export CODEX_CA_CERTIFICATE=~/.aiguard/ca.pem    # Codex
claude
```

The CA is created on first run in `~/.aiguard/` (the key is `chmod 600`). For browsers, set the system proxy to `127.0.0.1:8788` and import `ca.pem` into the OS trust store. Only hosts in the AI list are decrypted; everything else is tunneled untouched. Add hosts with `GUARD_EXTRA_HOSTS=foo.ai,bar.com`.

## Plug into a FortiGate (central mode)

Run `GUARD_ICAP_LISTEN=0.0.0.0:1344 aig icap` on a server the firewall can reach. Then, in FortiOS (names differ between versions, so check the docs for yours):

1. **ICAP server**: address of the aiguard host, port 1344.
2. **ICAP profile**: request processing on, path `/aiguard`. For failure handling, `error` = fail-closed (AI requests are blocked if aiguard is down), `bypass` = fail-open.
3. **Firewall policy** for AI destinations only, with **deep (full) SSL inspection** and that ICAP profile. Don't send all traffic: aiguard answers 204 for non-AI hosts, but there's no reason to add load or exposure.

`examples/squid-fortinet-sim.conf` is the Squid setup used to test this. Squid does the same job as the Fortinet, and is a free option for banks without TLS inspection.

## Settings

| Var | Default | Meaning |
|---|---|---|
| `GUARD_KEY` | `~/.aiguard/key` (created by install) | HMAC key for tags; set it so tags stay stable across restarts (and prompt caching keeps working) |
| `GUARD_MODE` | `redact` | `audit` = log what would be masked, forward the original |
| `GUARD_HOME` | `~/.aiguard` | where everything lives |
| `GUARD_PORT` | `8788` | local proxy port (PAC at `/proxy.pac`, health at `/status`) |
| `GUARD_MITM_LISTEN` | `127.0.0.1:8788` | MITM proxy address |
| `GUARD_ICAP_LISTEN` | `127.0.0.1:1344` | ICAP server address |
| `GUARD_CENTRAL_ICAP` | unset | for `auto`: the central scanner to look for |
| `GUARD_PROBE_HOST` | `api.openai.com` | for `auto`: which host to test for inspection |
| `GUARD_EXTRA_HOSTS` | unset | more domains to treat as AI |
| `GUARD_LISTEN`, `GUARD_UPSTREAM` | `127.0.0.1:8787`, Anthropic | reverse-proxy mode |
| `GUARD_DUMP` | off | folder to save masked request bodies (reverse/MITM) |

## Known gaps

- **Names and addresses aren't caught** (regex only). That's the job of the NER / small-model stage.
- **Writes are only warned about, not blocked.** In reverse and MITM mode, the proxy warns when a model's Write/Edit carries a mask token. ICAP mode only sees requests (REQMOD), so it can't warn. Next step: buffer `tool_use` blocks and refuse those containing masks.
- **Regex false positives**: 14-digit numbers starting with 1–6 look like a PINFL. Run `GUARD_MODE=audit` on real traffic first.
- **Encoded values** (`%40`, `&#64;`, `\u0040`, base64, full-width digits, NBSP) are decoded into a copy and checked; the encoded original is replaced. A value deliberately split across fields or messages isn't reassembled. `aig scan --content-type application/json < body.json` runs a whole request body through the proxy's path.
- **The MITM only handles `CONNECT`.** A plain-HTTP proxy request gets a 405. Tunnels to non-AI hosts go via the upstream `HTTPS_PROXY` if one is set.
- **Web chat apps** (chatgpt.com, claude.ai) mostly send JSON and get scanned generically. File uploads aren't inspected yet.
- **WebSockets pass through but aren't scanned.** An upgrade to an AI host is tunnelled to the real server byte for byte, so features that use one keep working; each connection is logged as `WEBSOCKET … messages not scanned`.
- **The app's own credentials are left alone.** JSON and form fields named like a token, session, CSRF or auth value aren't masked, except for vendor key formats (`sk-ant-`, `ghp_`, `AKIA`…), which no AI site uses for its own session.
- **Pinned apps** may refuse the aiguard CA. Test each one (Cursor, Copilot, desktop apps).
- **Not tested on a real FortiGate.** Squid speaks the same ICAP protocol, but test preview size, keep-alive and the failure mode on the real box.

## Releasing (maintainer)

Bump `version` in `Cargo.toml` and `crates/aig-core/Cargo.toml` (and the `aig-core` dependency's `version` in `Cargo.toml`), run `cargo build` (updates `Cargo.lock`), commit, then:

```bash
git tag v0.7.3 && git push origin main --tags
```

`.github/workflows/release.yml` then:

1. tests, and refuses a tag that doesn't match the version in both `Cargo.toml` files;
2. builds aig for macOS (arm64, x86_64), Linux (x86_64, arm64, static musl) and Windows (x86_64);
3. builds `.deb` and `.rpm` packages from the Linux binaries (nfpm, pinned and checksum-verified) and publishes a GitHub Release with everything and `SHA256SUMS`;
4. commits the Homebrew formula to `HomebrewFormula/aig.rb` on `main` with the built-in token, so Homebrew works with no setup (`brew tap jonibekk/aig https://github.com/jonibekk/aig`, then `brew install jonibekk/aig/aig`; the full name is what makes Homebrew trust the tap);
5. updates the other package managers whose secret is set; each one without a secret is skipped with a notice:

| Channel | Secret | What it does |
|---|---|---|
| Homebrew tap (optional) | `TAP_TOKEN`: a fine-grained token with *Contents: write* on `jonibekk/homebrew-tap` | pushes the same formula there, for the one-command `brew install jonibekk/tap/aig` |
| crates.io | `CARGO_REGISTRY_TOKEN`: a crates.io API token with publish rights | publishes `aig-core`, then `aig-cli` (a version already there is skipped, so re-running is safe) |
| winget | `WINGET_TOKEN`: a classic token with `public_repo`, owner has a fork of `microsoft/winget-pkgs` | opens a PR for the new version |

Package files live in `packaging/`. `packaging/render.sh <version> <SHA256SUMS> <out>` renders all of them from a release's checksums.

**First winget submission (once, by hand).** The automation can only update a package that already exists in winget. After the first release that has the workflow:

```bash
curl -fsSLO https://github.com/jonibekk/aig/releases/download/v0.7.3/SHA256SUMS
packaging/render.sh v0.7.3 SHA256SUMS out
```

Copy `out/winget/*.yaml` to `manifests/j/jonibekk/aig/0.7.3/` in your fork of `microsoft/winget-pkgs` and open a PR. Once Microsoft merges it, later releases are submitted by the workflow.

The crate is published as `aig-cli` because `aig` and `aiguard` are taken on crates.io; the command is still `aig`.
