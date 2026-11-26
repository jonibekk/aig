#!/bin/sh
# aig installer for macOS and Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/jonibekk/aig/main/install.sh | sh
#
# Downloads the prebuilt `aig` for this OS and CPU from the GitHub release,
# checks its SHA-256, then runs `aig install` (which copies it to ~/.aiguard/bin,
# puts it on your PATH and sets everything up). Run it again to update.
#
# Options (environment variables):
#   AIG_VERSION=v0.4.0      a specific release instead of the latest
#   AIG_DOWNLOAD_URL=...    another place that hosts the same files (an internal mirror)
set -eu

REPO="jonibekk/aig"

main() {
    case "$(uname -s)" in
        Darwin) os=macos ;;
        Linux) os=linux ;;
        *) fail "unsupported OS $(uname -s). On Windows, run in PowerShell: irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        arm64 | aarch64) arch=arm64 ;;
        *) fail "unsupported CPU $(uname -m)" ;;
    esac
    asset="aig-$os-$arch"

    version="${AIG_VERSION:-latest}"
    if [ -n "${AIG_DOWNLOAD_URL:-}" ]; then
        base="${AIG_DOWNLOAD_URL%/}"
    elif [ "$version" = latest ]; then
        base="https://github.com/$REPO/releases/latest/download"
    else
        base="https://github.com/$REPO/releases/download/$version"
    fi

    # An earlier aig install whose daemon is stopped would break the download.
    case "${HTTPS_PROXY:-}${https_proxy:-}" in
        *127.0.0.1:8788*) unset HTTPS_PROXY https_proxy ;;
    esac

    command -v curl >/dev/null 2>&1 || fail "curl is required"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT INT TERM

    say "downloading $asset ($version)"
    curl -fsSL --retry 2 "$base/$asset" -o "$tmp/aig" || fail "download failed: $base/$asset"
    curl -fsSL --retry 2 "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" || fail "download failed: $base/SHA256SUMS"

    expected="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' "$tmp/SHA256SUMS")"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$tmp/aig" | awk '{ print $1 }')"
    else
        actual="$(shasum -a 256 "$tmp/aig" | awk '{ print $1 }')"
    fi
    [ -n "$expected" ] || fail "no checksum for $asset in SHA256SUMS"
    [ "$expected" = "$actual" ] || fail "checksum mismatch for $asset: the download is corrupt or was tampered with"
    say "checksum ok"

    chmod +x "$tmp/aig"
    "$tmp/aig" install

    printf '\n\033[1maig is installed.\033[0m Open a new terminal and run: aig status\n'
}

say() { printf 'aig: %s\n' "$1"; }
fail() { printf 'aig: error: %s\n' "$1" >&2; exit 1; }

# Everything is inside main, so a half-downloaded script runs nothing.
main "$@"
