#!/bin/sh
# Render the package manifests for one release from its SHA256SUMS.
#
#   packaging/render.sh 0.7.3 dist/SHA256SUMS out/
#
# Writes out/aig.rb (Homebrew), out/winget/*.yaml (winget, first submission or
# a manual update) and out/nfpm-amd64.yaml, out/nfpm-arm64.yaml (Linux packages,
# expecting the binaries in dist/).
set -eu
version="${1#v}"; sums="$2"; out="$3"
here="$(cd "$(dirname "$0")" && pwd)"
dist="$(cd "$(dirname "$sums")" && pwd)"
sha() {
    s="$(awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$sums")"
    [ -n "$s" ] || { echo "render.sh: no checksum for $1 in $sums" >&2; exit 1; }
    echo "$s"
}
mac_arm="$(sha aig-macos-arm64)"; mac_x86="$(sha aig-macos-x86_64)"
lin_arm="$(sha aig-linux-arm64)"; lin_x86="$(sha aig-linux-x86_64)"
win_x86="$(sha aig-windows-x86_64.exe | tr 'a-f' 'A-F')"
mkdir -p "$out/winget"
sed -e "s|@VERSION@|$version|g" -e "s|@SHA_MACOS_ARM64@|$mac_arm|" -e "s|@SHA_MACOS_X86_64@|$mac_x86|" \
    -e "s|@SHA_LINUX_ARM64@|$lin_arm|" -e "s|@SHA_LINUX_X86_64@|$lin_x86|" \
    "$here/homebrew/aig.rb.tmpl" > "$out/aig.rb"
for f in "$here"/winget/*.tmpl; do
    sed -e "s|@VERSION@|$version|g" -e "s|@SHA_WINDOWS_X86_64_UPPER@|$win_x86|" "$f" > "$out/winget/$(basename "$f" .tmpl)"
done
for arch in amd64 arm64; do
    asset=aig-linux-x86_64; [ "$arch" = arm64 ] && asset=aig-linux-arm64
    sed -e "s|@VERSION@|$version|" -e "s|@ARCH@|$arch|" -e "s|@BINARY@|$dist/$asset|" \
        "$here/linux/nfpm.yaml.tmpl" > "$out/nfpm-$arch.yaml"
done
echo "rendered v$version into $out"
