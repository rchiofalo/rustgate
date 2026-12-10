#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roberto Chiofalo
# SPDX-License-Identifier: AGPL-3.0-only
#
# install-protoc.sh — install a pinned protoc release, verified by SHA-256.
#
# The workflows used to `apt-get install protobuf-compiler`. One Nightly fuzz
# job failed before building anything because its runner's apt sources held
# no Ubuntu archive, so the package could not be found. A pinned upstream
# release does not depend on the runner's apt sources, and every job gets
# the same protoc.
#
# Installs into $PROTOC_PREFIX (default ~/.local/protoc). Under GitHub
# Actions it adds the binary to PATH and sets PROTOC for later steps.
#
# To upgrade: change VERSION and both SHA256 values. The values are the
# `digest` of each asset on the GitHub release page
# (`gh api repos/protocolbuffers/protobuf/releases/tags/v<VERSION>`).

set -euo pipefail

VERSION="37.0"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "::error::install-protoc.sh only supports Linux runners." >&2
    exit 2
fi

case "$(uname -m)" in
    x86_64)
        ARCH="x86_64"
        SHA256="afa8f4004b4c8f446c03359258f6819d57bf061e6a92d5d52b42949a28c6ba88"
        ;;
    aarch64 | arm64)
        ARCH="aarch_64"
        SHA256="65c266336ad9eaa4ba9eea385ba33f226286dedb04f299bc428f359bafa78460"
        ;;
    *)
        echo "::error::install-protoc.sh: unsupported architecture $(uname -m)." >&2
        exit 2
        ;;
esac

PREFIX="${PROTOC_PREFIX:-$HOME/.local/protoc}"

# The prefix is replaced wholesale. Refuse a directory that holds anything
# other than a previous protoc install, so a mistaken PROTOC_PREFIX (say,
# /usr/local or $HOME) is never wiped.
if [[ -d "$PREFIX" && -n "$(ls -A "$PREFIX")" && ! -x "$PREFIX/bin/protoc" ]]; then
    echo "::error::install-protoc.sh: $PREFIX is not empty and holds no protoc; refusing to replace it." >&2
    exit 2
fi
ZIP="protoc-${VERSION}-linux-${ARCH}.zip"
URL="https://github.com/protocolbuffers/protobuf/releases/download/v${VERSION}/${ZIP}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl --proto '=https' --tlsv1.2 -sSfL --retry 3 --retry-all-errors -o "$TMP/$ZIP" "$URL"
echo "${SHA256}  $TMP/$ZIP" | sha256sum -c --quiet -

rm -rf "$PREFIX"
mkdir -p "$PREFIX"
unzip -q "$TMP/$ZIP" -d "$PREFIX"

if [[ -n "${GITHUB_PATH:-}" ]]; then
    echo "$PREFIX/bin" >> "$GITHUB_PATH"
fi
if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "PROTOC=$PREFIX/bin/protoc" >> "$GITHUB_ENV"
fi

"$PREFIX/bin/protoc" --version
