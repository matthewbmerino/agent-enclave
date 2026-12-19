#!/usr/bin/env bash
#
# agent-enclave installer
#
# Usage:
#   ./scripts/install.sh [options]
#
# Options:
#   --version <ver>   Release to install (default: 1.0.0). A leading "v" is accepted.
#   --prefix <dir>    Directory to install the binary into (default: $HOME/.local/bin).
#   --bin-dir <dir>   Alias for --prefix.
#   --from-source     Build from this checkout instead of downloading a release.
#   -h, --help        Show this help and exit.
#
# Release mode downloads from:
#   https://github.com/matthewbmerino/agent-enclave/releases/download/v<ver>/agent-enclave-<ver>-macos-arm64.tar.gz
#   https://github.com/matthewbmerino/agent-enclave/releases/download/v<ver>/SHA256SUMS
#
# The tarball is verified against its own entry in SHA256SUMS before anything is
# installed. Any download or verification failure aborts the install.
#
# Requires macOS 13 or later on Apple Silicon. Uses only bash, curl, tar,
# shasum, install and mktemp.

set -euo pipefail

REPO_SLUG="matthewbmerino/agent-enclave"
PROG="agent-enclave"
DEFAULT_VERSION="1.0.0"
DEFAULT_BIN_DIR="${HOME}/.local/bin"

VERSION="${DEFAULT_VERSION}"
BIN_DIR="${DEFAULT_BIN_DIR}"
FROM_SOURCE=0
WORK_DIR=""

die() {
    printf 'install: error: %s\n' "$*" >&2
    exit 1
}

info() {
    printf 'install: %s\n' "$*"
}

usage() {
    printf '%s\n' \
        "Usage: ./scripts/install.sh [options]" \
        "" \
        "Options:" \
        "  --version <ver>   Release to install (default: ${DEFAULT_VERSION})." \
        "                    A leading \"v\" is accepted." \
        "  --prefix <dir>    Directory to install the binary into" \
        "                    (default: \$HOME/.local/bin)." \
        "  --bin-dir <dir>   Alias for --prefix." \
        "  --from-source     Build from this checkout instead of downloading a release." \
        "  -h, --help        Show this help and exit." \
        "" \
        "Release mode downloads agent-enclave-<ver>-macos-arm64.tar.gz and" \
        "SHA256SUMS from GitHub Releases, then verifies the tarball against" \
        "its SHA256SUMS entry before installing." \
        "" \
        "Requires macOS 13 or later on Apple Silicon."
}

cleanup() {
    if [ -n "${WORK_DIR}" ] && [ -d "${WORK_DIR}" ]; then
        rm -rf "${WORK_DIR}"
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Strip a single trailing slash so path comparisons and PATH checks behave.
normalize_dir() {
    local value="$1"
    while [ "${value}" != "/" ] && [ "${value%/}" != "${value}" ]; do
        value="${value%/}"
    done
    printf '%s' "${value}"
}

# Expand a leading ~/ that survived quoting on the command line.
expand_tilde() {
    local value="$1"
    case "${value}" in
        "~") printf '%s' "${HOME}" ;;
        \~/*) printf '%s' "${HOME}/${value#\~/}" ;;
        *) printf '%s' "${value}" ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || die "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --prefix)
            [ "$#" -ge 2 ] || die "--prefix requires a value"
            BIN_DIR="$2"
            shift 2
            ;;
        --prefix=*)
            BIN_DIR="${1#*=}"
            shift
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || die "--bin-dir requires a value"
            BIN_DIR="$2"
            shift 2
            ;;
        --bin-dir=*)
            BIN_DIR="${1#*=}"
            shift
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        *)
            printf 'install: error: unknown option: %s\n\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Accept "v1.2.3" as well as "1.2.3"; release URLs add the "v" themselves.
VERSION="${VERSION#v}"
case "${VERSION}" in
    "") die "version must not be empty" ;;
    *[!0-9A-Za-z._-]*) die "invalid version: ${VERSION}" ;;
esac

BIN_DIR="$(expand_tilde "${BIN_DIR}")"
BIN_DIR="$(normalize_dir "${BIN_DIR}")"
[ -n "${BIN_DIR}" ] || die "install directory must not be empty"
case "${BIN_DIR}" in
    /*) ;;
    *) BIN_DIR="${PWD}/${BIN_DIR}" ;;
esac

[ "$(uname -s)" = "Darwin" ] || die "this installer supports macOS only"
[ "$(uname -m)" = "arm64" ] || die "agent-enclave requires Apple Silicon (arm64); this machine reports $(uname -m)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

install_binary() {
    local source_path="$1"
    mkdir -p "${BIN_DIR}"
    install -m 0755 "${source_path}" "${BIN_DIR}/${PROG}"
    ln -sf "${PROG}" "${BIN_DIR}/enclave"
}

if [ "${FROM_SOURCE}" -eq 1 ]; then
    [ -x "${REPO_ROOT}/scripts/build.sh" ] || die "scripts/build.sh not found or not executable in ${REPO_ROOT}"
    info "building from source in ${REPO_ROOT}"
    ( cd "${REPO_ROOT}" && ./scripts/build.sh --clean )
    [ -f "${REPO_ROOT}/dist/${PROG}" ] || die "build succeeded but dist/${PROG} is missing"
    install_binary "${REPO_ROOT}/dist/${PROG}"
    SOURCE_DESCRIPTION="a local build of ${VERSION}"
else
    TARBALL="${PROG}-${VERSION}-macos-arm64.tar.gz"
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/v${VERSION}"

    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agent-enclave-install.XXXXXXXX")"

    info "downloading ${TARBALL}"
    curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' \
        -o "${WORK_DIR}/${TARBALL}" "${BASE_URL}/${TARBALL}" \
        || die "download failed: ${BASE_URL}/${TARBALL}"

    info "downloading SHA256SUMS"
    curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' \
        -o "${WORK_DIR}/SHA256SUMS" "${BASE_URL}/SHA256SUMS" \
        || die "download failed: ${BASE_URL}/SHA256SUMS"

    [ -s "${WORK_DIR}/SHA256SUMS" ] || die "SHA256SUMS is empty; refusing to install"

    # Pull out only the line for this tarball. A whole-file check would still
    # succeed when the entry we care about is absent, so match the name first.
    CHECK_LINE="$(awk -v name="${TARBALL}" '$2 == name || $2 == "*" name { print; exit }' "${WORK_DIR}/SHA256SUMS")"
    CHECK_LINE="${CHECK_LINE%$'\r'}"
    [ -n "${CHECK_LINE}" ] || die "SHA256SUMS does not list ${TARBALL}; refusing to install"

    read -r DIGEST _ <<< "${CHECK_LINE}"
    case "${DIGEST}" in
        *[!0-9A-Fa-f]*) die "SHA256SUMS entry for ${TARBALL} is not a hex digest; refusing to install" ;;
    esac
    [ "${#DIGEST}" -eq 64 ] || die "SHA256SUMS entry for ${TARBALL} is not a SHA-256 digest; refusing to install"

    printf '%s\n' "${CHECK_LINE}" > "${WORK_DIR}/verify.sha256"
    ( cd "${WORK_DIR}" && shasum -a 256 -c verify.sha256 ) \
        || die "checksum verification failed for ${TARBALL}; refusing to install"

    if tar -tzf "${WORK_DIR}/${TARBALL}" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        die "archive contains absolute or parent-relative paths; refusing to extract"
    fi

    mkdir -p "${WORK_DIR}/extract"
    tar -xzf "${WORK_DIR}/${TARBALL}" -C "${WORK_DIR}/extract" \
        || die "could not extract ${TARBALL}"

    BIN_SRC=""
    for candidate in \
        "${WORK_DIR}/extract/${PROG}" \
        "${WORK_DIR}/extract/${PROG}-${VERSION}-macos-arm64/${PROG}" \
        "${WORK_DIR}/extract"/*/"${PROG}"
    do
        if [ -f "${candidate}" ]; then
            BIN_SRC="${candidate}"
            break
        fi
    done
    [ -n "${BIN_SRC}" ] || die "archive does not contain a ${PROG} binary"

    install_binary "${BIN_SRC}"
    SOURCE_DESCRIPTION="release v${VERSION}"
fi

printf '\n'
info "installed ${PROG} to ${BIN_DIR}/${PROG} (${SOURCE_DESCRIPTION})"

case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        printf '\n'
        printf 'warning: %s is not on your PATH.\n' "${BIN_DIR}"
        printf 'Add it to your shell profile before running agent-enclave by name:\n'
        printf '\n'
        # shellcheck disable=SC2016  # $PATH is literal text for the user's profile
        printf '  export PATH="%s:$PATH"\n' "${BIN_DIR}"
        ;;
esac

printf '\n'
printf 'Next steps:\n'
printf '  1. enclave status\n'
printf '  2. enclave ssh keygen      # Secure Enclave SSH/Git signing\n'
printf '  3. enclave sudo status     # check Apple sudo_local Touch ID\n'
printf '  4. enclave agents setup    # optional AI-agent pre-tool hooks\n'
