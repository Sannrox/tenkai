# Download pinned tool binaries. Source it: scripts/check-workflows.sh and
# scripts/validate-unused-dependencies.sh use it.
# shellcheck shell=bash

PINNED_TOOLS_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/tenkai-pinned-tools"

pinned_tool_fail() {
  printf 'pinned-tool: %s\n' "$1" >&2
  exit 1
}

pinned_tool_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# pinned_tool <name> <version> <url> <sha256>: print the path of the verified
# binary <name> from the .tar.gz at <url>, downloading it once per version.
# Downloads into a private temp dir and renames into place, so concurrent runs
# never see a partial or unverified binary.
pinned_tool() {
  local name="$1" version="$2" url="$3" want="$4" dir="${PINNED_TOOLS_CACHE}/${1}-${2}" tmp got
  if [[ ! -x "${dir}/${name}" ]]; then
    mkdir -p "$PINNED_TOOLS_CACHE"
    tmp="$(mktemp -d "${PINNED_TOOLS_CACHE}/.${name}.XXXXXX")"
    curl -fsSL --retry 3 -o "${tmp}/archive.tar.gz" "$url" || { rm -rf "$tmp"; pinned_tool_fail "cannot download ${url}"; }
    got="$(pinned_tool_sha256 "${tmp}/archive.tar.gz")"
    [[ "$got" == "$want" ]] || { rm -rf "$tmp"; pinned_tool_fail "${name} ${version} checksum ${got} does not match the pin ${want}"; }
    tar -xzf "${tmp}/archive.tar.gz" -C "$tmp" "$name" || { rm -rf "$tmp"; pinned_tool_fail "cannot unpack ${name}"; }
    mkdir -p "${tmp}/out" && mv "${tmp}/${name}" "${tmp}/out/${name}"
    mv "${tmp}/out" "$dir" 2>/dev/null || [[ -x "${dir}/${name}" ]] || { rm -rf "$tmp"; pinned_tool_fail "cannot install ${name} into ${dir}"; }
    rm -rf "$tmp"
  fi
  printf '%s\n' "${dir}/${name}"
}
