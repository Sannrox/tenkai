#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  printf 'secret check failed: %s\n' "$1" >&2
  exit 1
}

path_ok=0
while IFS= read -r path; do
  [[ -n "$path" ]] || continue
  case "$path" in
    *.db | *.sqlite | *.sqlite3 | *.pem | *.p12 | *.pfx)
      printf 'tracked path looks like secret or local state: %s\n' "$path" >&2
      path_ok=1
      ;;
    */id_ed25519 | id_ed25519 | .tenkai-state/* | */.tenkai-state/* | .tenkai-dev-keys/* | */.tenkai-dev-keys/* | .tenkai-lab/* | */.tenkai-lab/*)
      printf 'tracked path looks like secret or local state: %s\n' "$path" >&2
      path_ok=1
      ;;
  esac
done < <(git ls-files)

if [[ "$path_ok" -ne 0 ]]; then
  exit 1
fi

# Every Tenkai token variable, by name: a new one is covered without an edit.
# `TENKAI_..._TOKEN_FILE=` names a path and does not match.
TOKEN_ASSIGNMENT='TENKAI_[A-Z0-9_]*TOKENS?='

# The same variables as a mapping key (`NAME: value`, `"NAME": "value"`) and as
# the name of a container environment entry (`name: NAME`, then `value: ...`).
# An unquoted key starts its line or a flow mapping, so prose does not match.
TOKEN_NAME='TENKAI_[A-Z0-9_]*TOKENS?'
MAPPING_KEY="(^|[{,])[[:space:]]*(-[[:space:]]+)?${TOKEN_NAME}[[:space:]]*:[[:space:]]+(.*)\$"
QUOTED_KEY="[\"']${TOKEN_NAME}[\"'][[:space:]]*:[[:space:]]*(.*)\$"
ENTRY_NAME="(^|[{,[:space:]-])[\"']?name[\"']?[[:space:]]*:[[:space:]]*[\"']?${TOKEN_NAME}[\"']?[[:space:]]*([,}#].*)?\$"
ENTRY_VALUE="^[[:space:]{,]*(-[[:space:]]+)?[\"']?value[\"']?[[:space:]]*:[[:space:]]*(.*)\$"

# Only these exact placeholder values may follow a Tenkai token assignment.
token_value_allowed() {
  local value="$1"
  case "$value" in
    replace-from-secret-store | inject-from-secret-store | load-from-secret-store | \
    '<load-from-secret-store>' | tenkai-local-management | lab-management-token | … | \
    'tke_...' | tenkai-runner | '{}' | '{"replace-from-secret-store":"prod"}')
      return 0
      ;;
  esac
  return 1
}

assignment_value() {
  local line="$1"
  local value
  value="$(printf '%s' "$line" | sed -nE "s/.*${TOKEN_ASSIGNMENT}[[:space:]]*//p")"
  value="${value%"${value##*[![:space:]]}"}"
  value="${value%,}"
  value="${value%;}"
  if [[ "$value" == \"*\" || "$value" == \'*\' ]]; then
    value="${value:1:${#value}-2}"
  elif [[ "$value" == '"' || "$value" == "'" ]]; then
    value=""
  fi
  printf '%s' "$value"
}

# The scalar that starts a mapping value: what the quotes hold, or the text up
# to a comment, a comma or a closing brace. Outside YAML and Markdown an
# unquoted value is code, not a literal, and yields nothing.
mapping_value() {
  local file="$1" value="$2"
  case "$value" in
    \"*) value="${value#\"}"; value="${value%%\"*}" ;;
    \'*) value="${value#\'}"; value="${value%%\'*}" ;;
    \$*) value="${value%%[[:space:]]#*}"; value="${value%"${value##*[![:space:]]}"}" ;;
    *)
      case "$file" in
        *.yml | *.yaml | *.md) ;;
        *) return 0 ;;
      esac
      value="${value%%[[:space:]]#*}"
      [[ "$value" == \#* || "$value" == '{}' ]] && value=""
      value="${value%%[,\}]*}"
      value="${value%"${value##*[![:space:]]}"}"
      ;;
  esac
  printf '%s' "$value"
}

# A reference passes; the default inside one (`${NAME:-default}`) is a value.
refuse_literal() {
  local file="$1" value="$2"
  if [[ "$value" == \$* ]]; then
    value="$(printf '%s' "$value" | sed -nE 's/^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$/\1/p')"
  fi
  [[ -z "$value" || "$value" == \$* ]] && return 0
  token_value_allowed "$value" || fail "literal Tenkai token in ${file}"
}

# Set while the last added line named a token variable whose value follows.
entry_open=0

scan_mapping() {
  local file="$1" rest="$2" open="$entry_open"
  entry_open=0
  [[ "$file" != scripts/validate-secrets.sh ]] || return 0
  if [[ "$rest" =~ $ENTRY_NAME ]]; then
    rest="${BASH_REMATCH[2]}"
    open=1
    [[ "$rest" =~ $ENTRY_VALUE ]] || entry_open=1
  fi
  if [[ "$open" -eq 1 && "$rest" =~ $ENTRY_VALUE ]]; then
    refuse_literal "$file" "$(mapping_value "$file" "${BASH_REMATCH[2]}")"
    return 0
  fi
  while [[ "$rest" =~ $QUOTED_KEY ]]; do
    rest="${BASH_REMATCH[1]}"
    refuse_literal "$file" "$(mapping_value "$file" "$rest")"
  done
  rest="$2"
  while [[ "$rest" =~ $MAPPING_KEY ]]; do
    rest="${BASH_REMATCH[3]}"
    refuse_literal "$file" "$(mapping_value "$file" "$rest")"
  done
}

scan_line() {
  local file="$1"
  local line="$2"
  local assignment value
  case "$file" in
    scripts/validate-secrets.sh) return 0 ;;
  esac
  printf '%s' "$line" | grep -Eq "$TOKEN_ASSIGNMENT" || return 0
  while IFS= read -r assignment; do
    [[ -n "$assignment" ]] || continue
    value="$(assignment_value "$assignment")"
    if [[ -z "$value" ]]; then
      continue
    fi
    refuse_literal "$file" "$value"
  done < <(printf '%s\n' "$line" | grep -oE "${TOKEN_ASSIGNMENT}[^[:space:]]*")
}

# Self-check on every run: only exact placeholders pass, so a real token
# that merely contains an allowed word is still flagged (#1342).
while IFS= read -r line; do
  (scan_line docs/self-check.md "$line") 2>/dev/null || fail "self-check: a placeholder was flagged: ${line}"
done <<'EOF'
TENKAI_MANAGEMENT_TOKEN='replace-from-secret-store'
TENKAI_RUNTIME_ENROLLMENT_TOKEN='tke_...'
TENKAI_RUNTIME_TOKENS='{}'
TENKAI_ENVIRONMENT_MANAGEMENT_TOKENS='{"replace-from-secret-store":"prod"}'
TENKAI_MANAGEMENT_TOKEN_FILE=/etc/tenkai/token
TENKAI_RUNTIME_PKCS11_TOKEN=tenkai-runner
EOF
while IFS= read -r line; do
  if (scan_line docs/self-check.md "$line") 2>/dev/null; then
    fail "self-check: a literal token passed: ${line}"
  fi
done <<'EOF'
TENKAI_RUNTIME_TOKEN=tk9f2c7a1e-secret-store-4b8d
TENKAI_RUNTIME_ENROLLMENT_TOKEN=tke_9f2c7a1e4b8d
TENKAI_RUNTIME_TOKENS='{"tk9f2c7a1e4b8d": "prod"}'
TENKAI_ENVIRONMENT_MANAGEMENT_TOKENS='{"tk9f2c7a1e4b8d":"prod"}'
TENKAI_GATE_TOKEN="tk9f2c7a1e4b8d"
EOF

scan_diff() {
  local diff="$1"
  [[ -n "$diff" ]] || return 0

  local file="" pem=0
  while IFS= read -r line; do
    case "$line" in
      @@*) entry_open=0 ;;
      +++\ *)
        entry_open=0
        file="${line#+++ }"
        # Every diff below pins b/, whatever diff.mnemonicPrefix or
        # diff.noprefix the local git config sets.
        file="${file#b/}"
        pem=0
        continue
        ;;
    esac
    if [[ "$line" == +-----BEGIN*PRIVATE\ KEY* ]]; then
      pem=1
      continue
    fi
    if [[ "$pem" -eq 1 ]]; then
      if [[ "$line" == +* ]] && printf '%s' "${line#+}" | grep -Eq '^[A-Za-z0-9+/=]{40,}$'; then
        fail "added private-key material in ${file}"
      fi
      if [[ "$line" != +* ]]; then
        pem=0
      fi
    fi
    if [[ "$line" == +* ]]; then
      scan_line "$file" "${line#+}"
      scan_mapping "$file" "${line#+}"
    fi
  done <<<"$diff"
}

# The same self-check for mappings. A container entry spans two added lines;
# `|` stands for the line break.
while IFS= read -r text; do
  (scan_diff "+++ b/self-check.yaml"$'\n'"+${text//|/$'\n+'}") 2>/dev/null \
    || fail "self-check: a placeholder mapping was flagged: ${text}"
done <<'EOF'
  TENKAI_MANAGEMENT_TOKEN: ${{ secrets.TENKAI_MANAGEMENT_TOKEN }}
  TENKAI_MANAGEMENT_TOKEN: replace-from-secret-store # from the store
  TENKAI_MANAGEMENT_TOKEN: "$TOKEN"
  TENKAI_MANAGEMENT_TOKEN: ${TENKAI_MANAGEMENT_TOKEN:-tenkai-local-management}
  TENKAI_RUNTIME_TOKENS: '{}'
  TENKAI_MANAGEMENT_TOKEN_FILE: /etc/tenkai/token
{"TENKAI_MANAGEMENT_TOKEN": "replace-from-secret-store", "OTHER": "x"}
Set TENKAI_MANAGEMENT_TOKEN: the server refuses to start without it.
- name: TENKAI_MANAGEMENT_TOKEN|  value: replace-from-secret-store
- name: TENKAI_MANAGEMENT_TOKEN|  valueFrom:|    secretKeyRef:
- name: TENKAI_MANAGEMENT_TOKEN|  valueFrom: x|- name: OTHER|  value: plain
EOF
while IFS= read -r text; do
  if (scan_diff "+++ b/self-check.yaml"$'\n'"+${text//|/$'\n+'}") 2>/dev/null; then
    fail "self-check: a literal token mapping passed: ${text}"
  fi
done <<'EOF'
  TENKAI_MANAGEMENT_TOKEN: tk9f2c7a1e4b8d
  TENKAI_MANAGEMENT_TOKEN: "tk9f2c7a1e4b8d" # not replace-from-secret-store
  TENKAI_RUNTIME_TOKENS: '{"tk9f2c7a1e4b8d":"prod"}'
- TENKAI_GATE_TOKEN: tk9f2c7a1e4b8d
  TENKAI_GATE_TOKEN: ${TENKAI_GATE_TOKEN:-tk9f2c7a1e4b8d}
{"TENKAI_MANAGEMENT_TOKEN":"$A","TENKAI_GATE_TOKEN":"tk9f2c7a1e4b8d"}
{TENKAI_MANAGEMENT_TOKEN: $A, TENKAI_GATE_TOKEN: tk9f2c7a1e4b8d}
env: {TENKAI_GATE_TOKEN: tk9f2c7a1e4b8d}
{"TENKAI_MANAGEMENT_TOKEN":"tk9f2c7a1e4b8d","OTHER":"x"}
- name: TENKAI_MANAGEMENT_TOKEN|  value: tk9f2c7a1e4b8d
- name: "TENKAI_MANAGEMENT_TOKEN" # hub|  value: "tk9f2c7a1e4b8d"
- {name: TENKAI_MANAGEMENT_TOKEN, value: tk9f2c7a1e4b8d}
{"name":"TENKAI_MANAGEMENT_TOKEN","value":"tk9f2c7a1e4b8d"}
EOF

base=""
for candidate in origin/main refs/remotes/origin/main main "${GITHUB_BASE_REF:-}"; do
  if [[ -n "$candidate" ]] && git rev-parse --verify "$candidate" >/dev/null 2>&1; then
    base="$candidate"
    break
  fi
done
if [[ -z "$base" ]]; then
  fail "no comparison base (need origin/main or GITHUB_BASE_REF) for secret diff scan"
fi
if [[ "$(git rev-parse "$base")" == "$(git rev-parse HEAD)" ]]; then
  if [[ -n "${GITHUB_EVENT_BEFORE:-}" && "${GITHUB_EVENT_BEFORE}" != 0000000000000000000000000000000000000000 ]]; then
    # The pushed range starts at the old tip. Scanning only HEAD^ would miss
    # every earlier commit in the push, so fetch the old tip or fail.
    if ! git rev-parse --verify "${GITHUB_EVENT_BEFORE}^{commit}" >/dev/null 2>&1; then
      git fetch --quiet --no-tags origin "${GITHUB_EVENT_BEFORE}" >/dev/null 2>&1 || true
    fi
    git rev-parse --verify "${GITHUB_EVENT_BEFORE}^{commit}" >/dev/null 2>&1 \
      || fail "push comparison revision ${GITHUB_EVENT_BEFORE} is not in this checkout and cannot be fetched"
    base="$GITHUB_EVENT_BEFORE"
  elif git rev-parse --verify HEAD^ >/dev/null 2>&1; then
    base="HEAD^"
  fi
fi
if [[ "$base" == "${GITHUB_EVENT_BEFORE:-}" ]]; then
  # A force-push's old tip need not be an ancestor; diff the two trees.
  committed="$(git diff --src-prefix=a/ --dst-prefix=b/ -U0 "${base}" HEAD)" || fail "cannot diff ${base} HEAD"
else
  committed="$(git diff --src-prefix=a/ --dst-prefix=b/ -U0 "${base}...HEAD")" || fail "cannot diff ${base}...HEAD"
fi
worktree="$(git diff --src-prefix=a/ --dst-prefix=b/ -U0)" || fail "cannot diff the working tree"
cached="$(git diff --src-prefix=a/ --dst-prefix=b/ --cached -U0)" || fail "cannot diff the index"
scan_diff "${committed}"$'\n'"${worktree}"$'\n'"${cached}"

printf 'secret path and diff checks ok\n'
