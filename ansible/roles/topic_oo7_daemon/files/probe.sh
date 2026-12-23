#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# probe.sh — read-only diagnostics for topic_oo7_daemon.
#
# Prints the state this role manages without judging it, for both layers:
#   layer 1  package and vendor-unit sandbox lines, the system-wide
#            user-unit drop-in (mode, owner, context, matchpathcon
#            expectation);
#   layer 2  the executable's context and matchpathcon expectation, the
#            nnp_transition rule in the loaded policy, and whether the
#            target domain is permissive.
# It also prints the caller's SELinux context and — from the operator's
# session — the merged drop-in list, the effective sandbox directives, the
# daemon's runtime identity and domain, the pam_oo7 socket and the login
# collection lock state. From a role-switched sysadm_t context the session
# block is replaced by a count of denial records of the dedicated domain
# family since boot.
#
# The probe starts no unit and runs no canary (the canary lives in
# verify.sh); it performs no state change.
#
# Usage: bash probe.sh
#
# Exit codes:
#   0  always on completion (observed state never fails the probe)
#   2  invocation error (missing required tool)

set -euo pipefail

readonly PKG="oo7-daemon"
readonly UNIT="oo7-daemon.service"
readonly VENDOR_UNIT="/usr/lib/systemd/user/${UNIT}"
readonly DROPIN_DIR="/etc/systemd/user/${UNIT}.d"
readonly DROPIN_FILE="${DROPIN_DIR}/50-confined-user-no-mountns.conf"
readonly COLLECTION_PATH="/org/freedesktop/secrets/collection/login"
readonly BINARY="/usr/libexec/oo7-daemon"
readonly LOGIN_DOMAIN="staff_t"
readonly TARGET_DOMAIN="staff_gkeyringd_t"
readonly SOCKET_NAME="oo7-pam.sock"
readonly -a TRACKED_DIRECTIVES=(
  PrivateTmp
  PrivateDevices
  ProtectSystem
  ProtectKernelTunables
  ProtectKernelModules
  ProtectControlGroups
  PrivateNetwork
  PrivateUsers
  ProtectClock
  NoNewPrivileges
  MemoryDenyWriteExecute
)

require_tool() {
  local tool="$1"
  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf 'probe: required tool not found: %s\n' "${tool}" >&2
    exit 2
  fi
}

section() {
  printf -- '--- %s ---\n' "$1"
}

current_type() {
  local ctx
  ctx="$(id -Z 2>/dev/null || true)"
  if [[ "${ctx}" =~ ^[^:]*:[^:]*:([^:]*): ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf 'unknown\n'
  fi
}

show_prop() {
  systemctl --user show -p "$1" --value "${UNIT}" 2>/dev/null \
    || printf '(unreadable)\n'
}

probe_package() {
  section "package and vendor unit"
  rpm -q "${PKG}" 2>&1 || true
  if [[ -r "${VENDOR_UNIT}" ]]; then
    local d
    for d in "${TRACKED_DIRECTIVES[@]}"; do
      grep -E "^${d}=" "${VENDOR_UNIT}" || printf '%s (absent)\n' "${d}"
    done
  else
    printf '%s not readable\n' "${VENDOR_UNIT}"
  fi
}

probe_path() {
  local path="$1" mode="$2"
  if [[ -e "${path}" ]]; then
    stat -c '%a %U:%G %C %n' "${path}" 2>&1 || true
    printf 'matchpathcon -m %s: ' "${mode}"
    matchpathcon -n -m "${mode}" "${path}" 2>&1 || true
  else
    printf '%s absent\n' "${path}"
  fi
}

probe_dropin() {
  section "layer 1: system-wide user-unit drop-in"
  probe_path "${DROPIN_DIR}" dir
  probe_path "${DROPIN_FILE}" file
  if [[ -r "${DROPIN_FILE}" ]]; then
    grep -vE '^#' "${DROPIN_FILE}" || true
  fi
}

probe_domain() {
  section "layer 2: dedicated SELinux domain"
  printf 'file type: %s\n' \
    "$(LC_ALL=C stat -c '%F' "${BINARY}" 2>&1 || true)"
  probe_path "${BINARY}" file
  local out rc=0
  if command -v sesearch >/dev/null 2>&1; then
    out="$(sesearch -A -s "${LOGIN_DOMAIN}" -t "${TARGET_DOMAIN}" \
      -c process2 -p nnp_transition 2>&1)" || rc=$?
    if (( rc != 0 )); then
      printf 'nnp_transition rule: sesearch failed (rc=%s)\n' "${rc}"
    elif [[ "${out}" == *nnp_transition* ]]; then
      printf 'nnp_transition rule: %s\n' "${out}"
    else
      printf 'nnp_transition rule: absent\n'
    fi
  else
    printf 'nnp_transition rule: sesearch not available\n'
  fi
  rc=0
  if command -v seinfo >/dev/null 2>&1; then
    out="$(seinfo --permissive 2>&1)" || rc=$?
    if (( rc != 0 )); then
      printf '%s: seinfo failed (rc=%s)\n' "${TARGET_DOMAIN}" "${rc}"
    elif [[ "${out}" =~ (^|[[:space:]])${TARGET_DOMAIN}($|[[:space:]]) ]]; then
      printf '%s: permissive\n' "${TARGET_DOMAIN}"
    else
      printf '%s: enforcing\n' "${TARGET_DOMAIN}"
    fi
  else
    printf '%s: seinfo not available\n' "${TARGET_DOMAIN}"
  fi
}

probe_session() {
  section "user manager view (operator session)"
  if ! systemctl --user show-environment >/dev/null 2>&1; then
    printf 'no user manager reachable from this context\n'
    return 0
  fi
  printf 'DropInPaths=%s\n' "$(show_prop DropInPaths)"
  local d
  for d in "${TRACKED_DIRECTIVES[@]}"; do
    printf '%s=%s\n' "${d}" "$(show_prop "${d}")"
  done
  printf 'ActiveState=%s\n' "$(show_prop ActiveState)"
  printf 'Result=%s\n' "$(show_prop Result)"
  local pid
  pid="$(show_prop MainPID)"
  printf 'MainPID=%s\n' "${pid}"
  if [[ "${pid}" =~ ^[1-9][0-9]*$ && -d "/proc/${pid}" ]]; then
    printf 'context=%s\n' \
      "$(tr -d '\0' <"/proc/${pid}/attr/current" 2>/dev/null || true)"
    printf 'uid_map=%s (caller %s)\n' \
      "$(tr -s ' ' <"/proc/${pid}/uid_map" 2>/dev/null || true)" \
      "$(tr -s ' ' </proc/self/uid_map 2>/dev/null || true)"
    grep -E '^(NoNewPrivs|Seccomp|CapEff):' "/proc/${pid}/status" \
      2>/dev/null || true
  fi
  local sock="${XDG_RUNTIME_DIR:-/run/user/${UID}}/${SOCKET_NAME}"
  if [[ -S "${sock}" ]]; then
    printf '%s: %s\n' "${sock}" "$(stat -c '%C' "${sock}" 2>&1 || true)"
  else
    printf '%s absent\n' "${sock}"
  fi
  printf 'login collection Locked: '
  busctl --user get-property org.freedesktop.secrets "${COLLECTION_PATH}" \
    org.freedesktop.Secret.Collection Locked 2>&1 || true
}

probe_avc() {
  section "denial records of the dedicated domain family since boot (sysadm_t)"
  if ! command -v ausearch >/dev/null 2>&1; then
    printf 'ausearch not available\n'
    return 0
  fi
  local out rc=0 count=0 line
  out="$(ausearch -m AVC,USER_AVC,SELINUX_ERR -ts boot 2>&1)" || rc=$?
  if (( rc != 0 )) && [[ "${out}" != *"<no matches>"* ]]; then
    printf 'ausearch failed (rc=%s)\n' "${rc}"
    return 0
  fi
  while IFS= read -r line; do
    if [[ "${line}" == *gkeyringd* || "${line}" == *nnp_transition* \
          || "${line}" == *'comm="(oo7-daemon)"'* ]]; then
      count=$(( count + 1 ))
    fi
  done <<<"${out}"
  printf 'records=%s (includes any records from before the last login)\n' \
    "${count}"
}

main() {
  require_tool id
  require_tool rpm
  require_tool stat
  require_tool grep
  require_tool matchpathcon
  require_tool systemctl
  printf '=== probe: %s ===\n' "${UNIT}"
  section "caller"
  id -Z 2>/dev/null || printf '(no SELinux context)\n'
  probe_package
  probe_dropin
  probe_domain
  if [[ "$(current_type)" == "sysadm_t" ]]; then
    probe_avc
  else
    probe_session
  fi
  printf -- '--- end of probe ---\n'
}

main "$@"
