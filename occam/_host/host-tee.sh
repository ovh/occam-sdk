#!/usr/bin/env bash

#################################################################
# oCCAM Host Setup v1.0.0
#
# Purpose: one entry point to bring a bare TEE host's operating system to
#          what oCCAM needs, the BIOS excepted: an audit, and a
#          configuration that does what the audit says is left. It
#          reimplements nothing: it reads the CPU's vendor and calls the
#          platform's own script beside it.
#
#            AMD (SEV-SNP)
#              --audit      host-audit.sh, then host-snp.sh host check
#                           (what is left: TODO, REBOOT, BIOS, REFUSED)
#              --configure  host-snp.sh host prepare
#                           (kernel 6.11+, GRUB, swap off, AMDSEV's QEMU;
#                           then REBOOT NEEDED and the BIOS checklist, or,
#                           after the reboot, the audit and the kernel pin)
#            Intel (TDX)
#              --audit      host-audit.sh, then host-tdx.sh status
#              --configure  host-tdx.sh all --with-grub --with-swap-off
#                           (Intel's DCAP packages, the registration, the
#                           QGS and its watchdog, GRUB, swap off)
#
#            AMD (SEV-SNP), --openstack: an OpenStack Nova compute host
#            whose SEV-SNP guests Nova launches with the distribution's QEMU
#            and libvirt
#              --audit      host-audit.sh, then host-snp.sh openstack check
#              --configure  host-snp.sh openstack prepare
#                           (host prepare's steps without AMDSEV's QEMU, then
#                           the firmware copy and descriptor, /dev/sev's udev
#                           rule and AppArmor line, nova.conf's
#                           ram_allocation_ratio)
#            Intel, --openstack: refused (TDX on OpenStack Nova is not
#            supported)
#
#          Run --configure, reboot when it says so (setting the BIOS during
#          that reboot), then --configure again: every step is idempotent.
#
# Usage (the host, as root, from the directory holding these scripts):
#   sudo ./host-tee.sh --audit
#   sudo ./host-tee.sh --configure --dry-run
#   sudo ./host-tee.sh --configure
#   sudo ./host-tee.sh --audit --openstack
#   sudo ./host-tee.sh --configure --openstack --dry-run
#   ./host-tee.sh --self-test        (no root, no host)
#
# Options:
#   --openstack  an OpenStack Nova SEV-SNP compute host (AMD only)
#   --dry-run    with --configure: print the plan, change nothing
#   --print      print the commands this script would run, run none
#   --help, -h
#
# Never reboots, never touches the BIOS. The audit's full report is in
# OCCAM_AUDIT_LOG_DIR (default: log/ beside host-audit.sh); --configure's
# log in /var/log/occam/ (each script writes its own).
#
# Sourcing this file defines its functions and runs nothing.
#################################################################

set -euo pipefail
IFS=$'\n\t'

HOST_TEE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_TEE_FILE="${HOST_TEE_DIR}/$(basename "${BASH_SOURCE[0]}")"
# The name refusals carry, and the scripts it calls: the ones beside it,
# unless the caller names others (the source repository's operator entry
# point does).
HOST_TEE_NAME="${HOST_TEE_NAME:-host-tee}"
CPUINFO_FILE="${OCCAM_CPUINFO:-/proc/cpuinfo}"
AUDIT="${OCCAM_HOST_AUDIT:-${HOST_TEE_DIR}/host-audit.sh}"
SNP="${OCCAM_HOST_SNP:-${HOST_TEE_DIR}/host-snp.sh}"
TDX="${OCCAM_HOST_TDX:-${HOST_TEE_DIR}/host-tdx.sh}"

usage() { sed -n '4,/^#   --help, -h$/p' "$HOST_TEE_FILE" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die() { echo "${HOST_TEE_NAME}: $*" >&2; exit 1; }

# platform_of CPUINFO: "amd", "intel", or nothing.
platform_of() {
    case "$(awk -F'[[:space:]]*:[[:space:]]*' '$1 == "vendor_id" { print $2; exit }' "$1" 2>/dev/null)" in
        AuthenticAMD) echo amd ;;
        GenuineIntel) echo intel ;;
    esac
    return 0
}

# plan MODE PLATFORM DRY [openstack]: the commands, one a line, fields
# separated by a unit separator (0x1f) so that no argument is split.
plan() {
    local mode="$1" platform="$2" dry="$3" d=""
    [ "$dry" = true ] && d=$'--dry-run\x1f'
    case "${mode}:${platform}:${4:-}" in
        audit:amd:openstack)     printf 'bash\x1f%s\n' "$AUDIT"; printf 'bash\x1f%s\x1fopenstack\x1fcheck\n' "$SNP"; return 0 ;;
        configure:amd:openstack) printf 'bash\x1f%s\x1f%sopenstack\x1fprepare\n' "$SNP" "$d"; return 0 ;;
    esac
    case "${mode}:${platform}" in
        audit:amd)       printf 'bash\x1f%s\n' "$AUDIT"; printf 'bash\x1f%s\x1fhost\x1fcheck\n' "$SNP" ;;
        audit:intel)     printf 'bash\x1f%s\n' "$AUDIT"; printf 'bash\x1f%s\x1fstatus\n' "$TDX" ;;
        configure:amd)   printf 'bash\x1f%s\x1f%shost\x1fprepare\n' "$SNP" "$d" ;;
        configure:intel) printf 'bash\x1f%s\x1f%sall\x1f--with-grub\x1f--with-swap-off\n' "$TDX" "$d" ;;
    esac
}

# run_plan PLAN: each command in turn. The audit's verdict is its last
# line, not its status (it exits 0 on NOT READY and PARTIAL): its output is
# shown and read, and a run whose audit did not print `oCCAM READY` ends
# with status 1 once the report of what is left has followed. Any other
# step's failure stops the run with that step's status.
run_plan() {
    local line rc=0 audit_rc=0 cap="" not_ready=false
    local -a cmd
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a cmd <<< "$line"
        printf '\n\033[1m+ %s\033[0m\n' "$(IFS=' '; echo "${cmd[*]}")"
        if [ "$PRINT" = true ]; then continue; fi
        if [ "${cmd[1]}" = "$AUDIT" ]; then
            cap=$(mktemp)
            set +e; "${cmd[@]}" | tee "$cap"; audit_rc=${PIPESTATUS[0]}; set -e
            grep -q 'oCCAM READY' "$cap" || not_ready=true
            rm -f "$cap"
            continue
        fi
        set +e; "${cmd[@]}"; rc=$?; set -e
        if [ "$rc" -ne 0 ]; then return "$rc"; fi
    done <<< "$1"
    if [ "$audit_rc" -ne 0 ]; then return "$audit_rc"; fi
    if [ "$not_ready" = true ]; then return 1; fi
    return 0
}

# self_test: the plan for each platform and mode, the refusals, run_plan's
# rule; the script names read from AUDIT, SNP and TDX, so that a caller
# that names other scripts is tested with its own.
self_test() {
    local pass=0 fail=0 tmp out rc a s x
    a=$(basename "$AUDIT"); s=$(basename "$SNP"); x=$(basename "$TDX")
    t() { if [ "$1" = "$2" ]; then echo "  PASS $3"; pass=$((pass + 1)); else echo "  FAIL $3 (got '$1', want '$2')"; fail=$((fail + 1)); fi; }
    tmp=$(mktemp -d)
    printf 'processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 26\nmodel name\t: AMD EPYC 9135 16-Core Processor\n' > "$tmp/amd"
    printf 'processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel name\t: Intel(R) Xeon(R) Gold 6542Y\n' > "$tmp/intel"
    printf 'processor\t: 0\nvendor_id\t: HygonGenuine\n' > "$tmp/other"
    t "$(platform_of "$tmp/amd")" amd "platform: AuthenticAMD is amd"
    t "$(platform_of "$tmp/intel")" intel "platform: GenuineIntel is intel"
    t "$(platform_of "$tmp/other")" "" "platform: another vendor is none"
    t "$(platform_of "$tmp/none")" "" "platform: no cpuinfo is none"
    me() { # the colours stripped; the status the script's own
        local o r=0
        o=$(OCCAM_CPUINFO="$tmp/$1" bash "${HOST_TEE_SELF:-$HOST_TEE_FILE}" "${@:2}" 2>&1) || r=$?
        printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*m//g'
        return "$r"
    }
    out=$(me amd --audit --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${a}$" <<< "$out"):$(grep -c "${s} host check$" <<< "$out")" "0:1:1" "amd --audit: the audit, then host check"
    t "$(grep -n '+ ' <<< "$out" | head -n 1 | grep -c "$a")" 1 "amd --audit: the audit first"
    out=$(me amd --configure --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${s} host prepare$" <<< "$out"):$(grep -c "$a" <<< "$out")" "0:1:0" "amd --configure: host prepare alone"
    out=$(me amd --configure --dry-run --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${s} --dry-run host prepare$" <<< "$out")" "0:1" "amd --configure --dry-run: --dry-run handed on"
    out=$(me intel --audit --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${x} status$" <<< "$out")" "0:1" "intel --audit: the audit, then the TDX status"
    out=$(me intel --configure --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${x} all --with-grub --with-swap-off$" <<< "$out")" "0:1" "intel --configure: all, with grub and swap off"
    out=$(me other --audit --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c 'neither an AMD nor an Intel' <<< "$out")" "1:1" "another vendor refused"
    out=$(me amd --audit --configure --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c 'one of --audit or --configure' <<< "$out")" "1:1" "--audit and --configure together refused"
    out=$(me amd --print) && rc=0 || rc=$?
    t "$rc" 2 "no mode: the usage, exit 2"
    out=$(me amd --audit --dry-run --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c 'only with --configure' <<< "$out")" "1:1" "--dry-run with --audit refused"
    out=$(me amd --audit --openstack --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${a}$" <<< "$out"):$(grep -c "${s} openstack check$" <<< "$out"):$(grep -c 'host check' <<< "$out")" "0:1:1:0" "amd --audit --openstack: the audit, then openstack check"
    t "$(grep -n '+ ' <<< "$out" | head -n 1 | grep -c "$a")" 1 "amd --audit --openstack: the audit first"
    out=$(me amd --openstack --configure --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${s} openstack prepare$" <<< "$out"):$(grep -c 'host prepare' <<< "$out")" "0:1:0" "amd --configure --openstack: openstack prepare alone (the flag anywhere)"
    out=$(me amd --configure --openstack --dry-run --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c "${s} --dry-run openstack prepare$" <<< "$out"):$(grep -c 'openstack$' <<< "$(head -n 1 <<< "$out")")" "0:1:1" "amd --configure --openstack --dry-run: --dry-run handed on, the flag said"
    out=$(me intel --audit --openstack --print) && rc=0 || rc=$?
    t "${rc}:$(grep -c 'TDX on Nova is' <<< "$out"):$(grep -c "$x" <<< "$out")" "1:1:0" "intel --openstack refused, with the reason, before anything"
    out=$(me amd --audit --print) && rc=0 || rc=$?
    t "$(grep -c openstack <<< "$out")" 0 "amd --audit without the flag: nothing of openstack"
    out=$(me amd --bogus) && rc=0 || rc=$?
    t "${rc}:$(grep -c 'unknown option' <<< "$out")" "1:1" "an unknown option refused"
    # run_plan: the audit's own status never stops the report; another step's does.
    PRINT=false
    local fa="$tmp/fake-audit.sh" fs="$tmp/fake-snp.sh"
    printf 'echo audit-ran; exit 1\n' > "$fa"; printf 'echo snp-ran "$@"; exit 0\n' > "$fs"
    out=$( AUDIT="$fa"; run_plan "$(printf 'bash\x1f%s\nbash\x1f%s\x1fhost\x1fcheck\n' "$fa" "$fs")" 2>&1 ) && rc=0 || rc=$?
    t "$(grep -c audit-ran <<< "$out"):$(grep -c 'snp-ran host check' <<< "$out")" "1:1" "run_plan: the report follows an audit that says NOT READY"
    t "$rc" 1 "run_plan: an audit's own failure is the run's status"
    # The verdict line, not the audit's status (0 on NOT READY and PARTIAL).
    local verdict
    for verdict in "oCCAM NOT READY - TDX available, 1 check(s) failed:1" "oCCAM PARTIAL - TEE device not yet available:1" \
                   "oCCAM READY - TEE type: TDX:0"; do
        printf 'echo "  %s"; exit 0\n' "${verdict%:*}" > "$fa"; printf 'echo tdx-ran "$@"; exit 0\n' > "$fs"
        out=$( AUDIT="$fa"; run_plan "$(printf 'bash\x1f%s\nbash\x1f%s\x1fstatus\n' "$fa" "$fs")" 2>&1 ) && rc=0 || rc=$?
        t "${rc}:$(grep -c 'tdx-ran status' <<< "$out"):$(grep -c "${verdict%:*}" <<< "$out")" "${verdict##*:}:1:1" \
          "run_plan: '${verdict%% -*}' (audit exit 0): status ${verdict##*:}, the report shown and followed"
    done
    printf 'echo audit-ran; exit 1\n' > "$fa"; printf 'echo snp-failed; exit 3\n' > "$fs"
    out=$( AUDIT="$fa"; run_plan "$(printf 'bash\x1f%s\x1fhost\x1fprepare\nbash\x1f%s\n' "$fs" "$fa")" 2>&1 ) && rc=0 || rc=$?
    t "${rc}:$(grep -c audit-ran <<< "$out")" "3:0" "run_plan: a failing step stops the run with its status"
    t "$(grep -vE '^[[:space:]]*#' "$HOST_TEE_FILE" | grep -cE '(^|[;&|[:space:]])(reboot|shutdown)([[:space:]]|$)')" 0 "never reboots"
    rm -rf "$tmp"
    echo; echo "${pass} passed, ${fail} failed"
    [ "$fail" -eq 0 ]
}

MODE=""; DRY=false; PRINT=false; OPENSTACK=false
main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --audit|--configure)
                [ -z "$MODE" ] || die "one of --audit or --configure, not both"
                MODE=${1#--} ;;
            --dry-run) DRY=true ;;
            --openstack) OPENSTACK=true ;;
            --print) PRINT=true ;;
            --self-test) self_test; exit $? ;;
            --help|-h) usage 0 ;;
            *) die "unknown option: $1 (--audit | --configure [--dry-run], [--openstack])" ;;
        esac
        shift
    done
    [ -n "$MODE" ] || usage 2
    [ "$DRY" != true ] || [ "$MODE" = configure ] || die "--dry-run only with --configure (--audit changes nothing)"
    local platform
    platform=$(platform_of "$CPUINFO_FILE")
    [ -n "$platform" ] || die "${CPUINFO_FILE}: neither an AMD nor an Intel CPU: no TEE host oCCAM supports"
    [ "$OPENSTACK" != true ] || [ "$platform" = amd ] \
        || die "--openstack on an Intel CPU: an OpenStack Nova compute host is supported on AMD SEV-SNP only; TDX on Nova is not supported"
    if [ "$PRINT" != true ] && [ "$DRY" != true ] && [ "$(id -u)" -ne 0 ]; then
        die "run as root: sudo $0 --${MODE}$( [ "$OPENSTACK" = true ] && echo ' --openstack')"
    fi
    # The commands the platform scripts' messages name: this entry point's.
    export OCCAM_HOST_AUDIT_CMD="${OCCAM_HOST_AUDIT_CMD:-sudo $0 --audit}"
    export OCCAM_HOST_CONFIGURE_CMD="${OCCAM_HOST_CONFIGURE_CMD:-sudo $0 --configure}"
    echo "oCCAM host setup - $(hostname 2>/dev/null || echo host) - ${platform} - --${MODE}$( [ "$DRY" = true ] && echo ' --dry-run')$( [ "$OPENSTACK" = true ] && echo ' --openstack')"
    run_plan "$(plan "$MODE" "$platform" "$DRY" "$( [ "$OPENSTACK" = true ] && echo openstack)")"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
