#!/usr/bin/env bash

#################################################################
# oCCAM TDX Host Configuration v1.0.0
#
# Purpose: make an Intel host able to hand its TDs a quote - the Intel
#          DCAP packages, the platform's registration with Intel, the
#          QPL's collateral source, the Quote Generation Service - and
#          say, read-only, where a host stands.
#
# Subcommands:
#   status              read-only: CPU and KVM, packages, registration,
#                       QGS (unit, vsock port), QCNL source, running TDs
#                       and the QGS port each was given, the TDX MSRs and
#                       the running command line, and (as root) the QGS's
#                       last PCK certificate request - a FAIL naming
#                       `systemctl restart qgsd` when Intel PCS refused it
#                       for a zero PPID (every quote then fails)
#   install             Intel's apt repository, then tdx-qgs,
#                       libsgx-dcap-default-qpl, sgx-ra-service and
#                       (Ubuntu's) msr-tools - simulated first; refused if
#                       the simulation would upgrade, reinstall or remove
#                       anything; then the memlock limit,
#                       /etc/security/limits.d/99-tdx-memlock.conf
#                       (unlimited), written when it differs
#   swap-off            (opt-in) swapoff -a, and each active swap line of
#                       /etc/fstab commented out, the file kept first
#                       (fstab.occam-before-swap-off-<UTC>)
#   register            run the registration agent (mpa_registration_tool)
#                       and read the UEFI status it leaves
#   qcnl --pcs          the QPL fetches PCK certificates and collateral
#                       from Intel PCS directly (Intel: testing only)
#   qcnl --pccs URL     ... from a PCCS (Intel: required in production)
#   qgs                 restart qgsd on the transport qgs.conf names, and
#                       require it: the Unix socket exists, or qgs listens
#                       on the vsock port
#   qgs --unix          QGS on its Unix socket (Intel's default), port line
#                       commented out; QEMU then takes
#                       {"type":"unix","path":"/var/run/tdx-qgs/qgs.socket"}
#   qgs --vsock PORT    QGS on vsock PORT instead (the two are exclusive);
#                       QEMU then takes {"type":"vsock","cid":"2","port":"PORT"}
#   grub                (opt-in) /etc/default/grub's command line for TDX:
#                       `nohibernate kvm_intel.tdx=1` in
#                       GRUB_CMDLINE_LINUX_DEFAULT, `iommu=pt` removed from
#                       GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT;
#                       the file kept first (grub.occam-before-tdx-<UTC>),
#                       then update-grub. Refused when a file of
#                       /etc/default/grub.d sets either line (it would win)
#                       or a line is not one plain double-quoted value.
#                       Never reboots: says REBOOT NEEDED when the running
#                       kernel's command line differs. Nothing written when
#                       the file already holds both and no iommu=pt.
#   all                 install, register, qcnl --pcs, qgs, then
#                       qgs-watchdog install, status; with --with-swap-off,
#                       swap-off too and with --with-grub, grub too, both
#                       after install and before register (so that a
#                       registration the BIOS stops still leaves the
#                       command line written); with --with-kernel-pin,
#                       kernel-pin hold too
#   kernel-pin status|hold|release
#                       (opt-in) the running kernel held: apt-mark hold on
#                       its packages and metapackages, and an
#                       unattended-upgrades blacklist in
#                       /etc/apt/apt.conf.d/52occam-kernel-pin; release
#                       undoes exactly what hold did; status is read-only.
#                       Refused while a newer kernel is installed. Never
#                       reboots
#   qgs-watchdog check [--pid PID]
#                       read-only (root, for the journal): what the watchdog
#                       would do now, from the running qgsd's journal, or
#                       from that of the qgsd process PID, past or present;
#                       exit 0 when it would leave qgsd alone, 1 when it
#                       would restart it, 2 when it cannot tell
#   qgs-watchdog run    restart qgsd when its last PCK certificate request
#                       since it started was refused 400 for a zero PPID,
#                       at most once per 10 minutes, the reason logged;
#                       silent when qgsd is healthy - what the watchdog's
#                       timer runs every minute
#   qgs-watchdog install
#                       copy this file to /usr/local/lib/occam/, write
#                       occam-qgs-watchdog.service and .timer (every
#                       minute) in /etc/systemd/system, start the timer;
#                       again after this file changes. --dry-run prints them
#   qgs-watchdog remove the timer stopped, the units, the copy and the
#                       watchdog's state directory gone; qgsd left as it is
#   self-test           the parsers on recorded lines (in the source
#                       repository only)
#
# Options (anywhere on the line):
#   --dry-run           print every command that would change the host;
#                       change nothing. status runs as usual.
#   --suite NAME        Intel repository suite (default: from the host's
#                       VERSION_CODENAME - resolute on 26.04, noble on 24.04
#                       and on an interim release; see below)
#   --with-grub         `all` runs `grub` too
#   --with-kernel-pin   `all` runs `kernel-pin hold` too
#   --with-swap-off     `all` runs `swap-off` too
#   --help, -h
#
# Usage (TDX host, as root; host-tee.sh --audit and --configure call it):
#   sudo ./host-tdx.sh status
#   sudo ./host-tdx.sh --dry-run all
#   sudo ./host-tdx.sh all
#
# The suite: Intel publishes its repository per Ubuntu LTS (noble,
# resolute) and not for the interim releases (questing, 25.10, answers
# 404). So resolute on 26.04, noble on 24.04 and on an interim release
# (packages built against the older glibc run on the newer one; the
# reverse is not guaranteed).
#
# What this does NOT do: it never reboots, never starts or stops a TD or
# any VM, never touches the BIOS, installs no PCCS, and never turns the
# swap off unless asked (swap-off, --with-swap-off) or loads the msr module.
# A host whose BIOS has TDX off is reported by status (the MSRs, read with
# msr-tools when installed) and left as it is; a command line without
# kvm_intel.tdx=1 is reported by status and changed only by `grub`. The
# watchdog restarts qgsd and nothing else, never starts a qgsd that is not
# running, and never restarts it for any answer but Intel PCS's 400 to a
# zero PPID.
#
# Every changing step's output is shown live and written whole to
# /var/log/occam/tdx-host-<UTC>.log; the run stops at the first failure and
# ends with a summary table. `qgs-watchdog check` and `run` write no log
# file and print no table: `run` logs through logger, under the identifier
# occam-qgs-watchdog (journalctl -t occam-qgs-watchdog).
#
# Sourcing this file defines its functions and runs nothing.
#################################################################

set -euo pipefail
IFS=$'\n\t'

readonly VERSION="1.0.0"
readonly INTEL_REPO="https://download.01.org/intel-sgx/sgx_repo/ubuntu"
readonly INTEL_KEY_URL="${INTEL_REPO}/intel-sgx-deb.key"
readonly INTEL_KEYRING="/etc/apt/keyrings/intel-sgx-keyring.asc"
# The fingerprint of Intel's apt signing key ("Intel(R) Software Development
# Products"), pinned: the key INTEL_KEY_URL serves is refused unless it is
# this one key. Read on the key the repository serves and on
# keyserver.ubuntu.com, which agree. A key Intel extends keeps it; a key
# Intel replaces is refused until this line moves.
readonly INTEL_KEY_FPR="150434D1488BF80308B69398E5C7F0FA1C6C6C3C"  # gitleaks:allow (a public key's fingerprint)
readonly INTEL_LIST="/etc/apt/sources.list.d/intel-sgx.list"
# msr-tools (Ubuntu's): status reads the seven TDX MSR fields
# with its rdmsr; installed with Intel's packages, simulated with them.
readonly PACKAGES=(tdx-qgs libsgx-dcap-default-qpl sgx-ra-service msr-tools)
readonly QCNL_CONF="/etc/sgx_default_qcnl.conf"
readonly QGS_CONF="/etc/qgs.conf"
readonly MPA_LOG="/var/log/mpa_registration.log"
readonly INTEL_PCS_URL="https://api.trustedservices.intel.com/sgx/certification/v4/"
readonly EFIVARS="/sys/firmware/efi/efivars"
# Where QGS listens when qgs.conf names no port. QGS 1.27 uses a Unix
# socket by default and vsock only when `port = N` is uncommented (its own
# log says "socket based communication ... Use unix socket:
# /var/run/tdx-qgs/qgs.socket"). Not vsock 4050, the port Canonical's
# run_td.sh gives QEMU: a TD asking vsock 4050 of a QGS on its Unix socket
# never gets a quote.
readonly QGS_SOCKET="/var/run/tdx-qgs/qgs.socket"
# The QGS watchdog: the copy its units run (and the name an earlier
# version gave that copy, removed by install and remove), their name and
# directory, its own state directory - not /var/lib/occam, the agent's home,
# which the agent's uninstaller deletes - holding the time of its
# last restart and the last warning it logged, and the least time between
# two restarts: a new qgsd refused the same way is not restarted every
# minute.
readonly QGS_WATCHDOG_BIN="/usr/local/lib/occam/host-tdx.sh"
readonly QGS_WATCHDOG_OLD_BIN="/usr/local/lib/occam/6_HOST_TEE_TDX.sh"
readonly QGS_WATCHDOG_UNIT="occam-qgs-watchdog"
readonly SYSTEMD_UNIT_DIR="/etc/systemd/system"
readonly QGS_WATCHDOG_STATE_DIR="/var/lib/occam-qgs-watchdog"
readonly QGS_WATCHDOG_LAST_RESTART="${QGS_WATCHDOG_STATE_DIR}/last-restart"
readonly QGS_WATCHDOG_LAST_WARNING="${QGS_WATCHDOG_STATE_DIR}/last-warning"
readonly QGS_WATCHDOG_MIN_INTERVAL=600

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

DRY_RUN=false
# Empty until --suite or the host's VERSION_CODENAME sets it (main).
SUITE=""
WITH_GRUB=false
WITH_KERNEL_PIN=false
WITH_SWAP_OFF=false
# The memlock limit file install writes, and the fstab swap-off edits (a
# test points them elsewhere).
MEMLOCK_FILE="${OCCAM_MEMLOCK_FILE:-/etc/security/limits.d/99-tdx-memlock.conf}"
FSTAB_FILE="${OCCAM_FSTAB:-/etc/fstab}"
# The files `grub` edits and reads (a test points them elsewhere).
GRUB_DEFAULT_FILE="${OCCAM_GRUB_DEFAULT:-/etc/default/grub}"
GRUB_D_DIR="${OCCAM_GRUB_D_DIR:-/etc/default/grub.d}"
OS_RELEASE_FILE="${OCCAM_OS_RELEASE:-/etc/os-release}"
# msr-tools' reader, and CPU 0's MSR device (status reads both).
RDMSR="${OCCAM_RDMSR:-rdmsr}"
MSR_DEV="${OCCAM_MSR_DEV:-/dev/cpu/0/msr}"
LOG_FILE=""

print_section() { echo -e "\n${BOLD}${BLUE}=== $1 ===${NC}\n"; }
print_info()    { echo -e "${BLUE}[i]${NC} $*"; }
print_success() { echo -e "${GREEN}[+]${NC} $*"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $*"; }
print_error()   { echo -e "${RED}[x]${NC} $*"; }
die()           { print_error "$*"; exit 1; }

usage() { awk 'NR >= 4 && /^#{20}/ { exit } NR >= 4' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

# plan LINE...: under --dry-run, the shell commands a step stands for -
# a function name alone says nothing to the reader of a plan.
plan() {
    [ "$DRY_RUN" = true ] || return 0
    local l
    for l in "$@"; do echo -e "    ${YELLOW}${l}${NC}"; done
}

#################################################################
# Parsers - pure functions over text, exercised by the self-test on lines
# read on a TDX host
#################################################################

# reg_status_from_od "OD LINE": whether the SgxRegistrationStatus UEFI
# variable says the platform is registered. An efivar file is 4 attribute
# bytes, then the variable: Version (2), Size (2), Status (1, bit 0 =
# registration complete). Read on a TDX host: "07 00 00 00 01 00 03 00 02
# 00 00" before the registration agent ran, "... 03 00 00" after it logged
# "PLATFORM_ESTABLISHMENT ... passed successfully". Prints complete,
# pending or unknown.
reg_status_from_od() {
    local bytes
    bytes=$(printf '%s\n' "$1" | awk '{ for (i = 2; i <= NF; i++) print $i }' | tr '\n' ' ')
    local -a b
    IFS=' ' read -r -a b <<< "$bytes"
    if [ "${#b[@]}" -lt 9 ] || ! [[ "${b[8]}" =~ ^[0-9a-fA-F]{2}$ ]]; then
        echo unknown; return 0
    fi
    if (( (16#${b[8]} & 1) == 1 )); then echo complete; else echo pending; fi
}

# qcnl_pccs_url FILE: the pccs_url the QPL reads, or nothing. The file is
# JSON with // comments, so it is read by line, not parsed.
qcnl_pccs_url() {
    [ -f "$1" ] || return 0
    grep -v '^[[:space:]]*//' "$1" \
        | sed -n -E 's/.*"pccs_url"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' | head -n 1
}

# qcnl_set_pccs_url FILE URL: rewrite the pccs_url value in place, nothing
# else. Fails when the file has no pccs_url line to rewrite.
qcnl_set_pccs_url() {
    local file="$1" url="$2"
    grep -q '"pccs_url"' "$file" || { echo "no pccs_url in ${file}" >&2; return 1; }
    sed -i -E "s#(\"pccs_url\"[[:space:]]*:[[:space:]]*\")[^\"]*(\")#\1${url}\2#" "$file"
}

# qgs_transport FILE: where qgs.conf makes QGS listen - "vsock N" when a
# `port = N` line is not commented out, "unix <socket>" otherwise.
qgs_transport() {
    local p=""
    if [ -f "$1" ]; then
        p=$(sed -n -E 's/^[[:space:]]*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$1" | head -n 1 || true)
    fi
    if [ -n "$p" ]; then echo "vsock ${p}"; else echo "unix ${QGS_SOCKET}"; fi
}

# qgs_set_transport FILE unix|PORT: comment the port line out, or set it.
# Fails when the file has no port line, commented or not, to work on.
qgs_set_transport() {
    local file="$1" want="$2"
    grep -q -E '^[[:space:]]*#?[[:space:]]*port[[:space:]]*=' "$file" || { echo "no port line in ${file}" >&2; return 1; }
    if [ "$want" = unix ]; then
        sed -i -E 's/^[[:space:]]*port[[:space:]]*=/#port =/' "$file"
    else
        sed -i -E "s/^[[:space:]]*#?[[:space:]]*port[[:space:]]*=.*/port = ${want}/" "$file"
    fi
}

# vsock_listeners "SS OUTPUT": "PORT PROCESS" for every LISTEN at CID 2 (the
# host), from `ss --vsock -lpn`. A listener there need not be QGS: on a
# host running multipass, "2:31893 ... users:(("lxd",pid=3530619,fd=24))"
# is LXD's.
vsock_listeners() {
    printf '%s\n' "$1" | awk '$2 == "LISTEN" {
        split($5, a, ":"); if (a[1] != "2" && a[1] != "*") next
        proc = "?"; if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
        print a[2], proc }'
}

# td_qgs_socket "PS ARGS": the quote-generation-socket of a TD's QEMU line,
# as "vsock PORT" or "unix PATH", or nothing. QEMU takes it as JSON, with or
# without spaces: a TD may be started with
#   {"qom-type":"tdx-guest","id":"tdx","quote-generation-socket":{"type": "vsock", "cid":"2","port":"4050"}} -
# a space after "type": and after the comma.
td_qgs_socket() {
    local q type
    q=$(printf '%s\n' "$1" | grep -o '"quote-generation-socket":{[^}]*}' | head -n 1 || true)
    [ -n "$q" ] || return 0
    type=$(printf '%s' "$q" | sed -n -E 's/.*"type":[[:space:]]*"([a-z]+)".*/\1/p')
    case "$type" in
        vsock) echo "vsock $(printf '%s' "$q" | sed -n -E 's/.*"port":[[:space:]]*"?([0-9]+)"?.*/\1/p')" ;;
        unix)  echo "unix $(printf '%s' "$q" | sed -n -E 's/.*"path":[[:space:]]*"([^"]+)".*/\1/p')" ;;
        *) echo "unknown" ;;
    esac
}

# qgs_serves TD_SOCKET QGS_TRANSPORT LISTENERS SOCKET_EXISTS: whether a TD
# asking at TD_SOCKET reaches the QGS. A vsock TD needs QGS on vsock, on that
# port, with qgs itself the listener; a Unix TD needs QGS on its socket, the
# same path, and the socket present. Prints "yes" or the reason it is not.
qgs_serves() {
    local td="$1" qgs="$2" listeners="$3" sock_exists="$4"
    case "$td" in
        "vsock "*)
            local port="${td#vsock }"
            [ "$qgs" = "vsock ${port}" ] || { echo "no: the TD asks vsock ${port}, QGS is on ${qgs}"; return 0; }
            printf '%s\n' "$listeners" | grep -q -E "^${port} qgs" || { echo "no: nothing named qgs listens on vsock ${port}"; return 0; }
            echo yes ;;
        "unix "*)
            [ "$qgs" = "$td" ] || { echo "no: the TD asks ${td}, QGS is on ${qgs}"; return 0; }
            [ "$sock_exists" = yes ] || { echo "no: ${td#unix } does not exist"; return 0; }
            echo yes ;;
        "") echo "no: the TD was given no quote-generation-socket" ;;
        *)  echo "no: unrecognised socket '${td}'" ;;
    esac
}

# qgs_last_pck: the QGS's last PCK certificate request, read from its journal
# (stdin: `journalctl -o short-iso` of the running qgsd) - "<time> HTTP <code>,
# encrypted_ppid zero|set|absent", "<time> no answer, encrypted_ppid ...", or
# "none". The status is the first "HTTP status code" after the pckcert
# request: requests for collateral that follow it have statuses of their own.
# Read on a TDX host: qgsd asks for its PCK certificate with the real
# encrypted PPID, answered 200, cached 168 h (pck_cache_expire_hours); once
# the cached certificate expires the same process asks again with an
# encrypted_ppid of 768 zeros, refused 400 InvalidRequestSyntax by Intel PCS,
# and every quote of every TD of the host fails (0 bytes in a TD's outblob)
# until `systemctl restart qgsd`, whose first request carries the PPID and is
# answered 200: the QGS stops quoting 7 days after it starts.
qgs_last_pck() {
    awk '
        /\[QCNL\] Request URL / {
            if ($0 ~ /pckcert\?/) {
                if ($0 ~ /encrypted_ppid=0+(&|$)/) ppid = "zero"
                else if ($0 ~ /encrypted_ppid=/) ppid = "set"
                else ppid = "absent"
                t = $1; code = ""; seen = 1; waiting = 1
            } else waiting = 0
            next
        }
        waiting && /\[QCNL\] HTTP status code: [0-9]+/ {
            match($0, /HTTP status code: [0-9]+/)
            code = substr($0, RSTART + 18, RLENGTH - 18); t = $1; waiting = 0
        }
        END {
            if (!seen) { print "none"; exit }
            if (code == "") print t " no answer, encrypted_ppid " ppid
            else print t " HTTP " code ", encrypted_ppid " ppid
        }'
}

# qgs_pck_verdict LAST: what status prints of qgs_last_pck's answer - a FAIL
# naming the remedy when Intel PCS refused a request whose PPID was zero.
qgs_pck_verdict() {
    case "$1" in
        none|"") echo "none since qgsd started (its PCK certificate came from the QCNL cache)" ;;
        *" HTTP 400, encrypted_ppid zero")
            echo "FAIL: ${1} - Intel PCS refuses a zero PPID, and every TD's quote fails until: systemctl restart qgsd (the QGS stops quoting 7 days after it starts; qgs-watchdog install restarts it then)" ;;
        *" HTTP 200, "*) echo "ok: ${1}" ;;
        *) echo "check: ${1}" ;;
    esac
}

# qgs_watchdog_decision VERDICT LAST_RESTART NOW: what the watchdog does with
# qgs_pck_verdict's answer. It reads nothing itself: qgs_last_pck is the one
# parser of qgsd's journal, and qgs_pck_verdict the one place that calls
# Intel PCS's 400 to a zero PPID a FAIL. LAST_RESTART is the time (epoch
# seconds) of the watchdog's last restart of qgsd, empty when it never
# restarted it; NOW the current time. Prints one line:
#   restart: ...       the zero PPID's 400, and no restart by the watchdog
#                      in the last MIN_INTERVAL seconds
#   rate-limited: ...  the same, but restarted less than MIN_INTERVAL s ago
#   healthy: ...       a 200, or no PCK request since qgsd started
#   warn: ...          any other answer - a 400 to a real PPID, another
#                      status, a request still unanswered: not the defect a
#                      restart cures, and left alone
# A LAST_RESTART that is not a number, or later than NOW (the clock set
# back), does not hold a restart back: it would hold it back for good.
qgs_watchdog_decision() {
    local verdict="$1" last="${2:-}" now="$3"
    case "$verdict" in
        FAIL:*)
            if [[ "$last" =~ ^[0-9]+$ ]] && [ "$now" -ge "$last" ] && [ $((now - last)) -lt "$QGS_WATCHDOG_MIN_INTERVAL" ]; then
                echo "rate-limited: restarted $((now - last)) s ago, less than ${QGS_WATCHDOG_MIN_INTERVAL} s: not again yet - ${verdict}"
            else
                echo "restart: ${verdict}"
            fi ;;
        ok:*|none*) echo "healthy: ${verdict}" ;;
        *) echo "warn: ${verdict} - not Intel PCS's 400 to a zero PPID: no restart" ;;
    esac
}

# The watchdog's two units, as `qgs-watchdog install` writes them, held byte
# for byte by self-test: a oneshot run of the installed copy, and a timer
# that starts it every minute.
qgs_watchdog_service_unit() {
    cat <<EOF
# ${QGS_WATCHDOG_UNIT}.service - written by \`host-tdx.sh
# qgs-watchdog install\`, removed by \`qgs-watchdog remove\`. One run: qgsd
# restarted when Intel PCS refused its last PCK certificate request for a
# zero PPID, at most once per ${QGS_WATCHDOG_MIN_INTERVAL} s, the reason logged under this
# identifier; nothing otherwise. The QGS stops quoting 7 days after it
# starts.

[Unit]
Description=oCCAM QGS watchdog: restart qgsd when Intel PCS refused its zero-PPID PCK request
Documentation=file://${QGS_WATCHDOG_BIN}

[Service]
Type=oneshot
ExecStart=/bin/bash ${QGS_WATCHDOG_BIN} qgs-watchdog run
SyslogIdentifier=${QGS_WATCHDOG_UNIT}
TimeoutStartSec=5min
EOF
}

qgs_watchdog_timer_unit() {
    cat <<EOF
# ${QGS_WATCHDOG_UNIT}.timer - written by \`host-tdx.sh
# qgs-watchdog install\`: the watchdog's run, every minute. Persistent=no:
# a minute the host was off has nothing to catch up.

[Unit]
Description=oCCAM QGS watchdog, every minute

[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=10s
Persistent=no
Unit=${QGS_WATCHDOG_UNIT}.service

[Install]
WantedBy=timers.target
EOF
}

# >>> plan-refusal
# plan_refusal PLAN: the lines of an `apt-get -s install` plan (LC_ALL=C)
# that `install` refuses, printed, and exit 1; nothing and exit 0 when the
# plan only adds packages. Refused: a `Remv` or `Purg` line, and an `Inst`
# line whose package name is followed by its installed version in brackets
# (`Inst bash [5.2.21-2ubuntu4] (5.2.21-2ubuntu4 ...)`): an upgrade, a
# downgrade or a reinstall. apt ends EVERY Inst line with the architecture
# in brackets (`... Ubuntu:24.04/noble [amd64])`), so a pattern such as
# '^Inst .*\[' would refuse every fresh install (read with apt on Ubuntu
# 24.04, 25.10 and 26.04). A `:arch` package name holds no space.
# `Purg`: the simulation reads the host's apt.conf, and APT::Get::Purge
# prints Purg in place of Remv. A here-string, not `printf | grep -q`:
# under pipefail a grep -q that exits at its first match makes printf fail
# (SIGPIPE or EPIPE) on a long plan, and the `if` read that as nothing to
# refuse.
plan_refusal() {
    local refused
    refused=$(grep -E '^(Remv|Purg) |^Inst [^ ]+ \[' <<< "$1" || true)
    [ -z "$refused" ] && return 0
    printf '%s\n' "$refused"
    return 1
}
# <<< plan-refusal

# >>> kernel-state
# The running kernel and its packages, read-only (one block, kept byte for
# byte in each host script that reads the kernel).

kp_root() { printf '%s' "${OCCAM_KERNEL_PIN_ROOT:-}"; }
kp_dropin_path() { printf '%s/etc/apt/apt.conf.d/52occam-kernel-pin' "$(kp_root)"; }
kp_state_path() { printf '%s/var/lib/occam-kernel-pin/held' "$(kp_root)"; }

# kp_running_release: the running kernel's release (uname -r), read from
# /proc/sys/kernel/osrelease under the root.
kp_running_release() {
    local f
    f="$(kp_root)/proc/sys/kernel/osrelease"
    if [ -r "$f" ]; then tr -d '\n' < "$f"; else uname -r 2>/dev/null || true; fi
    return 0
}

# kp_dpkg_text: the linux-* packages dpkg knows, one per line,
# "<Status-Abbrev>\t<Package>\t<Version>": "ii " installed, "hi " installed
# and held, "rc " removed with its configuration left. Nothing when there
# is no dpkg-query (not a Debian or Ubuntu host).
kp_dpkg_text() {
    command -v dpkg-query >/dev/null 2>&1 || return 0
    dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 'linux-*' 2>/dev/null || true
    return 0
}

# kp_flavour RELEASE: "<base> <flavour>" of an Ubuntu kernel release
# ("7.0.0-38-generic": "7.0.0-38 generic"), nothing for any other
# (a kernel built by hand, AMDSEV's).
kp_flavour() {
    if [[ "$1" =~ ^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-([a-z0-9][a-z0-9-]*)$ ]]; then
        printf '%s %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    fi
    return 0
}

# kp_pin_candidates RELEASE TEXT: the installed packages a hold pins for
# the running kernel RELEASE, sorted, one per line (TEXT: kp_dpkg_text).
kp_pin_candidates() {
    local bf base flavour
    bf=$(kp_flavour "$1")
    [ -n "$bf" ] || return 0
    base=${bf%% *}; flavour=${bf#* }
    awk -F'\t' -v rel="$1" -v base="$base" -v fl="$flavour" '
        substr($1, 2, 1) != "i" { next }
        { p = $2 }
        p == "linux-image-" rel || p == "linux-image-unsigned-" rel || p == "linux-modules-" rel ||
        p == "linux-modules-extra-" rel || p == "linux-headers-" rel || p == "linux-headers-" base { out[++n] = p }
        p ~ /^linux-hwe-[0-9.]+-headers-/ { q = p; sub(/^linux-hwe-[0-9.]+-headers-/, "", q); if (q == base) out[++n] = p }
        p ~ ("^linux-(image-|headers-)?(" fl "|virtual)(-hwe-[0-9.]+(-edge)?)?$") { out[++n] = p }
        p == "linux-image-" rel || p == "linux-image-unsigned-" rel { image = 1 }
        END { if (image) for (i = 1; i <= n; i++) print out[i] }
    ' <<< "$2" | LC_ALL=C sort -u
    return 0
}

# kp_held TEXT: the packages of TEXT on hold, sorted.
kp_held() { awk -F'\t' 'substr($1, 1, 1) == "h" { print $2 }' <<< "$1" | LC_ALL=C sort -u; return 0; }

# kp_minus A B: the lines of A not in B (both one name per line).
kp_minus() { awk 'NR == FNR { if ($0 != "") seen[$0] = 1; next } $0 != "" && !($0 in seen)' <(printf '%s\n' "$2") <(printf '%s\n' "$1"); return 0; }

# kp_installed_releases TEXT: the releases of the installed kernel images,
# oldest first (sort -V); kp_newest_release TEXT: the last, the one the
# next boot runs (GRUB's default on Ubuntu is the newest kernel).
kp_installed_releases() {
    awk -F'\t' 'substr($1, 2, 1) == "i" && $2 ~ /^linux-image-(unsigned-)?[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-/ {
        sub(/^linux-image-(unsigned-)?/, "", $2); print $2 }' <<< "$1" | sort -V -u
    return 0
}
kp_newest_release() { kp_installed_releases "$1" | tail -n 1; return 0; }

# kp_reboot_verdict RELEASE TEXT: "current" when RELEASE is the newest
# installed kernel (or none is listed), "pending <newest>" when a newer one
# is installed: the next reboot moves the kernel; "unknown" when RELEASE is
# no installed kernel package (a kernel built by hand, chosen at boot
# outside apt: which kernel boots next is not apt's to say).
kp_reboot_verdict() {
    local newest
    newest=$(kp_newest_release "$2")
    if [ -z "$newest" ] || [ "$newest" = "$1" ]; then echo current
    elif ! grep -qxF -- "$1" <<< "$(kp_installed_releases "$2")"; then echo unknown
    else echo "pending ${newest}"; fi
    return 0
}

# kp_pin_verdict RELEASE TEXT: "held" (every package of the running kernel
# on hold), "not-held", "partly <unheld, space-separated>", or "no-package"
# (the running kernel is no installed Ubuntu package: apt cannot move it).
kp_pin_verdict() {
    local cands unheld
    cands=$(kp_pin_candidates "$1" "$2")
    case $'\n'"${cands}"$'\n' in
        *$'\n'"linux-image-${1}"$'\n'*|*$'\n'"linux-image-unsigned-${1}"$'\n'*) ;;
        *) echo no-package; return 0 ;;
    esac
    unheld=$(kp_minus "$cands" "$(kp_held "$2")")
    if [ -z "$unheld" ]; then echo held
    elif [ "$unheld" = "$cands" ]; then echo not-held
    else echo "partly $(printf '%s' "$unheld" | tr '\n' ' ')"; fi
    return 0
}

# kp_dropin_text: the unattended-upgrades drop-in hold writes.
kp_dropin_text() {
    cat <<'EOF'
// 52occam-kernel-pin - written by `kernel-pin hold` of the oCCAM host
// configuration scripts (deployment/lib/kernel-pin.sh), removed by
// `kernel-pin release`. unattended-upgrades leaves the kernel alone: a new
// kernel is installed on purpose (release, upgrade, reboot, re-audit),
// never overnight. The running kernel's packages are also held (apt-mark).
Unattended-Upgrade::Package-Blacklist {
    "linux-image-";
    "linux-modules-";
    "linux-headers-";
    "linux-generic";
    "linux-virtual";
};
EOF
}

# kp_dropin_state: "absent", "ours" (the text hold writes) or "differs".
kp_dropin_state() {
    local f
    f=$(kp_dropin_path)
    if [ ! -e "$f" ]; then echo absent
    elif [ "$(cat "$f"; echo .)" = "$(kp_dropin_text; echo .)" ]; then echo ours
    else echo differs; fi
    return 0
}
# <<< kernel-state

# >>> kernel-pin
# hold, release and the report of a host's kernel pin (one block, kept byte
# for byte in each host script that holds a kernel). Never
# reboots, never installs or removes a package.

kp_plan() { local l; for l in "$@"; do echo -e "    ${YELLOW}${l}${NC}"; done; }

kp_need_root() {
    [ -n "$(kp_root)" ] || [ "$(id -u)" -eq 0 ] || { print_error "kernel-pin: run as root (sudo), or with --dry-run"; return 1; }
}

# kp_write_dropin: the drop-in written, mode 0644, unless it holds the text.
kp_write_dropin() {
    local f
    f=$(kp_dropin_path)
    [ "$(kp_dropin_state)" = ours ] && { echo "unchanged ${f}"; return 0; }
    mkdir -p "$(dirname "$f")" || return 1
    kp_dropin_text > "${f}.occam-tmp" && chmod 0644 "${f}.occam-tmp" && mv -f "${f}.occam-tmp" "$f" || return 1
    echo "written ${f}"
}

# kernel_pin_hold: hold the running kernel's packages (see the file's
# header); prints what it does, returns 1 on a refusal or a check that
# fails after the change.
kernel_pin_hold() {
    local rel text cands held unheld prior newest state recorded p pk
    rel=$(kp_running_release)
    text=$(kp_dpkg_text)
    if [ -z "$text" ]; then
        print_error "kernel-pin hold: dpkg-query lists no linux-* package (no dpkg-query, or not a Debian/Ubuntu host): nothing to hold"
        return 1
    fi
    case "$(kp_pin_verdict "$rel" "$text")" in
        no-package) print_error "kernel-pin hold: the running kernel ${rel:-?} is not an installed Ubuntu kernel package (linux-image-${rel:-?}): apt does not move it, and this tool holds only packages"; return 1 ;;
    esac
    newest=$(kp_newest_release "$text")
    if [ "$newest" != "$rel" ]; then
        print_error "kernel-pin hold: kernel ${newest} is installed and newer than the running ${rel}: the next boot runs it, whatever is held. Reboot onto it on purpose (then re-audit, rebuild and re-register what it measures, and hold), or remove it (apt-get remove linux-image-${newest} linux-modules-${newest}), then hold"
        return 1
    fi
    cands=$(kp_pin_candidates "$rel" "$text")
    held=$(kp_held "$text")
    unheld=$(kp_minus "$cands" "$held")
    print_info "running kernel ${rel}; its packages: $(printf '%s' "$cands" | tr '\n' ' ')"
    prior=$(kp_minus "$cands" "$unheld")
    [ -z "$prior" ] || print_info "already on hold (left as they are, not recorded): $(printf '%s' "$prior" | tr '\n' ' ')"
    if [ "${DRY_RUN:-false}" = true ]; then
        if [ -n "$unheld" ]; then
            kp_plan "apt-mark hold $(printf '%s' "$unheld" | tr '\n' ' ')" \
                    "$(kp_state_path): the packages held now, added (release unholds those only)"
        else
            kp_plan "apt-mark hold: nothing, every package already on hold"
        fi
        if [ "$(kp_dropin_state)" = ours ]; then
            kp_plan "$(kp_dropin_path): unchanged"
        else
            kp_plan "$(kp_dropin_path), 0644:"
            while IFS= read -r p; do kp_plan "  | ${p}"; done < <(kp_dropin_text)
        fi
        kp_plan "never a reboot, never a package installed or removed"
        return 0
    fi
    kp_need_root || return 1
    state=$(kp_state_path)
    if [ -n "$unheld" ]; then
        mapfile -t pk <<< "$unheld"
        apt-mark hold "${pk[@]}" || { print_error "kernel-pin hold: apt-mark hold failed"; return 1; }
        mkdir -p "$(dirname "$state")" || return 1
        recorded=$(cat "$state" 2>/dev/null || true)
        printf '%s\n%s\n' "$recorded" "$unheld" | grep -v '^$' | LC_ALL=C sort -u > "${state}.occam-tmp" && mv -f "${state}.occam-tmp" "$state" || return 1
    else
        echo "apt-mark hold: nothing to do, every package of ${rel} already on hold"
    fi
    kp_write_dropin || { print_error "kernel-pin hold: the drop-in was not written"; return 1; }
    # Read back: every package held, the drop-in the text.
    text=$(kp_dpkg_text)
    if [ "$(kp_pin_verdict "$rel" "$text")" != held ] || [ "$(kp_dropin_state)" != ours ]; then
        print_error "kernel-pin hold: read back, not held: $(kp_pin_verdict "$rel" "$text"); drop-in $(kp_dropin_state)"
        return 1
    fi
    print_success "kernel ${rel} held: $(printf '%s\n' "$cands" | grep -c .) package(s) on hold, unattended-upgrades' blacklist in $(kp_dropin_path). Nothing rebooted"
}

# kernel_pin_release: undo what hold did, and only that.
kernel_pin_release() {
    local recorded dstate text held unheld gone state pk
    state=$(kp_state_path)
    recorded=$(grep -v '^$' "$state" 2>/dev/null || true)
    dstate=$(kp_dropin_state)
    if [ "$dstate" = differs ]; then
        print_error "kernel-pin release: $(kp_dropin_path) is not the text hold writes (edited by hand?): left, nothing released"
        return 1
    fi
    if [ -z "$recorded" ] && [ "$dstate" = absent ]; then
        echo "kernel-pin release: nothing to release (no hold recorded in ${state}, no drop-in)"
        return 0
    fi
    text=$(kp_dpkg_text)
    held=$(kp_held "$text")
    gone=$(kp_minus "$recorded" "$held")
    unheld=$(kp_minus "$recorded" "$gone")
    [ -z "$gone" ] || print_info "recorded, no longer on hold (unheld by hand or removed), left as they are: $(printf '%s' "$gone" | tr '\n' ' ')"
    if [ "${DRY_RUN:-false}" = true ]; then
        [ -z "$unheld" ] || kp_plan "apt-mark unhold $(printf '%s' "$unheld" | tr '\n' ' ')"
        [ "$dstate" = absent ] || kp_plan "rm -f $(kp_dropin_path)"
        kp_plan "rm -f ${state}" "never a reboot, never a package installed or removed"
        return 0
    fi
    kp_need_root || return 1
    if [ -n "$unheld" ]; then
        mapfile -t pk <<< "$unheld"
        apt-mark unhold "${pk[@]}" || { print_error "kernel-pin release: apt-mark unhold failed"; return 1; }
    fi
    [ "$dstate" = absent ] || rm -f "$(kp_dropin_path)" || return 1
    rm -f "$state" || return 1
    rmdir "$(dirname "$state")" 2>/dev/null || true
    # Read back: none of them held, no drop-in.
    held=$(kp_held "$(kp_dpkg_text)")
    if [ -n "$unheld" ] && [ "$(kp_minus "$unheld" "$held")" != "$unheld" ]; then
        print_error "kernel-pin release: read back, still on hold: $(kp_minus "$unheld" "$(kp_minus "$unheld" "$held")" | tr '\n' ' ')"
        return 1
    fi
    [ "$(kp_dropin_state)" = absent ] || { print_error "kernel-pin release: the drop-in is still there"; return 1; }
    print_success "kernel pin released: $(printf '%s\n' "$unheld" | grep -c .) package(s) unheld, the drop-in removed. Nothing rebooted, nothing upgraded"
}

# kernel_pin_report: what status prints of the kernel pin, read-only.
kernel_pin_report() {
    local rel text reboot pin recorded
    rel=$(kp_running_release)
    printf '  %-30s %s\n' "running kernel" "${rel:-unread}"
    text=$(kp_dpkg_text)
    if [ -z "$text" ]; then
        printf '  %-30s %s\n' "kernel pin" "not read: dpkg-query lists no linux-* package"
        return 0
    fi
    reboot=$(kp_reboot_verdict "$rel" "$text")
    case "$reboot" in
        current) printf '  %-30s %s\n' "newest installed kernel" "${rel} (the running one)" ;;
        unknown) printf '  %-30s %s\n' "newest installed kernel" "$(kp_newest_release "$text"); the running kernel is no package: which kernel boots next is chosen outside apt" ;;
        *) printf '  %-30s %s\n' "newest installed kernel" "${reboot#pending } - the next reboot moves the kernel" ;;
    esac
    pin=$(kp_pin_verdict "$rel" "$text")
    case "$pin" in
        held) printf '  %-30s %s\n' "kernel packages" "held (apt-mark)" ;;
        not-held) printf '  %-30s %s\n' "kernel packages" "NOT held: kernel-pin hold pins them" ;;
        no-package) printf '  %-30s %s\n' "kernel packages" "the running kernel is no installed Ubuntu package: apt does not move it" ;;
        *) printf '  %-30s %s\n' "kernel packages" "partly held, not: ${pin#partly }" ;;
    esac
    printf '  %-30s %s\n' "unattended-upgrades drop-in" "$(kp_dropin_state) ($(kp_dropin_path))"
    recorded=$(grep -c . "$(kp_state_path)" 2>/dev/null || true)
    printf '  %-30s %s\n' "held by kernel-pin hold" "${recorded:-0} package(s) recorded in $(kp_state_path)"
    return 0
}

# kp_fake_host DIR RELEASE DB: self-test support only, never called on a
# host: under DIR, a fake dpkg-query (prints DIR/db, the TEXT form) and a
# fake apt-mark (hold/unhold rewrite DIR/db, every call appended to
# DIR/apt-mark.calls), and a root whose /proc/sys/kernel/osrelease is
# RELEASE. Callers put DIR/bin first on PATH and OCCAM_KERNEL_PIN_ROOT at
# DIR/root.
kp_fake_host() {
    local d="$1"
    mkdir -p "$d/bin" "$d/root/proc/sys/kernel" || return 1
    printf '%s\n' "$2" > "$d/root/proc/sys/kernel/osrelease"
    printf '%s\n' "$3" > "$d/db"
    : > "$d/apt-mark.calls"
    printf '#!/usr/bin/env bash\n[ "$1" = -W ] && [[ "$2" == *db:Status-Abbrev* ]] || exit 2\ncat "%s/db"\n' "$d" > "$d/bin/dpkg-query"
    cat > "$d/bin/apt-mark" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "$d/apt-mark.calls"
act=\$1; shift
case \$act in hold) from=i; to=h ;; unhold) from=h; to=i ;; *) exit 2 ;; esac
for p in "\$@"; do
    awk -F'\t' -v OFS='\t' -v p="\$p" -v to="\$to" '\$2 == p { \$1 = to substr(\$1, 2) } { print }' "$d/db" > "$d/db.new" && mv "$d/db.new" "$d/db"
    if [ "\$act" = hold ]; then echo "\$p set on hold."; else echo "Canceled hold on \$p."; fi
done
EOF
    chmod +x "$d/bin/dpkg-query" "$d/bin/apt-mark"
}

# kp_fixture noble|resolute: self-test support only. linux-* package lists
# in kp_dpkg_text's form, COMPOSED from Ubuntu's package names (not
# captured from a host): noble, Ubuntu 24.04 on the 7.0 HWE kernel as an
# SNP host may run it (7.0.0-38-generic, 7.0.0-34 still installed, a
# 7.0.0-31 removed with its configuration); resolute, Ubuntu 26.04 on its
# 7.0 kernel, 7.0.0-38 running and 7.0.0-41 installed by an update.
kp_fixture() {
    local t=$'\t'
    case "$1" in
        noble) printf '%s\n' \
            "ii ${t}linux-base${t}4.5ubuntu9+24.04.1" \
            "ii ${t}linux-firmware${t}20240318.git3b128b60-0ubuntu2.19" \
            "ii ${t}linux-generic-hwe-24.04${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-headers-7.0.0-34-generic${t}7.0.0-34.34~24.04.1" \
            "ii ${t}linux-headers-7.0.0-38-generic${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-headers-generic-hwe-24.04${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-hwe-7.0-headers-7.0.0-34${t}7.0.0-34.34~24.04.1" \
            "ii ${t}linux-hwe-7.0-headers-7.0.0-38${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-image-7.0.0-34-generic${t}7.0.0-34.34~24.04.1" \
            "ii ${t}linux-image-7.0.0-38-generic${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-image-generic-hwe-24.04${t}7.0.0-38.38~24.04.1" \
            "rc ${t}linux-image-7.0.0-31-generic${t}7.0.0-31.31~24.04.1" \
            "ii ${t}linux-modules-7.0.0-34-generic${t}7.0.0-34.34~24.04.1" \
            "ii ${t}linux-modules-7.0.0-38-generic${t}7.0.0-38.38~24.04.1" \
            "ii ${t}linux-modules-extra-7.0.0-38-generic${t}7.0.0-38.38~24.04.1" \
            "rc ${t}linux-modules-7.0.0-31-generic${t}7.0.0-31.31~24.04.1" \
            "ii ${t}linux-tools-common${t}6.8.0-87.88" ;;
        resolute) printf '%s\n' \
            "ii ${t}linux-base${t}4.11ubuntu2" \
            "ii ${t}linux-firmware${t}20260319.git1ad5d8b6-0ubuntu1" \
            "ii ${t}linux-generic${t}7.0.0-41.41" \
            "ii ${t}linux-headers-7.0.0-38${t}7.0.0-38.38" \
            "ii ${t}linux-headers-7.0.0-38-generic${t}7.0.0-38.38" \
            "ii ${t}linux-headers-7.0.0-41${t}7.0.0-41.41" \
            "ii ${t}linux-headers-7.0.0-41-generic${t}7.0.0-41.41" \
            "ii ${t}linux-headers-generic${t}7.0.0-41.41" \
            "ii ${t}linux-image-7.0.0-38-generic${t}7.0.0-38.38" \
            "ii ${t}linux-image-7.0.0-41-generic${t}7.0.0-41.41" \
            "ii ${t}linux-image-generic${t}7.0.0-41.41" \
            "ii ${t}linux-modules-7.0.0-38-generic${t}7.0.0-38.38" \
            "ii ${t}linux-modules-7.0.0-41-generic${t}7.0.0-41.41" \
            "ii ${t}linux-modules-extra-7.0.0-38-generic${t}7.0.0-38.38" \
            "ii ${t}linux-modules-extra-7.0.0-41-generic${t}7.0.0-41.41" ;;
    esac
}
# <<< kernel-pin

# >>> suite-for-codename
# suite_for_codename CODENAME: the suite of Intel's repository for an
# Ubuntu release: resolute for 26.04, noble for anything else
# (24.04, and the interim releases Intel publishes nothing for).
suite_for_codename() {
    case "$1" in
        resolute) echo resolute ;;
        *) echo noble ;;
    esac
}
# <<< suite-for-codename

# os_codename FILE: VERSION_CODENAME of an os-release file, or nothing.
os_codename() { sed -n 's/^VERSION_CODENAME=//p' "$1" 2>/dev/null | tr -d '"' | head -n 1 || true; }

# >>> grub-rewrite
# grub_tdx_rewrite: /etc/default/grub on stdin, on stdout the same with
# `nohibernate` and `kvm_intel.tdx=1` in GRUB_CMDLINE_LINUX_DEFAULT (any
# other kvm_intel.tdx= dropped; the line added at the end when the file has
# none) and every `iommu=pt` dropped from GRUB_CMDLINE_LINUX and
# GRUB_CMDLINE_LINUX_DEFAULT (NVIDIA DU-12302-001 v7.1 p.11-12; iommu=pt is
# never recommended on a confidential host). A line it does not change is
# written byte for byte; a changed one has its words joined by one space.
# Exit 1, a reason on stderr, when one of the two is set twice, set
# indented or through `export`, or is not one double-quoted value without
# `$`, a backquote or a backslash: those are left to a person.
grub_tdx_rewrite() {
    local line name value word seen_linux=0 seen_default=0 changed has_nohib has_tdx
    local -a words kept
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?(GRUB_CMDLINE_LINUX|GRUB_CMDLINE_LINUX_DEFAULT)= ]] \
           && ! [[ "$line" =~ ^(GRUB_CMDLINE_LINUX|GRUB_CMDLINE_LINUX_DEFAULT)= ]]; then
            echo "grub: '${line}' is indented or exported: edit it by hand" >&2; return 1
        fi
        if ! [[ "$line" =~ ^(GRUB_CMDLINE_LINUX|GRUB_CMDLINE_LINUX_DEFAULT)=(.*)$ ]]; then
            printf '%s\n' "$line"; continue
        fi
        name=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
        if [ "$name" = GRUB_CMDLINE_LINUX ]; then
            seen_linux=$((seen_linux + 1))
        else
            seen_default=$((seen_default + 1))
        fi
        if [ "$seen_linux" -gt 1 ] || [ "$seen_default" -gt 1 ]; then
            echo "grub: ${name} is set twice: edit it by hand" >&2; return 1
        fi
        if ! [[ "$value" =~ ^\"([^\"\$\`\\]*)\"[[:space:]]*$ ]]; then
            echo "grub: ${name} is not one double-quoted value without \$, a backquote or a backslash: edit it by hand" >&2
            return 1
        fi
        value=${BASH_REMATCH[1]}
        IFS=' ' read -r -a words <<< "$value"
        kept=(); changed=0; has_nohib=0; has_tdx=0
        for word in "${words[@]}"; do
            if [ "$word" = iommu=pt ]; then changed=1; continue; fi
            if [ "$name" = GRUB_CMDLINE_LINUX_DEFAULT ]; then
                case "$word" in
                    nohibernate) has_nohib=1 ;;
                    kvm_intel.tdx=1) has_tdx=1 ;;
                    kvm_intel.tdx=*) changed=1; continue ;;
                esac
            fi
            kept+=("$word")
        done
        if [ "$name" = GRUB_CMDLINE_LINUX_DEFAULT ]; then
            [ "$has_nohib" -eq 1 ] || { kept+=(nohibernate); changed=1; }
            [ "$has_tdx" -eq 1 ] || { kept+=(kvm_intel.tdx=1); changed=1; }
        fi
        if [ "$changed" -eq 0 ]; then printf '%s\n' "$line"; continue; fi
        printf '%s="%s"\n' "$name" "$(IFS=' '; echo "${kept[*]}")"
    done
    [ "$seen_default" -gt 0 ] || printf '%s\n' 'GRUB_CMDLINE_LINUX_DEFAULT="nohibernate kvm_intel.tdx=1"'
}
# <<< grub-rewrite

# grub_d_overrides DIR: the files of DIR (grub.d, sourced after
# /etc/default/grub, so they win) that set either command line, one a line.
grub_d_overrides() {
    local f
    for f in "$1"/*.cfg; do
        [ -f "$f" ] || continue
        grep -qE '^[[:space:]]*(export[[:space:]]+)?GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$f" && echo "$f"
    done
    return 0
}

# cmdline_tdx_verdict CMDLINE: what a kernel command line lacks for TDX:
# `ok`, or the words missing and iommu=pt present, one sentence.
cmdline_tdx_verdict() {
    local w missing=() pt=0 nohib=0 tdx=0
    IFS=' ' read -r -a w <<< "$1"
    local x
    for x in "${w[@]}"; do
        case "$x" in
            nohibernate) nohib=1 ;;
            kvm_intel.tdx=1) tdx=1 ;;
            iommu=pt) pt=1 ;;
        esac
    done
    [ "$nohib" -eq 1 ] || missing+=(nohibernate)
    [ "$tdx" -eq 1 ] || missing+=(kvm_intel.tdx=1)
    if [ "${#missing[@]}" -eq 0 ] && [ "$pt" -eq 0 ]; then echo ok; return 0; fi
    local IFS=' ' out=""
    [ "${#missing[@]}" -eq 0 ] || out="lacks ${missing[*]}"
    [ "$pt" -eq 0 ] || out="${out:+${out}; }has iommu=pt"
    echo "$out"
}

# >>> msr-verdict
# msr_verdict KIND VALUE SETTING: one MSR reading, judged. KIND bit (the
# BIOS sets it to 1) or count (above 0); VALUE as `rdmsr -d` prints it;
# SETTING the BIOS option it reflects (the TDX BIOS settings, verified from
# the OS).
msr_verdict() {
    if ! [[ "$2" =~ ^[0-9]+$ ]]; then echo "unread"; return 0; fi
    case "$1" in
        bit) if [ "$2" -eq 1 ]; then echo "1: set"; else echo "${2}: NOT SET - BIOS: ${3}"; fi ;;
        count) if [ "$2" -gt 0 ]; then echo "${2}: set"; else echo "0: NOT SET - BIOS: ${3}"; fi ;;
    esac
}
# The seven readings: label, rdmsr's field, register, kind, BIOS setting.
readonly MSR_CHECKS=(
    "0x982 bit 0 (TME locked)|0:0|0x982|bit|the BIOS locks the TME configuration"
    "0x982 bit 1 (TME)|1:1|0x982|bit|Memory Encryption (TME) Enabled"
    "0x982 35:32 (MKTME KeyID bits)|35:32|0x982|count|TME-MT Enabled"
    "0x982 39:36 (TDX KeyID bits)|39:36|0x982|count|TME-MT/TDX Key Split above 0"
    "0x87 63:32 (TDX KeyIDs)|63:32|0x87|count|TDX Enabled, with the key split"
    "0x1401 bit 11 (SEAM range)|11:11|0x1401|bit|TDX and SEAM Loader Enabled"
    "0x3a bit 18 (SGX)|18:18|0x3a|bit|SW Guard Extensions (SGX) Enabled"
)
# <<< msr-verdict

# msr_report: one line per reading of MSR_CHECKS, on CPU 0, or one line
# saying why none was read. Never a FAIL: status reports.
msr_report() {
    if ! command -v "$RDMSR" >/dev/null 2>&1; then
        line "MSRs" "not read: msr-tools absent (apt-get install -y msr-tools && modprobe msr, then status as root)"
        return 0
    fi
    if [ ! -e "$MSR_DEV" ]; then
        line "MSRs" "not read: no ${MSR_DEV} (modprobe msr)"
        return 0
    fi
    local c label field reg kind setting v
    for c in "${MSR_CHECKS[@]}"; do
        IFS='|' read -r label field reg kind setting <<< "$c"
        v=$("$RDMSR" -p0 -d -f "$field" "$reg" 2>/dev/null || true)
        line "MSR ${label}" "$(msr_verdict "$kind" "$v" "$setting")"
    done
}

# tdx_module_verdict KLOG: the TDX module's version as the kernel logged it
# (`virt/tdx:` lines), held to INTEL-SA-01436 (the TDX module:
# CVE-2026-20885, -20775, -20705; affected 1.5.28 and earlier on 4th and 5th
# gen Xeon Scalable, 2.0.16 and earlier on Xeon 6; the fix a firmware update
# from the system manufacturer, no fixed version named). A kernel that logs
# `TDX module version: X.Y.Z` is compared; one that logs only major_version,
# minor_version and build_num gives no update number, and that is said. The
# two line forms are composed from the kernel's format strings. Report only,
# never a FAIL.
tdx_module_verdict() {
    local v maj min upd bmaj bmin build
    v=$(grep -o -E 'TDX module version:? *[0-9]+\.[0-9]+\.[0-9]+' <<< "$1" | grep -o -E '[0-9]+\.[0-9]+\.[0-9]+' | tail -n 1 || true)
    if [ -n "$v" ]; then
        IFS=. read -r maj min upd <<< "$v"
        if { [ "$maj" = 1 ] && [ "$min" = 5 ] && [ "$((10#$upd))" -le 28 ]; } \
            || { [ "$maj" = 2 ] && [ "$min" = 0 ] && [ "$((10#$upd))" -le 16 ]; }; then
            echo "${v}: AFFECTED by INTEL-SA-01436 (1.5.28 / 2.0.16 and earlier): ask the manufacturer for the firmware update"
        else
            echo "${v}: above INTEL-SA-01436's affected versions (1.5.28 / 2.0.16)"
        fi
        return 0
    fi
    bmaj=$(grep -o -E 'major_version [0-9]+' <<< "$1" | tail -n 1 | awk '{print $2}' || true)
    bmin=$(grep -o -E 'minor_version [0-9]+' <<< "$1" | tail -n 1 | awk '{print $2}' || true)
    build=$(grep -o -E 'build_num [0-9]+' <<< "$1" | tail -n 1 | awk '{print $2}' || true)
    if [ -n "$bmaj" ] && [ -n "$bmin" ]; then
        echo "${bmaj}.${bmin}${build:+ build ${build}}: this kernel logs no update number; INTEL-SA-01436 affects ${bmaj}.${bmin}.$( [ "$bmaj" = 2 ] && echo 16 || echo 28) and earlier: read the BIOS's release notes"
        return 0
    fi
    echo "unread: no 'virt/tdx' version line in the kernel log since boot"
}

# swap_summary SWAPS: /proc/swaps' text, judged: `none`, or the devices in
# use and how to turn them off (a TD host keeps no swap; never done here).
swap_summary() {
    local devs
    devs=$(awk 'NR > 1 && NF >= 3 { printf "%s%s", (n++ ? ", " : ""), $1 }' <<< "$1" || true)
    if [ -z "$devs" ]; then echo none; return 0; fi
    echo "ON: ${devs} - turn it off: swap-off (or all --with-swap-off): swapoff -a, its /etc/fstab lines commented out"
}

# >>> host-limits
# The memory limit and the swap of a host that runs TDs or GPU cVMs, put in
# place by the script rather than by hand. The original of this block is
# host-tdx.sh's; the GPU host script carries a byte-for-byte copy, which
# its self-test compares. The caller sets MEMLOCK_FILE and FSTAB_FILE, and
# swapoff is the one on PATH.
#
# memlock_conf: /etc/security/limits.d/99-tdx-memlock.conf, the two lines
# Intel's TDX host setup asks for: the memory a TD's or a GPU cVM's QEMU
# may lock, unlimited. pam_limits applies it to sessions opened after it (a
# QEMU started from a root shell, as image-guest.sh starts it); a systemd
# service takes LimitMEMLOCK= instead.
memlock_conf() { printf '* soft memlock unlimited\n* hard memlock unlimited\n'; }

# memlock_state FILE: `as this script writes it`, `absent` or `differs`.
memlock_state() {
    if [ ! -e "$1" ]; then echo absent
    elif [ "$(cat "$1")" = "$(memlock_conf)" ]; then echo "as this script writes it"
    else echo differs; fi
}

# memlock_write FILE: FILE written (0644) when it is not memlock_conf's
# text, a file that differs kept once as FILE.occam-orig; prints
# `unchanged FILE` or `written FILE`.
memlock_write() {
    local f="$1"
    if [ "$(memlock_state "$f")" = "as this script writes it" ]; then echo "unchanged ${f}"; return 0; fi
    install -d -m 0755 "$(dirname "$f")" || return 1
    if [ -e "$f" ] && [ ! -e "${f}.occam-orig" ]; then cp -p "$f" "${f}.occam-orig" || return 1; fi
    memlock_conf > "${f}.occam-new" && chmod 0644 "${f}.occam-new" && mv -f "${f}.occam-new" "$f" || return 1
    echo "written ${f} (sessions opened from now on take it)"
}

# fstab_swap_rewrite: /etc/fstab on stdin, each active line whose third
# field is `swap` commented out (`# occam-swap-off: <line>`), every other
# line as it was; a second pass changes nothing.
fstab_swap_rewrite() {
    awk '!/^[[:space:]]*#/ && $3 == "swap" { print "# occam-swap-off: " $0; next } { print }'
}

# swap_off_apply FSTAB: opt-in only (swap-off, all --with-swap-off): the
# swap turned off now (swapoff -a), then FSTAB's swap lines commented out,
# the file kept first as FSTAB.occam-before-swap-off-<UTC>; nothing written
# when FSTAB holds no active swap line.
swap_off_apply() {
    local fstab="$1" new backup
    swapoff -a || { echo "swapoff -a failed"; return 1; }
    echo "swapoff -a: done"
    [ -f "$fstab" ] || { echo "no ${fstab}: nothing to comment out"; return 0; }
    new=$(fstab_swap_rewrite < "$fstab") || return 1
    if [ "$new" = "$(cat "$fstab")" ]; then echo "unchanged ${fstab}: no active swap line"; return 0; fi
    backup="${fstab}.occam-before-swap-off-$(date -u +%Y%m%dT%H%M%SZ)"
    cp -p "$fstab" "$backup" || return 1
    printf '%s\n' "$new" > "$fstab" || return 1
    echo "written ${fstab} (kept: ${backup}): $(grep -c '^# occam-swap-off: ' <<< "$new") swap line(s) commented out"
}
# <<< host-limits

#################################################################
# Steps
#################################################################

STEP_NAMES=(); STEP_RESULTS=(); STEP_DURS=(); STEP_NOTES=()

show_cmd() {
    local out="" a
    for a in "$@"; do out+="$(printf '%q' "$a") "; done
    echo -e "${BOLD}+ ${out% }${NC}"
}

# run_step NAME CMD...: shows the command, runs it (unless --dry-run), shows
# and logs all of its output, records the result, stops on a failure.
run_step() {
    local name="$1"; shift
    STEP_NAMES+=("$name"); STEP_NOTES+=("")
    print_section "$name"
    show_cmd "$@"
    if [ "$DRY_RUN" = true ]; then
        STEP_RESULTS+=("DRY"); STEP_DURS+=("-"); return 0
    fi
    local t0=$SECONDS rc
    set +e
    "$@" 2>&1 | tee -a "${LOG_FILE:-/dev/null}"
    rc=${PIPESTATUS[0]}
    set -e
    STEP_DURS+=("$((SECONDS - t0))s")
    if [ "$rc" -eq 0 ]; then STEP_RESULTS+=("OK"); else
        STEP_RESULTS+=("FAILED"); STEP_NOTES[$((${#STEP_NOTES[@]} - 1))]="exit ${rc}"
        print_error "step '${name}' failed (exit ${rc}); stopping"; exit 1
    fi
}

fail_step() {
    STEP_NAMES+=("$1"); STEP_RESULTS+=("FAILED"); STEP_DURS+=("-"); STEP_NOTES+=("$2")
    print_error "$1: $2"; exit 1
}
ok_step() {
    STEP_NAMES+=("$1"); STEP_RESULTS+=("$( [ "$DRY_RUN" = true ] && echo DRY || echo OK )"); STEP_DURS+=("-"); STEP_NOTES+=("${2:-}")
}

print_summary() {
    local rc=$?
    [ ${#STEP_NAMES[@]} -gt 0 ] || return 0
    echo; echo -e "${BOLD}${BLUE}=== Summary ===${NC}"
    printf '%-34s %-7s %-6s %s\n' STEP RESULT TIME VALUES
    local i colour
    for i in "${!STEP_NAMES[@]}"; do
        case "${STEP_RESULTS[$i]}" in OK) colour=$GREEN ;; FAILED) colour=$RED ;; *) colour=$YELLOW ;; esac
        printf "%-34s ${colour}%-7s${NC} %-6s %s\n" "${STEP_NAMES[$i]}" "${STEP_RESULTS[$i]}" "${STEP_DURS[$i]}" "${STEP_NOTES[$i]}"
    done
    [ -z "$LOG_FILE" ] || echo -e "\nfull log: ${LOG_FILE}"
    [ "$DRY_RUN" != true ] || echo -e "\n--dry-run: nothing was changed"
    return "$rc"
}

#################################################################
# status - read-only
#################################################################

line() { printf '  %-30s %s\n' "$1" "$2"; }

# qgs_running_pid: the running qgsd's PID, or nothing.
qgs_running_pid() {
    local p
    p=$(systemctl show -p MainPID --value qgsd 2>/dev/null || true)
    if [ -n "$p" ] && [ "$p" != 0 ]; then echo "$p"; fi
}

# qgs_journal PID: the journal lines of the qgsd process PID, as
# qgs_last_pck reads them - that process's own lines only, so that a
# request of a process restarted since is not read as the current one's.
# Read by status and by the watchdog; root only.
qgs_journal() {
    journalctl _SYSTEMD_UNIT=qgsd.service _PID="$1" --no-pager -q -o short-iso 2>/dev/null || true
}

# qgs_watchdog_last_restart: what the watchdog recorded of its last restart
# of qgsd (epoch seconds), or nothing; qgs_watchdog_decision judges it.
qgs_watchdog_last_restart() { head -n 1 "$QGS_WATCHDOG_LAST_RESTART" 2>/dev/null || true; }

# Every assignment from a pipeline below ends in `|| true`. Under set -e and
# pipefail, `n=$(grep … | wc -l)` with no match kills the whole script: the
# self-test requires status to reach its end on a machine without TDX.
cmd_status() {
    print_section "TDX host status - $(hostname) - $(date -u +%FT%TZ)"
    local n
    line "CPU" "$(lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p' | head -n 1)"
    for f in tdx_host_platform sgx sgx_lc; do
        n=$(grep -o -w "$f" /proc/cpuinfo 2>/dev/null | wc -l || true)
        line "cpu flag ${f}" "${n} thread(s)"
    done
    line "kvm_intel.tdx" "$(cat /sys/module/kvm_intel/parameters/tdx 2>/dev/null || echo 'absent (kvm_intel not loaded, or no TDX support)')"
    line "kernel" "$(uname -r)"
    line "kernel command line, TDX" "$(cmdline_tdx_verdict "$(cat /proc/cmdline 2>/dev/null || true)")"
    line "TDX module" "$(tdx_module_verdict "$( { journalctl -k -b 0 --no-pager -o cat 2>/dev/null || dmesg 2>/dev/null; } | grep 'virt/tdx' || true)")"
    line "Ubuntu" "$(os_codename "$OS_RELEASE_FILE")"
    line "Intel suite for this host" "${SUITE}"
    line "swap" "$(swap_summary "$(cat /proc/swaps 2>/dev/null || true)")"
    line "memlock limit" "${MEMLOCK_FILE}: $(memlock_state "$MEMLOCK_FILE")"
    if [ "$(id -u)" -eq 0 ]; then
        msr_report
    else
        line "MSRs" "not read: run status as root (msr-tools)"
    fi

    line "Intel repository" "$( [ -f "$INTEL_LIST" ] && sed -n -E 's/.* ([a-z]+) main$/\1/p' "$INTEL_LIST" || echo 'not configured')"
    local p v
    for p in "${PACKAGES[@]}"; do
        v=$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null || true)
        line "package ${p}" "${v:-not installed}"
    done

    local reg="unknown" od_line=""
    for f in "${EFIVARS}"/SgxRegistrationStatus-*; do
        [ -f "$f" ] || continue
        od_line=$(od -A d -t x1 "$f" 2>/dev/null | head -n 1 || true)
        reg=$(reg_status_from_od "$od_line")
    done
    line "Intel registration (UEFI)" "${reg}${od_line:+  (${od_line#* })}"
    [ -f "$MPA_LOG" ] && line "registration agent, last" "$(grep -E 'INFO|ERROR' "$MPA_LOG" | tail -n 1 | cut -c1-110)"

    line "qgsd" "$(systemctl is-active qgsd 2>/dev/null || true)"
    local transport listeners sock_exists=no
    transport=$(qgs_transport "$QGS_CONF")
    # One listener per line: IFS is newline and tab.
    listeners=$(vsock_listeners "$(ss --vsock -lpn 2>/dev/null || true)")
    [ -S "$QGS_SOCKET" ] && sock_exists=yes
    line "QGS transport (qgs.conf)" "${transport}"
    line "QGS Unix socket" "${QGS_SOCKET}: $( [ "$sock_exists" = yes ] && echo present || echo absent)"
    line "vsock LISTEN on CID 2" "$(printf '%s' "${listeners:-none}" | tr '\n' ';' | sed 's/;$//; s/;/; /g')"
    line "QCNL pccs_url" "$(qcnl_pccs_url "$QCNL_CONF")"
    # The running qgsd's last PCK request, read as the watchdog reads it.
    local qpid wd_timer wd_last
    qpid=$(qgs_running_pid)
    if [ -n "$qpid" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            line "QGS last PCK request" "$(qgs_pck_verdict "$(qgs_journal "$qpid" | qgs_last_pck)")"
        else
            line "QGS last PCK request" "unread: run status as root to read qgsd's journal"
        fi
    fi
    wd_timer=$(systemctl is-active "${QGS_WATCHDOG_UNIT}.timer" 2>/dev/null || true)
    wd_last=$(qgs_watchdog_last_restart)
    if [[ "$wd_last" =~ ^[0-9]+$ ]]; then wd_last=$(date -u -d "@${wd_last}" +%FT%TZ 2>/dev/null || echo "$wd_last"); fi
    line "QGS watchdog timer" "${wd_timer:-unknown}${wd_last:+, its last restart of qgsd: ${wd_last}}"

    local tds
    tds=$(ps -eo pid=,args= 2>/dev/null | grep -F '"qom-type":"tdx-guest"' | grep -v grep || true)
    if [ -z "$tds" ]; then
        line "running TDs" "none"
    else
        local pid tdsock
        while IFS= read -r l; do
            pid=$(echo "$l" | awk '{print $1}')
            tdsock=$(td_qgs_socket "$l")
            line "TD pid ${pid}" "asks ${tdsock:-nothing}; served: $(qgs_serves "$tdsock" "$transport" "$listeners" "$sock_exists")"
        done <<< "$tds"
    fi
    if [ "${TDX_HOST_NO_NETWORK:-}" != 1 ]; then
        line "Intel PCS" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity" || echo unreachable)"
    fi
    kernel_pin_report
    line "end of status" "complete"
}

#################################################################
# Changing subcommands
#################################################################

need_root() { [ "$DRY_RUN" = true ] || [ "$(id -u)" -eq 0 ] || die "run as root (sudo), or with --dry-run"; }

# key_fprs COLONS: the primary keys' fingerprints in the output of
# `gpg --show-keys --with-colons`, one a line (a subkey's are not listed).
key_fprs() {
    printf '%s\n' "$1" | awk -F: '$1 == "pub" { want = 1; next }
        $1 == "fpr" && want { print $10; want = 0; next }
        $1 == "sub" || $1 == "ssb" { want = 0 }'
}

# intel_key_fetch DEST: Intel's apt key fetched, then written to DEST only
# when it is the one key INTEL_KEY_FPR names; read by gpg in a keyring of
# its own, so root's is not touched.
intel_key_fetch() {
    local dest="$1" tmp home fprs
    command -v gpg >/dev/null 2>&1 \
        || { echo "no gpg: Intel's apt key cannot be checked against its pinned fingerprint (apt-get install gnupg)"; return 1; }
    tmp=$(mktemp); home=$(mktemp -d)
    if ! curl -fsSL "$INTEL_KEY_URL" -o "$tmp"; then
        rm -rf "$tmp" "$home"; echo "${INTEL_KEY_URL}: not fetched"; return 1
    fi
    fprs=$(key_fprs "$(GNUPGHOME="$home" gpg --batch --show-keys --with-colons "$tmp" 2>/dev/null || true)")
    if [ "$fprs" != "$INTEL_KEY_FPR" ]; then
        rm -rf "$tmp" "$home"
        echo "refused: ${INTEL_KEY_URL} serves the key(s) $(printf '%s' "${fprs:-none}" | tr '\n' ' '), not the pinned ${INTEL_KEY_FPR}"
        return 1
    fi
    install -m 0644 "$tmp" "$dest"
    rm -rf "$tmp" "$home"
}

# The simulation runs against the host's own lists plus Intel's, in a
# temporary directory: /etc/apt and /var/lib/apt are not touched.
simulate_install() {
    local t; t=$(mktemp -d); chmod 755 "$t"
    mkdir -p "$t/keyrings" "$t/parts"
    cp -a /var/lib/apt/lists "$t/lists"; mkdir -p "$t/lists/partial"
    cp /etc/apt/sources.list.d/* "$t/parts/" 2>/dev/null || true
    intel_key_fetch "$t/keyrings/intel-sgx.asc" || { rm -rf "$t"; return 1; }
    echo "deb [signed-by=$t/keyrings/intel-sgx.asc arch=amd64] ${INTEL_REPO} ${SUITE} main" > "$t/parts/intel-sgx.list"
    local opts=(-o "Dir::State::Lists=$t/lists" -o "Dir::Etc::SourceParts=$t/parts" -o "Dir::Etc::SourceList=/etc/apt/sources.list")
    apt-get "${opts[@]}" update -qq 2>&1 | grep -v unsandboxed || true
    local plan rc=0 refused
    plan=$(LC_ALL=C apt-get "${opts[@]}" -s install --no-install-recommends "${PACKAGES[@]}" 2>&1) || rc=$?
    rm -rf "$t"
    printf '%s\n' "$plan" | grep -E '^(Inst|E:|[0-9]+ upgraded)' || true
    [ "$rc" -eq 0 ] || { echo "the simulation failed (exit ${rc})"; return 1; }
    if ! refused=$(plan_refusal "$plan"); then
        printf '%s\n' "$refused" | sed 's/^/    refused: /'
        echo "the simulation would REMOVE, UPGRADE or REINSTALL a package already installed: refused"
        return 1
    fi
}

install_packages() {
    install -d /etc/apt/keyrings
    intel_key_fetch "$INTEL_KEYRING" || return 1
    echo "deb [signed-by=${INTEL_KEYRING} arch=amd64] ${INTEL_REPO} ${SUITE} main" > "$INTEL_LIST"
    apt-get update -qq 2>&1 | grep -v unsandboxed || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PACKAGES[@]}"
}

cmd_install() {
    need_root
    local pkgs; pkgs=$(printf '%s ' "${PACKAGES[@]}")
    run_step "install: simulate (${SUITE})" simulate_install
    plan "apt-get -s install --no-install-recommends ${pkgs}against /var/lib/apt/lists + ${INTEL_REPO} ${SUITE}, in a temporary directory" \
         "refused if any line is Remv or Purg, or an Inst whose package is already installed (its version in brackets right after the name: upgrade, downgrade, reinstall)"
    run_step "install: packages" install_packages
    plan "curl -fsSL ${INTEL_KEY_URL} -o ${INTEL_KEYRING}, refused unless its fingerprint is ${INTEL_KEY_FPR}" \
         "echo 'deb [signed-by=${INTEL_KEYRING} arch=amd64] ${INTEL_REPO} ${SUITE} main' > ${INTEL_LIST}" \
         "apt-get update; apt-get install -y --no-install-recommends ${pkgs}"
    run_step "install: memlock limit" memlock_write "$MEMLOCK_FILE"
    plan "${MEMLOCK_FILE}, 0644, when it differs (a file that differs kept once as .occam-orig):" \
         "    * soft memlock unlimited" "    * hard memlock unlimited"
}

# swap-off (opt-in): never part of install or all without --with-swap-off;
# a TD host keeps no swap (host-audit.sh, section 6).
cmd_swap_off() {
    need_root
    run_step "swap-off" swap_off_apply "$FSTAB_FILE"
    plan "swapoff -a" \
         "${FSTAB_FILE}: each active swap line commented out (# occam-swap-off: <line>), the file kept first as ${FSTAB_FILE}.occam-before-swap-off-<UTC>; nothing written without one"
}

# grub_apply: the rewrite written (the file kept first), then update-grub.
grub_apply() {
    local new backup
    new=$(grub_tdx_rewrite < "$GRUB_DEFAULT_FILE") || return 1
    backup="${GRUB_DEFAULT_FILE}.occam-before-tdx-$(date -u +%Y%m%dT%H%M%SZ)"
    cp -p "$GRUB_DEFAULT_FILE" "$backup"
    echo "kept: ${backup}"
    printf '%s\n' "$new" > "$GRUB_DEFAULT_FILE"
    # Read back: the file now holds what the rewrite leaves unchanged.
    [ "$(grub_tdx_rewrite < "$GRUB_DEFAULT_FILE")" = "$(cat "$GRUB_DEFAULT_FILE")" ] \
        || { echo "the file written is not stable under the rewrite"; return 1; }
    grep -E '^GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$GRUB_DEFAULT_FILE"
    update-grub
}

cmd_grub() {
    need_root
    [ -f "$GRUB_DEFAULT_FILE" ] || fail_step "grub: command line" "no ${GRUB_DEFAULT_FILE}"
    local over new current running
    over=$(grub_d_overrides "$GRUB_D_DIR")
    if [ -n "$over" ]; then
        fail_step "grub: command line" "${over//$'\n'/ } sets the command line after ${GRUB_DEFAULT_FILE}: edit it by hand"
    fi
    new=$(grub_tdx_rewrite < "$GRUB_DEFAULT_FILE" 2>&1) || fail_step "grub: command line" "$new"
    current=$(cat "$GRUB_DEFAULT_FILE")
    running=$(cmdline_tdx_verdict "$(cat /proc/cmdline 2>/dev/null || true)")
    if [ "$new" = "$current" ]; then
        ok_step "grub: command line" "already: nohibernate kvm_intel.tdx=1, no iommu=pt; running kernel: ${running}"
        print_success "${GRUB_DEFAULT_FILE} already: nohibernate kvm_intel.tdx=1, no iommu=pt; nothing written"
        [ "$running" = ok ] || print_warning "the running kernel's command line ${running}: if update-grub has not run since the file was edited, run it; then reboot (not done here)"
        return 0
    fi
    run_step "grub: command line" grub_apply
    plan "cp -p ${GRUB_DEFAULT_FILE} ${GRUB_DEFAULT_FILE}.occam-before-tdx-<UTC>" \
         "$(diff <(printf '%s\n' "$current") <(printf '%s\n' "$new") | grep -E '^[<>]' | sed 's/^</before:/; s/^>/after: /' || true)" \
         "update-grub"
    [ "$DRY_RUN" = true ] || print_warning "REBOOT NEEDED: the new command line takes effect at the next boot (this script never reboots); then status reads kvm_intel.tdx and the MSRs"
}

# kernel-pin hold|release: the hold and release of the kernel-pin block
# above, through this file's steps and log. Opt-in; never reboots.
cmd_kernel_pin() {
    case "${1:-}" in
        hold|release) [ $# -eq 1 ] || die "kernel-pin $1 takes no argument" ;;
        *) die "kernel-pin takes status, hold or release" ;;
    esac
    if [ "$DRY_RUN" = true ]; then
        print_section "kernel-pin: $1"
        "kernel_pin_$1" || fail_step "kernel-pin: $1" "refused (above)"
        ok_step "kernel-pin: $1"
    else
        run_step "kernel-pin: $1" "kernel_pin_$1"
    fi
}

register_platform() {
    systemctl start mpa_registration_tool.service || true
    [ -f "$MPA_LOG" ] && tail -n 8 "$MPA_LOG"
    local od_line="" f
    for f in "${EFIVARS}"/SgxRegistrationStatus-*; do [ -f "$f" ] && od_line=$(od -A d -t x1 "$f" | head -n 1); done
    local st; st=$(reg_status_from_od "$od_line")
    echo "UEFI registration status: ${st} (${od_line#* })"
    [ "$st" = complete ] && return 0
    echo "the platform is not registered with Intel: in the BIOS, enable SGX and SGX Auto MP Registration (and SGX Package Info In-Band Access on two sockets or more), reboot, then run this again; no TD on this host gets a quote until the status reads complete"
    return 1
}

cmd_register() {
    need_root
    run_step "register: registration agent" register_platform
    plan "systemctl start mpa_registration_tool.service" "tail ${MPA_LOG}" \
         "od ${EFIVARS}/SgxRegistrationStatus-* - bit 0 of the status byte must be set"
}

set_qcnl() {
    local url="$1"
    [ -f "$QCNL_CONF" ] || { echo "no ${QCNL_CONF}: install libsgx-dcap-default-qpl first"; return 1; }
    local backup="${QCNL_CONF}.orig"
    [ -f "$backup" ] || cp -a "$QCNL_CONF" "$backup"
    qcnl_set_pccs_url "$QCNL_CONF" "$url"
    local now; now=$(qcnl_pccs_url "$QCNL_CONF")
    echo "pccs_url: ${now} (the file before the first change: ${backup})"
    [ "$now" = "$url" ]
}

cmd_qcnl() {
    need_root
    local url=""
    case "${1:-}" in
        --pcs) url="$INTEL_PCS_URL" ;;
        --pccs) url="${2:-}"; [[ "$url" =~ ^https://.+/sgx/certification/v4/$ ]] \
                    || die "qcnl --pccs takes a URL ending in /sgx/certification/v4/, not '${url}'" ;;
        *) die "qcnl takes --pcs or --pccs URL" ;;
    esac
    run_step "qcnl: pccs_url" set_qcnl "$url"
    plan "cp -a ${QCNL_CONF} ${QCNL_CONF}.orig   (once: the file before the first change)" \
         "sed: \"pccs_url\": \"${url}\" in ${QCNL_CONF}, nothing else"
}

# set_qgs_transport unix|PORT: keep qgs.conf as it was before the first
# change in .orig, then set the transport.
set_qgs_transport() {
    [ -f "$QGS_CONF" ] || { echo "no ${QGS_CONF}: install tdx-qgs first"; return 1; }
    [ -f "${QGS_CONF}.orig" ] || cp -a "$QGS_CONF" "${QGS_CONF}.orig"
    qgs_set_transport "$QGS_CONF" "$1"
    echo "qgs.conf: $(qgs_transport "$QGS_CONF") (the file before the first change: ${QGS_CONF}.orig)"
}

# restart_qgs: restart, then require QGS where qgs.conf says it listens.
restart_qgs() {
    systemctl restart qgsd
    sleep 2
    systemctl is-active qgsd
    local transport listeners
    transport=$(qgs_transport "$QGS_CONF")
    listeners=$(vsock_listeners "$(ss --vsock -lpn)")
    echo "qgs.conf: ${transport}"
    journalctl -u qgsd -n 6 --no-pager -o cat || true
    case "$transport" in
        "unix "*) [ -S "${transport#unix }" ] || { echo "the socket ${transport#unix } does not exist"; return 1; } ;;
        "vsock "*) printf '%s\n' "$listeners" | grep -q -E "^${transport#vsock } qgs" \
                       || { echo "nothing named qgs listens on vsock ${transport#vsock }"; return 1; } ;;
    esac
    echo "QGS listens on ${transport}"
}

cmd_qgs() {
    need_root
    case "${1:-}" in
        "") ;;
        --unix) run_step "qgs: Unix socket" set_qgs_transport unix
                plan "cp -a ${QGS_CONF} ${QGS_CONF}.orig   (once)" "sed: 'port =' commented out in ${QGS_CONF}" ;;
        --vsock) [[ "${2:-}" =~ ^[0-9]+$ ]] || die "qgs --vsock takes a port number, not '${2:-}'"
                run_step "qgs: vsock ${2}" set_qgs_transport "$2"
                plan "cp -a ${QGS_CONF} ${QGS_CONF}.orig   (once)" "sed: 'port = ${2}' in ${QGS_CONF}" ;;
        *) die "qgs takes nothing, --unix, or --vsock PORT" ;;
    esac
    run_step "qgs: restart qgsd" restart_qgs
    plan "systemctl restart qgsd" "require: the Unix socket exists, or qgs listens on the vsock port (ss --vsock -lpn)"
}

#################################################################
# qgs-watchdog - qgsd restarted when Intel PCS refused its PCK request for
# a zero PPID (the QGS stops quoting 7 days after it starts)
#################################################################

# qgs_watchdog_log PRIORITY MESSAGE: one line in the journal under the
# watchdog's identifier (journalctl -t occam-qgs-watchdog), and on the
# terminal when there is one: under the timer, stdout is the journal already.
qgs_watchdog_log() {
    logger -t "$QGS_WATCHDOG_UNIT" -p "daemon.$1" -- "$2" || true
    if [ -t 1 ]; then echo "$2"; fi
}

# qgs_watchdog_check [--pid PID]: what `run` would do now, changing
# nothing. Exit 0 when it would leave qgsd alone, 1 when it would restart
# it, 2 when it cannot tell. --pid reads the lines of another qgsd process,
# a past one included: what the watchdog would have done to it.
qgs_watchdog_check() {
    local pid="" running lines decision
    case "${1:-}" in
        "") ;;
        --pid) [[ "${2:-}" =~ ^[0-9]+$ ]] || { print_error "qgs-watchdog check --pid takes a process number, not '${2:-}'"; exit 2; }
               pid="$2" ;;
        *) print_error "qgs-watchdog check takes nothing, or --pid PID"; exit 2 ;;
    esac
    running=$(qgs_running_pid)
    if [ -z "$pid" ]; then
        if [ -z "$running" ]; then echo "qgsd is not running: nothing to watch (the watchdog never starts it)"; exit 0; fi
        pid="$running"
    fi
    if [ "$(id -u)" -ne 0 ]; then echo "cannot tell: run as root to read qgsd's journal"; exit 2; fi
    lines=$(qgs_journal "$pid")
    if [ -z "$lines" ] || [ "$lines" = "-- No entries --" ]; then
        echo "cannot tell: the journal holds no line of qgsd process ${pid}"; exit 2
    fi
    if [ "$pid" = "$running" ]; then
        echo "qgsd process ${pid}, running"
    else
        echo "qgsd process ${pid}, not the running one (${running:-none}): what the watchdog would have done to it"
    fi
    decision=$(qgs_watchdog_decision "$(qgs_pck_verdict "$(printf '%s\n' "$lines" | qgs_last_pck)")" "$(qgs_watchdog_last_restart)" "$(date +%s)")
    echo "$decision"
    case "$decision" in restart:*) exit 1 ;; esac
    exit 0
}

# qgs_watchdog_run: the timer's run, as root. On the zero PPID's 400 the
# time is written first - a restart that fails is not retried every minute
# either - then the reason logged, then qgsd restarted by restart_qgs, which
# requires QGS listening where qgs.conf says. A restart held back by the
# rate limit is logged at each run (at most MIN_INTERVAL / 60 lines), a
# warning once per distinct line; a healthy qgsd, or none running, is
# silent: nothing is started, nothing but qgsd is restarted.
qgs_watchdog_run() {
    [ "$(id -u)" -eq 0 ] || die "qgs-watchdog run reads qgsd's journal and restarts it: run it as root"
    local pid now decision
    pid=$(qgs_running_pid)
    [ -n "$pid" ] || return 0
    now=$(date +%s)
    decision=$(qgs_watchdog_decision "$(qgs_pck_verdict "$(qgs_journal "$pid" | qgs_last_pck)")" "$(qgs_watchdog_last_restart)" "$now")
    case "$decision" in
        restart:*)
            mkdir -p "$QGS_WATCHDOG_STATE_DIR"
            echo "$now" > "$QGS_WATCHDOG_LAST_RESTART"
            qgs_watchdog_log warning "restarting qgsd (process ${pid}): ${decision#restart: }"
            if restart_qgs; then
                qgs_watchdog_log notice "qgsd restarted, now process $(qgs_running_pid)"
            else
                qgs_watchdog_log err "qgsd restarted, but QGS does not listen where ${QGS_CONF} says: journalctl -u qgsd"
                return 1
            fi ;;
        rate-limited:*)
            qgs_watchdog_log warning "$decision" ;;
        warn:*)
            if [ "$(cat "$QGS_WATCHDOG_LAST_WARNING" 2>/dev/null || true)" != "$decision" ]; then
                mkdir -p "$QGS_WATCHDOG_STATE_DIR"
                echo "$decision" > "$QGS_WATCHDOG_LAST_WARNING"
                qgs_watchdog_log warning "$decision"
            fi ;;
    esac
}

# qgs_watchdog_install_files SOURCE: the copy the units run, the two units,
# the timer enabled and started, then the copy's verdict. Every command is
# checked: run_step runs a step without set -e.
qgs_watchdog_install_files() {
    local src="$1" unit="${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}"
    if [ "$src" != "$QGS_WATCHDOG_BIN" ]; then install -D -m 0755 "$src" "$QGS_WATCHDOG_BIN" || return 1; fi
    rm -f "$QGS_WATCHDOG_OLD_BIN" || return 1
    qgs_watchdog_service_unit > "${unit}.service" || return 1
    qgs_watchdog_timer_unit > "${unit}.timer" || return 1
    chmod 0644 "${unit}.service" "${unit}.timer" || return 1
    systemctl daemon-reload || return 1
    systemctl enable --now "${QGS_WATCHDOG_UNIT}.timer" || return 1
    systemctl list-timers --no-pager "${QGS_WATCHDOG_UNIT}.timer"
    echo "the installed copy's verdict now (exit 1 only says the timer's next run restarts qgsd):"
    bash "$QGS_WATCHDOG_BIN" qgs-watchdog check || true
}

# qgs_watchdog_remove_files: the timer stopped and disabled, the units, the
# copy and the state directory gone; qgsd left as it is.
qgs_watchdog_remove_files() {
    local unit="${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}"
    systemctl disable --now "${QGS_WATCHDOG_UNIT}.timer" || true
    rm -f "${unit}.service" "${unit}.timer" "$QGS_WATCHDOG_BIN" "$QGS_WATCHDOG_OLD_BIN" || return 1
    rm -rf "$QGS_WATCHDOG_STATE_DIR" || return 1
    systemctl daemon-reload || return 1
    systemctl reset-failed "${QGS_WATCHDOG_UNIT}.service" 2>/dev/null || true
    if [ -e "${unit}.service" ] || [ -e "${unit}.timer" ] || [ -e "$QGS_WATCHDOG_BIN" ] || [ -e "$QGS_WATCHDOG_STATE_DIR" ]; then
        echo "something of the watchdog is left"; return 1
    fi
    echo "the watchdog is removed; qgsd, left as it is: $(systemctl is-active qgsd 2>/dev/null || true)"
}

cmd_qgs_watchdog() {
    local action="${1:-}"
    [ $# -eq 0 ] || shift
    case "$action" in
        check) qgs_watchdog_check "$@" ;;
        run)
            [ $# -eq 0 ] || die "qgs-watchdog run takes no argument"
            if [ "$DRY_RUN" = true ]; then qgs_watchdog_check; else qgs_watchdog_run; fi ;;
        install)
            [ $# -eq 0 ] || die "qgs-watchdog install takes no argument"
            need_root
            local self; self=$(readlink -f "${BASH_SOURCE[0]}")
            run_step "qgs-watchdog: install" qgs_watchdog_install_files "$self"
            local -a service timer
            mapfile -t service < <(qgs_watchdog_service_unit)
            mapfile -t timer < <(qgs_watchdog_timer_unit)
            plan "install -D -m 0755 ${self} ${QGS_WATCHDOG_BIN}   (unless it is that copy); rm -f ${QGS_WATCHDOG_OLD_BIN}" \
                 "${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}.service, 0644:" "${service[@]/#/    }" \
                 "${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}.timer, 0644:" "${timer[@]/#/    }" \
                 "systemctl daemon-reload; systemctl enable --now ${QGS_WATCHDOG_UNIT}.timer" \
                 "bash ${QGS_WATCHDOG_BIN} qgs-watchdog check   (the copy's verdict now)" ;;
        remove)
            [ $# -eq 0 ] || die "qgs-watchdog remove takes no argument"
            need_root
            run_step "qgs-watchdog: remove" qgs_watchdog_remove_files
            plan "systemctl disable --now ${QGS_WATCHDOG_UNIT}.timer" \
                 "rm -f ${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}.service ${SYSTEMD_UNIT_DIR}/${QGS_WATCHDOG_UNIT}.timer ${QGS_WATCHDOG_BIN}" \
                 "rm -rf ${QGS_WATCHDOG_STATE_DIR}" \
                 "systemctl daemon-reload; systemctl reset-failed ${QGS_WATCHDOG_UNIT}.service" \
                 "qgsd: left as it is" ;;
        *) die "qgs-watchdog takes check [--pid PID], run, install or remove" ;;
    esac
}

#################################################################
# main
#################################################################

main() {
    local args=() a
    while [ $# -gt 0 ]; do
        case "$1" in
            --dry-run) DRY_RUN=true ;;
            --suite) SUITE="${2:?--suite needs a name}"; shift ;;
            --with-grub) WITH_GRUB=true ;;
            --with-kernel-pin) WITH_KERNEL_PIN=true ;;
            --with-swap-off) WITH_SWAP_OFF=true ;;
            --help|-h) usage 0 ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    [ ${#args[@]} -gt 0 ] || usage 1
    [ -n "$SUITE" ] || SUITE=$(suite_for_codename "$(os_codename "$OS_RELEASE_FILE")")
    [[ "$SUITE" =~ ^[a-z]+$ ]] || die "--suite takes a lower-case codename, not '${SUITE}'"

    local sub="${args[0]}"
    case "$sub" in
        self-test)
            # The self-test is the repository's (its fixtures are recorded
            # lines of particular hosts): it defines self_test and sources
            # this file. A copy of this file alone has none.
            declare -F self_test >/dev/null || die "no self-test in this copy: it ships with the source repository's TDX host script"
            self_test; return ;;
        status) cmd_status; return ;;
        kernel-pin)
            case "${args[1]:-}" in
                status) [ ${#args[@]} -eq 2 ] || die "kernel-pin status takes no argument"
                        print_section "Kernel pin - $(hostname) - $(date -u +%FT%TZ)"; kernel_pin_report; return ;;
                hold|release) ;;
                *) die "kernel-pin takes status, hold or release" ;;
            esac ;;
    esac
    # The watchdog's check and run write no log file and print no summary:
    # the timer runs `run` every minute.
    if [ "$sub" = qgs-watchdog ]; then
        case "${args[1]:-}" in check|run) cmd_qgs_watchdog "${args[@]:1}"; return ;; esac
    fi

    if [ "$DRY_RUN" != true ]; then
        mkdir -p /var/log/occam
        LOG_FILE="/var/log/occam/tdx-host-$(date -u +%Y%m%dT%H%M%SZ).log"
    fi
    trap print_summary EXIT
    echo "oCCAM TDX host configuration v${VERSION} - $(date -u +%FT%TZ) - $(printf '%s ' "${args[@]}")"

    case "$sub" in
        install)  cmd_install ;;
        register) cmd_register ;;
        qcnl)     cmd_qcnl "${args[@]:1}" ;;
        qgs)      cmd_qgs "${args[@]:1}" ;;
        qgs-watchdog) cmd_qgs_watchdog "${args[@]:1}" ;;
        grub)     cmd_grub ;;
        swap-off) cmd_swap_off ;;
        kernel-pin) cmd_kernel_pin "${args[@]:1}" ;;
        all)      cmd_install
                  # Before register, which the BIOS can stop: the command
                  # line is then written, and one reboot serves both.
                  [ "$WITH_SWAP_OFF" != true ] || cmd_swap_off
                  [ "$WITH_GRUB" != true ] || cmd_grub
                  cmd_register; cmd_qcnl --pcs; cmd_qgs
                  [ "$WITH_KERNEL_PIN" != true ] || cmd_kernel_pin hold
                  # The QGS watchdog: installed by every `all`, idempotent
                  # (the units rewritten, the timer enabled again).
                  cmd_qgs_watchdog install
                  trap - EXIT; print_summary; cmd_status ;;
        *) die "unknown subcommand '${sub}' (--help)" ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
