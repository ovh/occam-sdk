#!/usr/bin/env bash

#################################################################
# oCCAM SEV-SNP Host Configuration v1.0.0
#
# Purpose: bring the operating system of an AMD SEV-SNP host to what oCCAM
#          needs, the BIOS excepted: say what is left (check), then do the
#          part a script can do (prepare). host-tee.sh --audit and
#          --configure call it after host-audit.sh.
#
# Subcommands:
#   host check          read-only: what is left of the host's OS (OS, CPU,
#                       kernel 6.11+ and its SEV options, GRUB file, the
#                       running command line, swap, AMDSEV's QEMU, SEV-SNP
#                       in kvm_amd), each line OK, TODO (prepare's),
#                       REBOOT, BIOS or REFUSED; then the BIOS settings the
#                       running kernel says are missing, each with its
#                       evidence (the whole checklist while the command line
#                       is not yet right). Needs no root.
#   host prepare        does the TODO lines, each step idempotent, the first
#                       refusal stopping it: the distribution's 6.11+ kernel
#                       when the stock one is older (Ubuntu 24.04:
#                       linux-generic-hwe-24.04), grub (below), swap off (now
#                       and in /etc/fstab, the file kept first), AMDSEV's QEMU
#                       built at AMDSEV_REV into AMDSEV_DIR and held confined;
#                       then REBOOT NEEDED and the BIOS checklist, or, once
#                       rebooted, the audit, and on Ubuntu kernel-pin hold when
#                       it says READY. Ubuntu 24.04+ and Debian 12+ (Debian
#                       written for, not yet run there).
#   openstack check     read-only: host check for an OpenStack Nova SEV-SNP
#                       compute host: AMDSEV's QEMU skipped (Nova runs the
#                       distribution's QEMU and libvirt), then the ovmf
#                       package's OVMF.fd copied to
#                       /var/lib/libvirt/firmware/OVMF.snp.fd (the same
#                       SHA-256), its QEMU firmware descriptor
#                       /etc/qemu/firmware/30-edk2-x86_64-sev-snp.json, the
#                       udev rule giving /dev/sev to group kvm 0660, AppArmor's
#                       /dev/sev rw, in local/abstractions/libvirt-qemu,
#                       virsh domcapabilities offering sev-snp, nova.conf's
#                       ram_allocation_ratio (its value only: the file holds
#                       a password), and Nova's serial console listening on a
#                       public address (REFUSED, prepare edits nothing of it);
#                       then the controller's commands, printed.
#   openstack prepare   host prepare's steps without AMDSEV, then each of
#                       those written only when it differs (the file kept
#                       first), udev and AppArmor reloaded and libvirt and
#                       nova-compute restarted only when something changed.
#                       With OCCAM_OPENSTACK_AMDSEV_OVMF=<file> or
#                       OCCAM_OPENSTACK_AMDSEV_CP=https://<domain> (fetched
#                       with OCCAM_FIRMWARE_CMD, the SDK's occam-firmware),
#                       the AmdSev OVMF that occam-image cVMs launched by Nova
#                       boot: then EVERY SEV-SNP guest of the host boots it.
#   grub                /etc/default/grub's command line for an SNP host:
#                       mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1 in
#                       GRUB_CMDLINE_LINUX_DEFAULT (another value of the three
#                       dropped), every iommu=pt dropped from both lines; a
#                       line already right kept byte for byte; the file kept
#                       first (grub.occam-before-snp-<UTC>), then update-grub,
#                       REBOOT NEEDED said. Refused when /etc/default/grub.d
#                       sets either line.
#   kernel-pin status|hold|release
#                       the running kernel held: apt-mark hold on its
#                       packages and metapackages, and an unattended-upgrades
#                       blacklist in /etc/apt/apt.conf.d/52occam-kernel-pin;
#                       release undoes exactly what hold did; status is
#                       read-only. Refused while a newer kernel is installed.
#
# Options (anywhere on the line):
#   --dry-run           print every command that would run; run nothing
#   --help, -h
#
# Usage (the SEV-SNP host, as root):
#   ./host-snp.sh host check
#   sudo ./host-snp.sh --dry-run host prepare
#   sudo ./host-snp.sh host prepare
#
# Never reboots, never touches the BIOS. A changing run's output is written
# whole to /var/log/occam/host-snp-<UTC>.log and ends with a summary table.
# The audit it reads (the command line, the BIOS findings, the verdict) is
# host-audit.sh beside this file (AUDIT_SCRIPT, OCCAM_AUDIT_SCRIPT), the
# QEMU confinement image-guest.sh beside it (OCCAM_IMAGE_GUEST).
#
# Sourcing this file defines its functions and runs nothing: the operator
# scripts of the source repository source it.
#################################################################

set -euo pipefail
IFS=$'\n\t'

HOST_SNP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_SNP_VERSION="1.0.0"

# The caller's colours when it set them (a script that sources this file).
if [ -z "${NC:-}" ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
fi
DRY_RUN="${DRY_RUN:-false}"
LOG_FILE="${LOG_FILE:-}"
AMDSEV_DIR="${AMDSEV_DIR:-/opt/AMDSEV}"
# The commands the messages name (host-tee.sh's by default; occam-host and
# the operator scripts set theirs), and what comes after a ready host.
OCCAM_HOST_AUDIT_CMD="${OCCAM_HOST_AUDIT_CMD:-sudo ./host-tee.sh --audit}"
OCCAM_HOST_CONFIGURE_CMD="${OCCAM_HOST_CONFIGURE_CMD:-sudo ./host-tee.sh --configure}"
OCCAM_HOST_NEXT_STEP="${OCCAM_HOST_NEXT_STEP:-}"
# The image launcher whose qemu-confine block says how QEMU is confined.
if [ -z "${OCCAM_IMAGE_GUEST:-}" ]; then
    if [ -f "${HOST_SNP_DIR}/image-guest.sh" ]; then OCCAM_IMAGE_GUEST="${HOST_SNP_DIR}/image-guest.sh"
    else OCCAM_IMAGE_GUEST="${HOST_SNP_DIR}/../image/image-guest.sh"; fi
fi

#################################################################
# Display and steps
#################################################################

print_section() { echo -e "\n${BOLD}${BLUE}=== $1 ===${NC}\n"; }
print_info()    { echo -e "${BLUE}[i]${NC} $*"; }
print_success() { echo -e "${GREEN}[+]${NC} $*"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $*"; }
print_error()   { echo -e "${RED}[x]${NC} $*"; }
die()           { print_error "$*"; exit 1; }

# kv_get FILE KEY: the value of the first KEY= line, CR removed, one pair of
# surrounding quotes removed. Nothing is evaluated.
kv_get() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    awk -v k="$key" '
        { sub(/\r$/, "") }
        index($0, k "=") == 1 {
            v = substr($0, length(k) + 2)
            if (v ~ /^".*"$/ || v ~ /^'\''.*'\''$/) v = substr(v, 2, length(v) - 2)
            print v; exit
        }' "$file"
}

# The one definition of how a launcher confines QEMU (qemu_confine_args,
# qemu_pid_alive, ...): image-guest.sh's qemu-confine block, read out of
# OCCAM_IMAGE_GUEST (the image launcher beside this file, or the
# repository's).
eval "$(sed -n '/^# >>> qemu-confine$/,/^# <<< qemu-confine$/p' "$OCCAM_IMAGE_GUEST" 2>/dev/null)"

# qemu_confine_report QEMU: one line, "ok <arguments>" when the launchers
# can confine that QEMU (-sandbox and the run user), else "REFUSED <reason>";
# status 1 then. Read by host check and prepare, so that a QEMU built
# without seccomp is said before its first launch. The run user shown is a
# placeholder, occam-qemu-guest: every launch takes its own slot's account
# (qemu_run_user_for).
qemu_confine_report() {
    local err rc=0 QEMU_RUN_USER=occam-qemu-guest
    declare -F qemu_confine_args >/dev/null || { echo "REFUSED no qemu-confine block in ${OCCAM_IMAGE_GUEST}"; return 1; }
    err=$(mktemp) || { echo "REFUSED mktemp failed"; return 1; }
    qemu_confine_args "$1" 2> "$err" || rc=$?
    if [ "$rc" -eq 0 ]; then
        local IFS=' '    # this script's IFS has no space: the arguments on one line
        echo "ok ${QEMU_CONFINE_ARGS[*]}"
    else
        echo "REFUSED $(tr '
' ' ' < "$err")"
    fi
    rm -f "$err"
    return "$rc"
}
STEP_NAMES=(); STEP_RESULTS=(); STEP_DURS=(); STEP_NOTES=()
CAPTURE=""        # the full output of the last step, for reading values from
CAPTURE_DIR=""    # this run's one directory of CAPTUREs, removed by the summary

note() { STEP_NOTES[$((${#STEP_NOTES[@]} - 1))]+="${STEP_NOTES[$((${#STEP_NOTES[@]} - 1))]:+ }$*"; }

show_cmd() {
    local out="" a
    for a in "$@"; do out+="$(printf '%q' "$a") "; done
    echo -e "${BOLD}+ ${out% }${NC}"
}

# new_capture: CAPTURE set to a fresh file of this run's one directory
# (made at the first step, removed by the summary).
new_capture() {
    { [ -n "$CAPTURE_DIR" ] && [ -d "$CAPTURE_DIR" ]; } || CAPTURE_DIR=$(mktemp -d)
    CAPTURE="${CAPTURE_DIR}/step-${#STEP_NAMES[@]}"
    : > "$CAPTURE"
}

# run_step NAME CMD...: shows the command, runs it, shows and logs ALL of its
# output (tee, never grep/head/tail), records OK/FAILED and the duration, and
# stops the run on a failure.
run_step() {
    local name="$1"; shift
    STEP_NAMES+=("$name"); STEP_NOTES+=("")
    print_section "$name"
    show_cmd "$@"
    if [ "$DRY_RUN" = true ]; then
        STEP_RESULTS+=("DRY"); STEP_DURS+=("-")
        CAPTURE=""
        return 0
    fi
    new_capture
    local t0=$SECONDS rc
    set +e
    "$@" 2>&1 | tee "$CAPTURE"
    rc=${PIPESTATUS[0]}
    set -e
    STEP_DURS+=("$((SECONDS - t0))s")
    if [ "$rc" -eq 0 ]; then
        STEP_RESULTS+=("OK")
    else
        STEP_RESULTS+=("FAILED")
        note "exit ${rc}"
        print_error "step '${name}' failed (exit ${rc}); stopping"
        exit 1
    fi
}

# run_soft_step NAME CMD...: run_step for a step whose failure is said in
# the summary (FAILED, its exit) and does NOT stop the run: the audit at the
# end of host prepare, which says NOT READY with a status of its own. Returns 0 either way.
run_soft_step() {
    local name="$1"; shift
    STEP_NAMES+=("$name"); STEP_NOTES+=("")
    print_section "$name"
    show_cmd "$@"
    if [ "$DRY_RUN" = true ]; then
        STEP_RESULTS+=("DRY"); STEP_DURS+=("-")
        CAPTURE=""
        return 0
    fi
    new_capture
    local t0=$SECONDS rc
    set +e
    "$@" 2>&1 | tee "$CAPTURE"
    rc=${PIPESTATUS[0]}
    set -e
    STEP_DURS+=("$((SECONDS - t0))s")
    if [ "$rc" -eq 0 ]; then
        STEP_RESULTS+=("OK")
    else
        STEP_RESULTS+=("FAILED")
        note "exit ${rc}, not fatal: the run goes on"
        print_warning "step '${name}' failed (exit ${rc}); not fatal, going on"
    fi
    return 0
}

# fail_step NAME MESSAGE: a guard of this script refused.
fail_step() {
    STEP_NAMES+=("$1"); STEP_RESULTS+=("FAILED"); STEP_DURS+=("-"); STEP_NOTES+=("$2")
    print_error "$1: $2"
    exit 1
}
ok_step() {
    STEP_NAMES+=("$1"); STEP_RESULTS+=("$( [ "$DRY_RUN" = true ] && echo DRY || echo OK )"); STEP_DURS+=("-"); STEP_NOTES+=("${2:-}")
}

# What grub edits and reads (a test points them elsewhere; the same
# variables as host-tdx.sh's).
GRUB_DEFAULT_FILE="${OCCAM_GRUB_DEFAULT:-/etc/default/grub}"
GRUB_D_DIR="${OCCAM_GRUB_D_DIR:-/etc/default/grub.d}"
PROC_CMDLINE="${OCCAM_PROC_CMDLINE:-/proc/cmdline}"

#################################################################
# The running kernel, held
#################################################################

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

#################################################################
# The command line: grub
#################################################################

# >>> grub-snp-rewrite
# grub_snp_rewrite: /etc/default/grub on stdin, on stdout the same with
# mem_encrypt=on, kvm_amd.sev=1 and kvm_amd.sev_es=1 in
# GRUB_CMDLINE_LINUX_DEFAULT (another value of any of the three dropped from
# both lines; the line added at the end when the file has none) and every
# iommu=pt dropped from GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT
# (it turns SEV-SNP off).
# Ported from host-tdx.sh's grub_tdx_rewrite, its rules
# unchanged: a line it does not change is written byte for byte, a changed
# one has its words joined by one space; exit 1, a reason on stderr, when
# one of the two is set twice, indented or through export, or is not one
# double-quoted value without $, a backquote or a backslash.
grub_snp_rewrite() {
    local line name value word seen_linux=0 seen_default=0 changed has_me has_sev has_es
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
        kept=(); changed=0; has_me=0; has_sev=0; has_es=0
        for word in "${words[@]}"; do
            case "$word" in
                iommu=pt) changed=1; continue ;;
                mem_encrypt=on) has_me=1 ;;
                mem_encrypt=*) changed=1; continue ;;
                kvm_amd.sev=1) has_sev=1 ;;
                kvm_amd.sev=*) changed=1; continue ;;
                kvm_amd.sev_es=1) has_es=1 ;;
                kvm_amd.sev_es=*) changed=1; continue ;;
            esac
            kept+=("$word")
        done
        if [ "$name" = GRUB_CMDLINE_LINUX_DEFAULT ]; then
            [ "$has_me" -eq 1 ] || { kept+=(mem_encrypt=on); changed=1; }
            [ "$has_sev" -eq 1 ] || { kept+=(kvm_amd.sev=1); changed=1; }
            [ "$has_es" -eq 1 ] || { kept+=(kvm_amd.sev_es=1); changed=1; }
        fi
        if [ "$changed" -eq 0 ]; then printf '%s\n' "$line"; continue; fi
        printf '%s="%s"\n' "$name" "$(IFS=' '; echo "${kept[*]}")"
    done
    [ "$seen_default" -gt 0 ] || printf '%s\n' 'GRUB_CMDLINE_LINUX_DEFAULT="mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1"'
}
# <<< grub-snp-rewrite

# grub_d_overrides DIR: the files of DIR (grub.d, sourced after
# /etc/default/grub, so they win) that set either command line, one a line
# (host-tdx.sh's, the same rule).
grub_d_overrides() {
    local f
    for f in "$1"/*.cfg; do
        [ -f "$f" ] || continue
        grep -qE '^[[:space:]]*(export[[:space:]]+)?GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$f" && echo "$f"
    done
    return 0
}

# snp_cmdline_problems CMDLINE: what CMDLINE lacks for an SNP host, one
# "WARN ..." or "FAIL ..." line each, nothing when it has everything. Not a
# reading of its own: the audit's audit_amd_cmdline (AUDIT_SCRIPT, by
# default host-audit.sh beside this file), sourced in a child bash (its
# readonly names would collide with this file's) with its check_* printers
# replaced. A missing audit script is a FAIL line.
AUDIT_SCRIPT="${AUDIT_SCRIPT:-${OCCAM_AUDIT_SCRIPT:-${HOST_SNP_DIR}/host-audit.sh}}"
snp_cmdline_problems() {
    local audit="$AUDIT_SCRIPT"
    [ -f "$audit" ] || { echo "FAIL no ${audit} beside this script: the command line cannot be judged"; return 0; }
    bash -c 'source "$1" >/dev/null 2>&1 || exit 3
        declare -F audit_amd_cmdline >/dev/null || exit 3
        check_pass() { :; }; check_info() { :; }; check_skip() { :; }
        check_warn() { printf "WARN %s\n" "$1"; }
        check_fail() { printf "FAIL %s\n" "$1"; }
        audit_amd_cmdline "$2"' _ "$audit" "$1" \
        || echo "FAIL ${audit} could not be read for its audit_amd_cmdline"
    return 0
}

# grub_apply: the rewrite written (the file kept first), then update-grub.
grub_apply() {
    local new backup
    new=$(grub_snp_rewrite < "$GRUB_DEFAULT_FILE") || return 1
    backup="${GRUB_DEFAULT_FILE}.occam-before-snp-$(date -u +%Y%m%dT%H%M%SZ)"
    cp -p "$GRUB_DEFAULT_FILE" "$backup" || return 1
    echo "kept: ${backup}"
    printf '%s\n' "$new" > "$GRUB_DEFAULT_FILE"
    # Read back: the file now holds what the rewrite leaves unchanged.
    [ "$(grub_snp_rewrite < "$GRUB_DEFAULT_FILE")" = "$(cat "$GRUB_DEFAULT_FILE")" ] \
        || { echo "the file written is not stable under the rewrite"; return 1; }
    grep -E '^GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$GRUB_DEFAULT_FILE"
    update-grub
}

cmd_grub() {
    local name="grub: command line (SME, SEV, SEV-ES, no iommu=pt)" over new current running
    [ -f "$GRUB_DEFAULT_FILE" ] || fail_step "$name" "no ${GRUB_DEFAULT_FILE}"
    over=$(grub_d_overrides "$GRUB_D_DIR")
    [ -z "$over" ] || fail_step "$name" "${over//$'\n'/ } sets the command line after ${GRUB_DEFAULT_FILE}: edit it by hand"
    new=$(grub_snp_rewrite < "$GRUB_DEFAULT_FILE" 2>&1) || fail_step "$name" "$new"
    current=$(cat "$GRUB_DEFAULT_FILE")
    running=$(snp_cmdline_problems "$(cat "$PROC_CMDLINE" 2>/dev/null || true)")
    if [ "$new" = "$current" ]; then
        ok_step "$name" "already right; running kernel: $([ -z "$running" ] && echo ok || echo 'NOT yet (reboot)')"
        print_success "${GRUB_DEFAULT_FILE} already: mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1, no iommu=pt; nothing written"
        [ -z "$running" ] || { printf '%s\n' "$running" | sed 's/^/  running kernel: /'; print_warning "the running kernel's command line is not the file's: if update-grub has not run since the file was edited, run it; then reboot (not done here)"; host_bios_report; }
        return 0
    fi
    if [ "$DRY_RUN" = true ]; then
        print_section "$name"
        echo "  cp -p ${GRUB_DEFAULT_FILE} ${GRUB_DEFAULT_FILE}.occam-before-snp-<UTC>"
        diff <(printf '%s\n' "$current") <(printf '%s\n' "$new") | grep -E '^[<>]' | sed 's/^</  before:/; s/^>/  after: /' || true
        echo "  update-grub"
        ok_step "$name" "would rewrite ${GRUB_DEFAULT_FILE}"
        return 0
    fi
    run_step "$name" grub_apply
    print_warning "REBOOT NEEDED: the new command line takes effect at the next boot (this script never reboots); then ${OCCAM_HOST_AUDIT_CMD}"
    host_bios_report
}

#################################################################
# host check | host prepare: the operating system of a bare SNP host
# brought to what an oCCAM SEV-SNP host needs, the BIOS excepted. It
# reimplements nothing that exists here: the command line is cmd_grub's,
# the running kernel's is judged by the audit (snp_cmdline_problems),
# QEMU's confinement by qemu_confine_report, the kernel pin by kernel-pin,
# the verdict by the audit itself. Ubuntu 24.04+ and Debian 12+ (Debian
# written for, not yet run there).
#################################################################

# What host reads (a test points them elsewhere).
OS_RELEASE_FILE="${OCCAM_OS_RELEASE:-/etc/os-release}"
CPUINFO_FILE="${OCCAM_CPUINFO:-/proc/cpuinfo}"
FSTAB_FILE="${OCCAM_FSTAB:-/etc/fstab}"
PROC_SWAPS="${OCCAM_PROC_SWAPS:-/proc/swaps}"
KVM_AMD_PARAMS="${OCCAM_KVM_AMD_PARAMS:-/sys/module/kvm_amd/parameters}"
BOOT_DIR="${OCCAM_BOOT_DIR:-/boot}"
# AMDSEV: a pinned revision of AMDESE/AMDSEV main. Its build.sh clones QEMU from
# AMDESE/qemu's snp-latest BRANCH, which moves: the QEMU commit built is
# recorded (AMDSEV's source-commit.qemu), not pinned.
AMDSEV_GIT_URL="https://github.com/AMDESE/AMDSEV.git"
AMDSEV_REV="${AMDSEV_REV:-6e0ef356e2d21513882abe4379a3fbadf8e51d62}"
# AMDSEV's build packages, plus git,
# sudo and libslirp-dev: AMDSEV's build_install_qemu runs
# `sudo apt-get install -y libslirp-dev` itself, and a minimal Debian has
# no sudo.
readonly AMDSEV_PACKAGES=(git sudo build-essential python3-venv python3-sphinx python3-sphinx-rtd-theme
    ninja-build pkg-config libglib2.0-dev flex bison libelf-dev libssl-dev debhelper nasm acpica-tools
    python-is-python3 libdw-dev:native libseccomp-dev libslirp-dev)
# The kernel options the audit requires of an SNP host (host-audit.sh's list).
readonly HOST_KCONFIG=(CONFIG_KVM_AMD_SEV CONFIG_SEV_GUEST CONFIG_AMD_MEM_ENCRYPT CONFIG_IOMMU_SUPPORT CONFIG_CRYPTO_DEV_CCP_DD)
HOST_REBOOT=()     # why a reboot is owed, one reason each

# host_os_verdict FILE: "ok ubuntu 24.04", "unobserved debian 13" (written
# for it, never run there), or "REFUSED <reason>".
host_os_verdict() {
    local id ver
    id=$(kv_get "$1" ID); ver=$(kv_get "$1" VERSION_ID)
    case "$id" in
        ubuntu)
            if ! [[ "$ver" =~ ^([0-9]+)\.([0-9]+)$ ]]; then echo "REFUSED Ubuntu VERSION_ID '${ver}' unread"
            elif [ "$((10#${BASH_REMATCH[1]}))" -gt 24 ] || { [ "$((10#${BASH_REMATCH[1]}))" -eq 24 ] && [ "$((10#${BASH_REMATCH[2]}))" -ge 4 ]; }; then echo "ok ubuntu ${ver}"
            else echo "REFUSED Ubuntu ${ver}: 24.04 or later is needed"; fi ;;
        debian)
            if ! [[ "$ver" =~ ^[0-9]+$ ]]; then echo "REFUSED Debian VERSION_ID '${ver}' unread (testing or sid?)"
            elif [ "$((10#$ver))" -ge 12 ]; then echo "unobserved debian ${ver}"
            else echo "REFUSED Debian ${ver}: 12 or later is needed"; fi ;;
        '') echo "REFUSED no ID in ${1}" ;;
        *) echo "REFUSED ${id}: Ubuntu 24.04+ or Debian 12+ only" ;;
    esac
    return 0
}

# host_cpu_verdict CPUINFO: "ok <model name>" for an AMD EPYC of family 25
# (Zen 3, Milan, the first with SEV-SNP) or later, else "REFUSED <reason>".
host_cpu_verdict() {
    local vendor family model
    vendor=$(awk -F'[[:space:]]*:[[:space:]]*' '$1 == "vendor_id" { print $2; exit }' "$1" 2>/dev/null)
    family=$(awk -F'[[:space:]]*:[[:space:]]*' '$1 == "cpu family" { print $2; exit }' "$1" 2>/dev/null)
    model=$(awk -F'[[:space:]]*:[[:space:]]*' '$1 == "model name" { print $2; exit }' "$1" 2>/dev/null)
    if [ "$vendor" != AuthenticAMD ]; then echo "REFUSED vendor '${vendor:-unread}': SEV-SNP needs an AMD EPYC"
    elif ! [[ "$family" =~ ^[0-9]+$ ]] || [ "$family" -lt 25 ]; then echo "REFUSED CPU family '${family:-unread}': SEV-SNP starts with family 25 (EPYC Milan)"
    elif [[ "$model" != *EPYC* ]]; then echo "REFUSED '${model:-unread}' is not an EPYC: no SEV-SNP"
    else echo "ok ${model} (family ${family})"; fi
    return 0
}

# host_kernel_release: the running kernel's release.
host_kernel_release() { printf '%s' "${OCCAM_KERNEL_RELEASE:-$(uname -r)}"; }

# host_kernel_verdict RELEASE: "ok" from 6.11 (KVM's SNP host support),
# "old", or "REFUSED <reason>".
host_kernel_verdict() {
    if ! [[ "$1" =~ ^([0-9]+)\.([0-9]+) ]]; then echo "REFUSED kernel release '${1}' unread"
    elif [ "${BASH_REMATCH[1]}" -gt 6 ] || { [ "${BASH_REMATCH[1]}" -eq 6 ] && [ "${BASH_REMATCH[2]}" -ge 11 ]; }; then echo ok
    else echo old; fi
    return 0
}

# host_kconfig_missing FILE: the options of HOST_KCONFIG not y or m in FILE,
# one a line; "no-config" when FILE cannot be read.
host_kconfig_missing() {
    [ -r "$1" ] || { echo no-config; return 0; }
    local o v
    for o in "${HOST_KCONFIG[@]}"; do
        v=$(sed -n "s/^${o}=//p" "$1" | head -n 1)
        [ "$v" = y ] || [ "$v" = m ] || echo "$o"
    done
    return 0
}

# host_kernel_package ID VERSION_ID: the distribution's metapackage of a
# 6.11+ kernel for an OS whose stock kernel is older, nothing when none is
# known here (Debian 12's is in bookworm-backports: added by hand).
host_kernel_package() {
    case "$1 $2" in
        "ubuntu 24.04") echo linux-generic-hwe-24.04 ;;
    esac
    return 0
}

# swap_active PROC_SWAPS: how many swap areas are in use.
swap_active() { awk 'NR > 1 && NF { n++ } END { print n + 0 }' "$1" 2>/dev/null || echo 0; }

# swap_fstab_lines FSTAB: the active (uncommented) swap entries.
swap_fstab_lines() { awk '!/^[[:space:]]*#/ && NF >= 3 && $3 == "swap"' "$1" 2>/dev/null; return 0; }

# swap_fstab_rewrite: fstab on stdin, on stdout the same with every active
# swap entry commented out by a marker; every other line byte for byte.
swap_fstab_rewrite() { awk '!/^[[:space:]]*#/ && NF >= 3 && $3 == "swap" { print "#occam-swap-off# " $0; next } { print }'; }

# host_kvm_param NAME: kvm_amd's parameter (Y, N), "absent" when kvm_amd
# is not loaded.
host_kvm_param() { cat "${KVM_AMD_PARAMS}/$1" 2>/dev/null || echo absent; }

# host_snp_state: "ok" when kvm_amd runs SEV-SNP; "cmdline" when the running
# kernel's command line still lacks what grub sets (reboot first); else
# "bios sev=.. sev_es=.. sev_snp=..": what is left is the BIOS's.
host_snp_state() {
    local probs
    probs=$(snp_cmdline_problems "$(cat "$PROC_CMDLINE" 2>/dev/null || true)")
    [ -z "$probs" ] || { echo cmdline; return 0; }
    if [ "$(host_kvm_param sev_snp)" = Y ]; then echo ok
    else echo "bios sev=$(host_kvm_param sev) sev_es=$(host_kvm_param sev_es) sev_snp=$(host_kvm_param sev_snp)"; fi
    return 0
}

# host_amdsev_state: "ok <confinement>", "missing" or "unconfined <reason>".
host_amdsev_state() {
    local q="${AMDSEV_DIR}/usr/local/bin/qemu-system-x86_64" conf
    [ -x "$q" ] || { echo missing; return 0; }
    if conf=$(qemu_confine_report "$q"); then echo "ok ${conf#ok }"; else echo "unconfined ${conf#REFUSED }"; fi
    return 0
}

# host_bios_checklist: the BIOS settings an SNP host needs, by the names of
# an AMI Aptio setup (the names vary with the vendor).
host_bios_checklist() {
    cat <<'EOF'
  The BIOS (never scripted; names of an AMI Aptio setup, the vendor's
  manual names them otherwise):
    SMEE (Secure Memory Encryption) .......... Enabled
    SEV Control ............................... Enabled
    SEV-ES ASID Space Limit ................... 1007 (Chipset > CPU Common Options;
                                                 the default leaves SEV-ES 0 ASIDs)
    SEV-SNP Support ........................... Enabled
    SNP Memory (RMP Table) Coverage ........... Enabled
    IOMMU ..................................... Enabled
    SVM (virtualization) ...................... Enabled
EOF
}

# host_kernel_log: the kernel's messages since boot (OCCAM_KERNEL_LOG, a
# file, in a test), as the audit reads them.
host_kernel_log() {
    if [ -n "${OCCAM_KERNEL_LOG:-}" ]; then cat "$OCCAM_KERNEL_LOG" 2>/dev/null
    else journalctl -k -b 0 --no-pager -o cat 2>/dev/null || dmesg 2>/dev/null; fi
    return 0
}

# host_bios_findings: the kernel log on stdin; on stdout one line per BIOS
# setting the running kernel says is missing, "SETTING|VALUE|EVIDENCE",
# nothing when SME, SEV, SEV-ES's ASIDs, the RMP table and the IOMMU's SNP
# support are all there. Meaningful only once the command line is right
# (mem_encrypt=on, no iommu=pt): before, the kernel's silence may be the
# command line's. Not a reading of its own: the audit's
# sme_active_line, asid_count, iommu_snp_line and iommu_passthrough_line,
# sourced in a child bash as snp_cmdline_problems does.
host_bios_findings() {
    local audit="$AUDIT_SCRIPT" log
    log=$(cat)
    [ -f "$audit" ] || { echo "?|?|no ${audit} beside this script: the BIOS cannot be judged"; return 0; }
    bash -c 'source "$1" >/dev/null 2>&1 || exit 3
        set +e; IFS=$'"'"'\n\t'"'"'
        log=$2; params=$3
        p() { cat "${params}/$1" 2>/dev/null || echo absent; }
        if [ ! -d "$params" ]; then echo "SVM Mode (virtualization)|Enabled|kvm_amd is not loaded"; exit 0; fi
        [ -n "$(sme_active_line <<< "$log")" ] || echo "SMEE (Secure Memory Encryption)|Enabled|SME not active: no \"Memory Encryption Features active: AMD SME\" line"
        [ "$(p sev)" = Y ] || echo "SEV Control|Enabled|kvm_amd sev=$(p sev)"
        es=$(asid_count SEV-ES <<< "$log")
        if [ "$(p sev_es)" != Y ] || [ "${es:-0}" = 0 ]; then
            echo "SEV-ES ASID Space Limit (Chipset > CPU Common Options)|1007|SEV-ES has ${es:-no} ASIDs, kvm_amd sev_es=$(p sev_es): the default limit leaves it none"
        fi
        grep -q "SEV-SNP: RMP table physical range" <<< "$log" \
            || echo "SEV-SNP Support, then SNP Memory (RMP Table) Coverage|Enabled, Enabled (Auto means disabled)|no RMP table allocated"
        if [ -n "$(iommu_passthrough_line <<< "$log")" ] || [ -z "$(iommu_snp_line <<< "$log")" ]; then
            echo "IOMMU|Enabled|no \"AMD-Vi: IOMMU SNP support enabled\" line"
        fi' _ "$audit" "$log" "$KVM_AMD_PARAMS" || echo "?|?|${audit} could not be read"
    return 0
}

# host_bios_report: what to set in the BIOS, as precisely as the running
# kernel allows: the settings it says are missing once the command line is
# right, else the whole checklist to check during the reboot.
host_bios_report() {
    local probs findings s v why
    probs=$(snp_cmdline_problems "$(cat "$PROC_CMDLINE" 2>/dev/null || true)")
    if [ -n "$probs" ]; then
        echo "  The running kernel's command line is not yet right, so the BIOS cannot be judged from it yet: check these during the reboot."
        host_bios_checklist
        return 0
    fi
    findings=$(host_kernel_log | host_bios_findings)
    if [ -z "$findings" ]; then
        echo "  The BIOS: nothing missing (SME active, SEV and SEV-ES with ASIDs, an RMP table, the IOMMU's SNP support, all read in the kernel log)"
        return 0
    fi
    echo "  The BIOS settings this host's kernel says are missing (names of an AMI Aptio setup,"
    echo "  the vendor's manual names them otherwise), then reboot:"
    while IFS='|' read -r s v why; do
        [ -n "$s" ] || continue
        printf '    %-54s %s\n' "$s" "$v"
        printf '      why: %s\n' "$why"
    done <<< "$findings"
}

# cmdline_summary CMDLINE: what an SNP host's command line lacks, in one
# short line, for display (the verdict stays snp_cmdline_problems').
cmdline_summary() {
    local w missing="" out=""
    for w in mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1; do
        [[ " $1 " == *" $w "* ]] || missing+="${missing:+ }${w}"
    done
    [ -z "$missing" ] || out="missing ${missing}"
    [[ " $1 " != *" iommu=pt "* ]] || out+="${out:+; }iommu=pt present (turns SNP off)"
    printf '%s\n' "${out:-see the audit}"
}

host_apt_install() {
    DEBIAN_FRONTEND=noninteractive apt-get update
    # --no-remove: apt-get stops rather than remove a package.
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove "$@"
}

host_swap_apply() {
    local backup
    swapoff -a
    if [ -n "$(swap_fstab_lines "$FSTAB_FILE")" ]; then
        backup="${FSTAB_FILE}.occam-before-swapoff-$(date -u +%Y%m%dT%H%M%SZ)"
        cp -p "$FSTAB_FILE" "$backup"
        echo "kept: ${backup}"
        swap_fstab_rewrite < "$backup" > "$FSTAB_FILE"
        [ -z "$(swap_fstab_lines "$FSTAB_FILE")" ] || { echo "a swap entry is still active in ${FSTAB_FILE}"; return 1; }
    fi
    [ "$(swap_active "$PROC_SWAPS")" -eq 0 ] || { echo "swap still in use after swapoff -a:"; cat "$PROC_SWAPS"; return 1; }
    echo "no swap in use, none in ${FSTAB_FILE}"
}

# host_needrestart_load: the audit's needrestart-occam block (its file, its
# text, its verdict) defined in this shell; exit 1 when the audit script has
# none (an older one).
host_needrestart_load() {
    local nr_block
    nr_block=$(sed -n '/^# >>> needrestart-occam$/,/^# <<< needrestart-occam$/p' "$AUDIT_SCRIPT" 2>/dev/null)
    [ -n "$nr_block" ] || return 1
    eval "$nr_block"
}

# host_needrestart_state: the audit's needrestart_occam_verdict on this host
# (ok, absent, missing, differs); "unread" when the audit has no block.
host_needrestart_state() {
    host_needrestart_load || { echo unread; return 0; }
    needrestart_occam_verdict "${OCCAM_HOST_ROOT:-}"
}

host_needrestart_apply() {
    local f="${OCCAM_HOST_ROOT:-}/${NEEDRESTART_OCCAM_FILE}"
    mkdir -p "$(dirname "$f")"
    ( umask 022; needrestart_occam_text > "$f" )
    [ "$(needrestart_occam_verdict "${OCCAM_HOST_ROOT:-}")" = ok ] || { echo "${f}: not the expected text after writing"; return 1; }
    echo "${f}: occam-* units listed, never restarted"
}

host_amdsev_build() {
    local dir="$AMDSEV_DIR" q="${AMDSEV_DIR}/usr/local/bin/qemu-system-x86_64"
    if [ ! -d "${dir}/.git" ]; then
        if [ -e "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
            echo "${dir} exists, is not empty and is no git clone of AMDSEV: move it aside, or build its QEMU by hand (AMDSEV's ./build.sh qemu)"
            return 1
        fi
        git clone "$AMDSEV_GIT_URL" "$dir"
    fi
    git -C "$dir" cat-file -e "${AMDSEV_REV}^{commit}" 2>/dev/null || git -C "$dir" fetch origin
    git -C "$dir" -c advice.detachedHead=false checkout --detach "$AMDSEV_REV"
    if [ -e "${dir}/qemu" ]; then
        echo "${dir}/qemu exists from an earlier build: AMDSEV's build.sh clones it afresh; move it aside first"
        return 1
    fi
    ( cd "$dir" && ulimit -n 2048 && ./build.sh qemu )
    [ -x "$q" ] || { echo "the build left no ${q}"; return 1; }
    echo "QEMU built: $("$q" -version | head -n 1); AMDSEV $(git -C "$dir" rev-parse HEAD); QEMU source $(cat "${dir}/source-commit.qemu" 2>/dev/null || echo 'unrecorded')"
}

# hc STATE NAME DETAIL: one line of host check.
HC_LEFT=0
hc() {
    local colour=$GREEN
    case "$1" in OK) ;; SKIP) colour=$BLUE ;; REFUSED) colour=$RED; HC_LEFT=$((HC_LEFT + 1)) ;; *) colour=$YELLOW; HC_LEFT=$((HC_LEFT + 1)) ;; esac
    printf "  ${colour}%-8s${NC} %-28s %s\n" "$1" "$2" "$3"
}

# cmd_host_check [openstack]: read-only, what is left before bootstrap. TODO
# is what host prepare does; BIOS, REBOOT and REFUSED are not its to do.
# With openstack (openstack check): an OpenStack Nova SEV-SNP
# compute host, AMDSEV's QEMU skipped and the Nova findings added
# (os_check_items), then the controller's side printed.
cmd_host_check() {
    local target="${1:-occam}" os cpu krel kv miss st id ver
    HC_LEFT=0
    if [ "$target" = openstack ]; then
        print_section "SNP host for OpenStack Nova - what is left (openstack check, read-only)"
    else
        print_section "SNP host - what is left (host check, read-only)"
    fi
    os=$(host_os_verdict "$OS_RELEASE_FILE")
    case "$os" in
        REFUSED*) hc REFUSED "operating system" "${os#REFUSED }" ;;
        unobserved*) hc OK "operating system" "${os#unobserved } (written for it, not yet observed; the reference is Ubuntu 24.04)" ;;
        *) hc OK "operating system" "${os#ok }" ;;
    esac
    cpu=$(host_cpu_verdict "$CPUINFO_FILE")
    case "$cpu" in REFUSED*) hc REFUSED "CPU" "${cpu#REFUSED }" ;; *) hc OK "CPU" "${cpu#ok }" ;; esac
    krel=$(host_kernel_release); kv=$(host_kernel_verdict "$krel")
    id=$(kv_get "$OS_RELEASE_FILE" ID); ver=$(kv_get "$OS_RELEASE_FILE" VERSION_ID)
    case "$kv" in
        ok) miss=$(host_kconfig_missing "${BOOT_DIR}/config-${krel}")
            if [ -z "$miss" ]; then hc OK "kernel" "${krel} (6.11+, SEV options set)"
            elif [ "$miss" = no-config ]; then hc REFUSED "kernel" "${krel}: no ${BOOT_DIR}/config-${krel} to read"
            else hc REFUSED "kernel" "${krel} lacks $(printf '%s' "$miss" | tr '\n' ' ')"; fi ;;
        old) if [ -n "$(host_kernel_package "$id" "$ver")" ]; then hc TODO "kernel" "${krel} < 6.11: prepare installs $(host_kernel_package "$id" "$ver")"
             else hc REFUSED "kernel" "${krel} < 6.11 and no package known for ${id} ${ver} (Debian 12: linux-image-amd64 from bookworm-backports)"; fi ;;
        *) hc REFUSED "kernel" "${kv#REFUSED }" ;;
    esac
    if [ ! -f "$GRUB_DEFAULT_FILE" ]; then hc REFUSED "GRUB file" "no ${GRUB_DEFAULT_FILE}"
    elif [ -n "$(grub_d_overrides "$GRUB_D_DIR")" ]; then hc REFUSED "GRUB file" "$(grub_d_overrides "$GRUB_D_DIR" | tr '\n' ' ')sets the command line: edit it by hand"
    elif ! st=$(grub_snp_rewrite < "$GRUB_DEFAULT_FILE" 2>&1); then hc REFUSED "GRUB file" "$st"
    elif [ "$st" = "$(cat "$GRUB_DEFAULT_FILE")" ]; then hc OK "GRUB file" "mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1, no iommu=pt"
    else hc TODO "GRUB file" "prepare rewrites ${GRUB_DEFAULT_FILE} (grub)"; fi
    st=$(host_snp_state)
    case "$st" in
        cmdline) hc REBOOT "running command line" "$(cmdline_summary "$(cat "$PROC_CMDLINE" 2>/dev/null || true)"): fixed by the GRUB file at the next boot" ;;
        *) hc OK "running command line" "mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1, no iommu=pt" ;;
    esac
    if [ "$(swap_active "$PROC_SWAPS")" -eq 0 ] && [ -z "$(swap_fstab_lines "$FSTAB_FILE")" ]; then hc OK "swap" "none in use, none in ${FSTAB_FILE}"
    else hc TODO "swap" "$(swap_active "$PROC_SWAPS") in use, $(swap_fstab_lines "$FSTAB_FILE" | grep -c . || true) in ${FSTAB_FILE}: prepare turns it off"; fi
    st=$(host_needrestart_state)
    case "$st" in
        ok) hc OK "needrestart" "/etc/needrestart/conf.d/occam.conf: occam-* units never restarted" ;;
        absent) hc OK "needrestart" "not installed: no unit restarted after an upgrade" ;;
        unread) hc SKIP "needrestart" "${AUDIT_SCRIPT} has no needrestart-occam block (an older audit script)" ;;
        *) hc TODO "needrestart" "/etc/needrestart/conf.d/occam.conf ${st}: prepare writes it (occam-* units never restarted)" ;;
    esac
    if [ "$target" = openstack ]; then
        hc SKIP "AMDSEV QEMU" "not needed: Nova runs the distribution's QEMU and libvirt"
    else
        st=$(host_amdsev_state)
        case "$st" in
            ok*) hc OK "AMDSEV QEMU" "${AMDSEV_DIR}/usr/local/bin/qemu-system-x86_64, confined" ;;
            missing) hc TODO "AMDSEV QEMU" "prepare builds it (AMDSEV ${AMDSEV_REV:0:12}, 20 to 40 min)" ;;
            *) hc REFUSED "AMDSEV QEMU" "${st#unconfined } (rebuild it with libseccomp-dev)" ;;
        esac
    fi
    st=$(host_snp_state)
    case "$st" in
        ok) hc OK "SEV-SNP in kvm_amd" "sev=$(host_kvm_param sev) sev_es=$(host_kvm_param sev_es) sev_snp=Y" ;;
        cmdline) hc REBOOT "SEV-SNP in kvm_amd" "judged after the reboot onto the new command line" ;;
        *) hc BIOS "SEV-SNP in kvm_amd" "${st#bios }: the BIOS (below)" ;;
    esac
    if [ "$target" = openstack ]; then
        os_check_items "$st"
        echo
        if [ "$HC_LEFT" -eq 0 ]; then
            print_success "nothing left on this host: the controller's side below, then a first SEV-SNP VM"
        else
            print_warning "${HC_LEFT} item(s) left: TODO is --configure's (${OCCAM_HOST_CONFIGURE_CMD} --openstack), REBOOT a reboot, BIOS the BIOS (below), REFUSED by hand"
            [ "$st" = ok ] || host_bios_report
        fi
        os_controller_hints
        return 0
    fi
    echo
    if [ "$HC_LEFT" -eq 0 ]; then
        print_success "nothing left: run the audit (${OCCAM_HOST_AUDIT_CMD})${OCCAM_HOST_NEXT_STEP:+, then ${OCCAM_HOST_NEXT_STEP}}"
    else
        print_warning "${HC_LEFT} item(s) left: TODO is --configure's (${OCCAM_HOST_CONFIGURE_CMD}), REBOOT a reboot, BIOS the BIOS (below), REFUSED by hand"
        [ "$st" = ok ] || host_bios_report
    fi
}

# cmd_host_prepare [openstack]: every step idempotent, the first refusal
# stopping it; never reboots, never touches the BIOS. Run it again after the
# reboot. With openstack (openstack prepare): AMDSEV's QEMU
# skipped, the Nova steps (os_prepare_steps) after swap.
cmd_host_prepare() {
    local target="${1:-occam}" os cpu krel kv miss pkg id ver st name again="$OCCAM_HOST_CONFIGURE_CMD"
    [ "$target" != openstack ] || again="${OCCAM_HOST_CONFIGURE_CMD} --openstack"
    HOST_REBOOT=()
    name="host: operating system"
    os=$(host_os_verdict "$OS_RELEASE_FILE")
    case "$os" in
        REFUSED*) fail_step "$name" "${os#REFUSED }" ;;
        unobserved*) ok_step "$name" "${os#unobserved }: written for it, not yet observed"
                     print_warning "${os#unobserved }: this sequence is written for Debian and has not run on it yet; the reference is Ubuntu 24.04" ;;
        *) ok_step "$name" "${os#ok }" ;;
    esac
    id=$(kv_get "$OS_RELEASE_FILE" ID); ver=$(kv_get "$OS_RELEASE_FILE" VERSION_ID)

    name="host: CPU"
    cpu=$(host_cpu_verdict "$CPUINFO_FILE")
    case "$cpu" in REFUSED*) fail_step "$name" "${cpu#REFUSED }" ;; *) ok_step "$name" "${cpu#ok }" ;; esac

    name="host: kernel 6.11+ with the SEV options"
    krel=$(host_kernel_release); kv=$(host_kernel_verdict "$krel")
    case "$kv" in
        ok) miss=$(host_kconfig_missing "${BOOT_DIR}/config-${krel}")
            [ -z "$miss" ] || fail_step "$name" "${krel}: $( [ "$miss" = no-config ] && echo "no ${BOOT_DIR}/config-${krel}" || echo "lacks $(printf '%s' "$miss" | tr '\n' ' ')")"
            ok_step "$name" "$krel" ;;
        old) pkg=$(host_kernel_package "$id" "$ver")
             [ -n "$pkg" ] || fail_step "$name" "${krel} is older than 6.11 and no package is known here for ${id} ${ver} (Debian 12: linux-image-amd64 from bookworm-backports, by hand)"
             run_step "$name: install ${pkg}" host_apt_install "$pkg"
             HOST_REBOOT+=("the kernel ${pkg} installed") ;;
        *) fail_step "$name" "${kv#REFUSED }" ;;
    esac

    cmd_grub
    [ -z "$(snp_cmdline_problems "$(cat "$PROC_CMDLINE" 2>/dev/null || true)")" ] || HOST_REBOOT+=("the command line")

    name="host: swap off"
    if [ "$(swap_active "$PROC_SWAPS")" -eq 0 ] && [ -z "$(swap_fstab_lines "$FSTAB_FILE")" ]; then
        ok_step "$name" "none in use, none in ${FSTAB_FILE}"
    elif [ "$DRY_RUN" = true ]; then
        print_section "$name"
        echo "  swapoff -a"
        swap_fstab_lines "$FSTAB_FILE" | sed 's/^/  comment out in '"${FSTAB_FILE//\//\\/}"': /'
        ok_step "$name" "would turn it off"
    else
        run_step "$name" host_swap_apply
    fi

    name="host: needrestart leaves occam-* units"
    # Loaded in this shell: host_needrestart_apply writes with the block's text.
    if host_needrestart_load; then nr=$(needrestart_occam_verdict "${OCCAM_HOST_ROOT:-}"); else nr=unread; fi
    case "$nr" in
        unread) STEP_NAMES+=("$name"); STEP_RESULTS+=("SKIPPED"); STEP_DURS+=("-")
                STEP_NOTES+=("no needrestart-occam block in ${AUDIT_SCRIPT}: an older audit script")
                print_warning "${name}: skipped, ${AUDIT_SCRIPT} has no needrestart-occam block" ;;
        ok)     ok_step "$name" "/${NEEDRESTART_OCCAM_FILE}" ;;
        absent) ok_step "$name" "needrestart not installed" ;;
        *)  if [ "$DRY_RUN" = true ]; then
                print_section "$name"
                echo "  write /${NEEDRESTART_OCCAM_FILE} (${nr}):"
                needrestart_occam_text | sed 's/^/    /'
                ok_step "$name" "would write it"
            else
                run_step "$name" host_needrestart_apply
            fi ;;
    esac

    name="host: AMDSEV QEMU (${AMDSEV_DIR})"
    if [ "$target" = openstack ]; then
        STEP_NAMES+=("host: AMDSEV QEMU"); STEP_RESULTS+=("SKIPPED"); STEP_DURS+=("-"); STEP_NOTES+=("not needed: Nova runs the distribution's QEMU and libvirt")
        print_info "AMDSEV's QEMU skipped: Nova runs the distribution's QEMU and libvirt"
        os_prepare_steps
        st=skipped
    else
        st=$(host_amdsev_state)
    fi
    case "$st" in
        skipped) ;;
        ok*) ok_step "$name" "confined: ${st#ok }" ;;
        missing)
            run_step "host: AMDSEV build packages" host_apt_install "${AMDSEV_PACKAGES[@]}"
            run_step "$name: build (20 to 40 min)" host_amdsev_build
            if [ "$DRY_RUN" != true ]; then
                st=$(host_amdsev_state)
                case "$st" in ok*) note "confined" ;; *) fail_step "$name: confinement" "${st#* } (rebuild it with libseccomp-dev)" ;; esac
            fi ;;
        *) fail_step "$name" "${st#unconfined } (rebuild it with libseccomp-dev)" ;;
    esac

    if [ ${#HOST_REBOOT[@]} -gt 0 ]; then
        local IFS=','
        STEP_NAMES+=("host: reboot"); STEP_RESULTS+=("TODO"); STEP_DURS+=("-"); STEP_NOTES+=("for ${HOST_REBOOT[*]}")
        print_section "host: reboot"
        print_warning "REBOOT NEEDED (for ${HOST_REBOOT[*]}): this script never reboots. The BIOS, during that reboot:"
        host_bios_report
        echo "  Then: ${again} (again)"
        [ "$target" != openstack ] || os_controller_hints
        return 0
    fi

    run_soft_step "host: audit ($(basename "$AUDIT_SCRIPT"))" bash "$AUDIT_SCRIPT"
    [ "$DRY_RUN" != true ] || return 0
    st=$(host_snp_state)
    if [ "$st" != ok ]; then
        STEP_NAMES+=("host: SEV-SNP in kvm_amd"); STEP_RESULTS+=("BIOS"); STEP_DURS+=("-"); STEP_NOTES+=("${st#bios }")
        print_warning "kvm_amd does not run SEV-SNP (${st#bios }): what is left is the BIOS's"
        host_bios_report
        return 0
    fi
    if ! grep -q 'oCCAM READY' "${CAPTURE:-/dev/null}" 2>/dev/null; then
        STEP_NAMES+=("host: audit verdict"); STEP_RESULTS+=("TODO"); STEP_DURS+=("-"); STEP_NOTES+=("not READY: its FAIL lines above")
        print_warning "SEV-SNP runs, but the audit is not READY: read its FAIL lines above (${AUDIT_SCRIPT}'s log in $(dirname "$AUDIT_SCRIPT")/log)"
        return 0
    fi
    if [ "$id" = ubuntu ]; then
        cmd_kernel_pin hold
    else
        ok_step "host: kernel pin" "skipped on ${id}: kernel-pin holds Ubuntu kernel packages only; hold the kernel by hand (apt-mark hold)"
        print_info "kernel pin skipped on ${id}: kernel-pin holds Ubuntu kernel packages only; hold the running kernel by hand (apt-mark hold)"
    fi
    if [ "$target" = openstack ]; then
        print_success "the host is ready for Nova SEV-SNP guests: the controller's side below, then a first VM"
        os_controller_hints
        return 0
    fi
    print_success "the host's OS is ready${OCCAM_HOST_NEXT_STEP:+: ${OCCAM_HOST_NEXT_STEP}}"
}

#################################################################
# openstack check | openstack prepare: an OpenStack Nova SEV-SNP compute
# host. What bringing a Nova compute host (Debian 13, kernel 6.12, an EPYC
# 9135, Nova 2026.2 as systemd services, libvirt 11.3.0, QEMU 10.0.13 from
# Debian) to a running SEV-SNP VM takes: host check's and host prepare's
# steps (the command line, swap off) without AMDSEV's QEMU (Nova runs the
# distribution's QEMU and libvirt), then the findings below, each with the
# reader check uses and the writer prepare uses:
#   4. Debian's ovmf ships pflash split images whose descriptors do not
#      declare amd-sev-snp: libvirt answers "Unable to find 'efi' firmware
#      that is compatible with the current configuration" for a stateless
#      SNP guest. The one-image OVMF.fd works once a descriptor declares it.
#   5. AppArmor's virt-aa-helper refuses a memory-mapped firmware under
#      /usr/share ("skipped restricted file"): the copy lives in
#      /var/lib/libvirt/firmware, a copy no package refreshes.
#   6. /dev/sev root:root 0600, QEMU running as libvirt-qemu (group kvm):
#      "sev_common_kvm_init: Failed to open /dev/sev 'Permission denied'".
#   7. Still EACCES, no DENIED line logged, until AppArmor's libvirt-qemu
#      abstraction allowed /dev/sev (its local include).
#   8. libvirt and nova-compute restarted; virsh domcapabilities lists
#      sev-snp under launchSecurity.
#   9. ram_allocation_ratio = 1.0 in nova.conf's [DEFAULT].
#  10. The controller's side (Placement, flavor, image): printed, never run.
#  11. Nova's serial console: each instance's ttyS0 a raw TCP listener
#      (no TLS, no authentication) of QEMU on [serial_console]
#      proxyclient_address; when that is the host's public address and the
#      host filters nothing, anyone reaching it gets the guest's login
#      prompt. check refuses it; prepare edits nothing of it and says the
#      two remedies.
# nova.conf holds the RabbitMQ password in transport_url: nothing here
# prints a line of it, only the value of ram_allocation_ratio when it is a
# number.
#################################################################

# What openstack reads and writes (a test points them elsewhere).
OS_FW_SRC="${OCCAM_OVMF_SRC:-/usr/share/ovmf/OVMF.fd}"
OS_FW_DIR="${OCCAM_LIBVIRT_FW_DIR:-/var/lib/libvirt/firmware}"
OS_QEMU_FW_DIR="${OCCAM_QEMU_FW_DIR:-/etc/qemu/firmware}"
OS_UDEV_DIR="${OCCAM_UDEV_RULES_DIR:-/etc/udev/rules.d}"
OS_APPARMOR_DIR="${OCCAM_APPARMOR_DIR:-/etc/apparmor.d}"
OS_NOVA_CONF="${OCCAM_NOVA_CONF:-/etc/nova/nova.conf}"
OS_DEV_SEV="${OCCAM_DEV_SEV:-/dev/sev}"
# The commands openstack runs (a test hands fakes).
OS_VIRSH="${OCCAM_VIRSH:-virsh}"
OS_SYSTEMCTL="${OCCAM_SYSTEMCTL:-systemctl}"
OS_UDEVADM="${OCCAM_UDEVADM:-udevadm}"
OS_SS="${OCCAM_SS:-ss}"
readonly OS_FW_NAME="OVMF.snp.fd"
readonly OS_FW_DESCRIPTOR="30-edk2-x86_64-sev-snp.json"
readonly OS_UDEV_RULE="65-sev.rules"
readonly OS_APPARMOR_LINE="/dev/sev rw,"

os_fw_dest() { printf '%s/%s' "$OS_FW_DIR" "$OS_FW_NAME"; }
os_fw_descriptor_path() { printf '%s/%s' "$OS_QEMU_FW_DIR" "$OS_FW_DESCRIPTOR"; }
os_udev_path() { printf '%s/%s' "$OS_UDEV_DIR" "$OS_UDEV_RULE"; }
os_apparmor_abstraction() { printf '%s/abstractions/libvirt-qemu' "$OS_APPARMOR_DIR"; }
os_apparmor_local() { printf '%s/local/abstractions/libvirt-qemu' "$OS_APPARMOR_DIR"; }
os_sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# os_fw_state: "nosrc" (no OVMF.fd from the ovmf package), "missing SRC_SHA",
# "differs SRC_SHA COPY_SHA" (an ovmf upgrade the copy did not follow),
# "mode SRC_SHA MODE" (not 0644), or "ok SHA".
os_fw_state() {
    local s d m dest
    dest=$(os_fw_dest)
    [ -f "$OS_FW_SRC" ] || { echo nosrc; return 0; }
    s=$(os_sha "$OS_FW_SRC")
    [ -f "$dest" ] || { echo "missing $s"; return 0; }
    d=$(os_sha "$dest")
    [ "$s" = "$d" ] || { echo "differs $s $d"; return 0; }
    m=$(stat -c %a "$dest" 2>/dev/null || echo unread)
    [ "$m" = 644 ] || { echo "mode $s $m"; return 0; }
    echo "ok $s"
}

# os_fw_descriptor_text: the QEMU firmware descriptor that declares the
# copy to libvirt, memory-mapped, stateless, for SEV, SEV-ES and SEV-SNP
# (the descriptor observed working on a Debian 13 Nova compute host).
os_fw_descriptor_text() {
    cat <<EOF
{
    "description": "OVMF (Debian ovmf, one image, memory-mapped) for AMD SEV-SNP guests, stateless",
    "interface-types": ["uefi"],
    "mapping": {"device": "memory", "filename": "$(os_fw_dest)"},
    "targets": [{"architecture": "x86_64", "machines": ["pc-q35-*"]}],
    "features": ["amd-sev", "amd-sev-es", "amd-sev-snp", "verbose-dynamic"],
    "tags": []
}
EOF
}

# os_udev_text: the rule that gives /dev/sev to the group kvm, QEMU's.
os_udev_text() {
    printf '%s\n' '# oCCAM (openstack prepare): QEMU, run by libvirt as libvirt-qemu (group kvm), opens /dev/sev for AMD SEV-SNP guests.' \
        'KERNEL=="sev", GROUP="kvm", MODE="0660"'
}

# os_file_state FILE TEXT: "ok" when FILE holds exactly TEXT (and its final
# newline), "missing", or "differs".
os_file_state() {
    [ -f "$1" ] || { echo missing; return 0; }
    if [ "$(cat "$1"; echo x)" = "$(printf '%s\n' "$2"; echo x)" ]; then echo ok; else echo differs; fi
}

# os_write_file FILE MODE: stdin written to FILE when it differs, the
# previous file kept first (FILE.occam-before-openstack-<UTC>), an existing
# file's owner and mode kept, a new one made with MODE; then read back.
# Prints "unchanged FILE" or "written FILE".
os_write_file() {
    local f="$1" mode="$2" new backup
    new=$(cat; echo x); new=${new%x}
    if [ -f "$f" ] && [ "$(cat "$f"; echo x)" = "${new}x" ]; then echo "unchanged ${f}"; return 0; fi
    mkdir -p "$(dirname "$f")" || return 1
    if [ -e "$f" ]; then
        backup="${f}.occam-before-openstack-$(date -u +%Y%m%dT%H%M%SZ)"
        cp -p "$f" "$backup" || return 1
        echo "kept: ${backup}"
        printf '%s' "$new" > "$f" || return 1
    else
        ( umask 022; printf '%s' "$new" > "${f}.occam-new" ) || return 1
        chmod "$mode" "${f}.occam-new" && mv -f "${f}.occam-new" "$f" || return 1
    fi
    [ "$(cat "$f"; echo x)" = "${new}x" ] || { echo "${f}: read back differs from what was written"; return 1; }
    echo "written ${f}"
}

# os_fw_apply: the ovmf package's OVMF.fd copied to the libvirt firmware
# directory, 0644, its SHA-256 compared after the copy and printed.
os_fw_apply() {
    local dest s d
    dest=$(os_fw_dest)
    [ -f "$OS_FW_SRC" ] || { echo "no ${OS_FW_SRC}: the ovmf package ships it"; return 1; }
    mkdir -p "$OS_FW_DIR" && cp -f "$OS_FW_SRC" "${dest}.occam-new" && chmod 0644 "${dest}.occam-new" \
        && mv -f "${dest}.occam-new" "$dest" || return 1
    s=$(os_sha "$OS_FW_SRC"); d=$(os_sha "$dest")
    [ -n "$s" ] && [ "$s" = "$d" ] || { echo "${dest}: SHA-256 ${d:-unread} after the copy, ${OS_FW_SRC} ${s:-unread}"; return 1; }
    echo "copied ${OS_FW_SRC} to ${dest} (0644), SHA-256 ${d}"
    echo "the copy belongs to no package: an ovmf upgrade does not refresh it (openstack check says so, openstack prepare refreshes it)"
}

# The AmdSev OVMF for occam-image cVMs launched by Nova. Nova turns kernel hashes on
# for an image with kernel_id (driver.py, _guest_configure_sev_mem_encryption),
# and QEMU then needs a firmware that reserves the SEV hashes table: Debian
# 13's ovmf ships none (OVMF.fd is OvmfPkgX64, its table area empty). Opt in
# with OCCAM_OPENSTACK_AMDSEV_OVMF=<the AmdSev OVMF.fd>, its SHA-256 the one
# the control plane publishes (build-amdsev-ovmf.sh, RELEASE, edk2-stable202611
# 556dcfb466). libvirt picks one firmware for every SNP guest, by
# descriptor name, regardless of a direct kernel boot (qemu_firmware.c,
# qemuFirmwareMatchDomain): 20- sorts before 30-, so on such a host EVERY
# SNP guest boots the AmdSev OVMF, which cannot boot a plain disk. A
# dedicated host, selected by a placement trait: never a shared one.
# Or OCCAM_OPENSTACK_AMDSEV_CP=https://<domain>:
# prepare fetches the published firmware by its SHA-256 with the SDK's own
# `occam-firmware fetch` (the client of GET /.well-known/firmware, which
# verifies the bytes by hashing; never a second implementation here), into
# OS_AMDSEV_FETCHED, then installs that file. No UEFI Secure Boot: the
# AmdSev build is stateless (no variable store to enrol keys in), and the
# measured direct boot is what binds the kernel, initrd and command line.
OS_AMDSEV_SRC="${OCCAM_OPENSTACK_AMDSEV_OVMF:-}"
OS_AMDSEV_CP="${OCCAM_OPENSTACK_AMDSEV_CP:-}"
OS_AMDSEV_FETCHED="${OCCAM_OPENSTACK_AMDSEV_FETCHED:-/var/lib/occam/OVMF.amdsev.fetched}"
OS_FIRMWARE_CMD="${OCCAM_FIRMWARE_CMD:-occam-firmware}"
# The published firmware's SHA-256, never read from the environment: the
# messages call it "published", and an override there would make them lie.
# The self-test sets it on its own fixture, as a shell variable.
OS_AMDSEV_SHA256=9bc9ce1f1ad3769325f6fead0d391be002708e3353e01b3b3a886925232c28e6
readonly OS_AMDSEV_NAME="OVMF.amdsev.fd"
readonly OS_AMDSEV_DESCRIPTOR="20-occam-amdsev-snp.json"
os_amdsev_dest() { printf '%s/%s' "$OS_FW_DIR" "$OS_AMDSEV_NAME"; }
os_amdsev_descriptor_path() { printf '%s/%s' "$OS_QEMU_FW_DIR" "$OS_AMDSEV_DESCRIPTOR"; }
os_amdsev_descriptor_text() {
    cat <<EOF
{
    "description": "OVMF AmdSev (oCCAM, kernel hashes table) for AMD SEV-SNP guests booted from a kernel: every SEV-SNP guest of this host",
    "interface-types": ["uefi"],
    "mapping": {"device": "memory", "filename": "$(os_amdsev_dest)"},
    "targets": [{"architecture": "x86_64", "machines": ["pc-q35-*"]}],
    "features": ["amd-sev", "amd-sev-es", "amd-sev-snp", "verbose-dynamic"],
    "tags": []
}
EOF
}

# os_amdsev_fetch: with OCCAM_OPENSTACK_AMDSEV_CP and no local file, the
# published firmware fetched by its SHA-256 (occam-firmware fetch) to
# OS_AMDSEV_FETCHED, then used as the source.
os_amdsev_fetch() {
    command -v "$OS_FIRMWARE_CMD" >/dev/null 2>&1 \
        || { echo "no ${OS_FIRMWARE_CMD}: install the SDK (from its public repository, github.com/ovh/occam-sdk) or give OCCAM_OPENSTACK_AMDSEV_OVMF=<file>"; return 1; }
    mkdir -p "$(dirname "$OS_AMDSEV_FETCHED")" && rm -f "$OS_AMDSEV_FETCHED" || return 1
    "$OS_FIRMWARE_CMD" fetch "$OS_AMDSEV_SHA256" --cp "$OS_AMDSEV_CP" --out "$OS_AMDSEV_FETCHED" || return 1
    [ "$(os_sha "$OS_AMDSEV_FETCHED")" = "$OS_AMDSEV_SHA256" ] \
        || { echo "${OS_AMDSEV_FETCHED}: not ${OS_AMDSEV_SHA256} after the fetch"; return 1; }
    echo "fetched ${OS_AMDSEV_SHA256} from ${OS_AMDSEV_CP} to ${OS_AMDSEV_FETCHED}"
}

# os_amdsev_installed_ok: the copy is the published firmware, 0644, and the
# descriptor is the expected text naming it.
os_amdsev_installed_ok() {
    local dest
    dest=$(os_amdsev_dest)
    [ -f "$dest" ] && [ "$(os_sha "$dest")" = "$OS_AMDSEV_SHA256" ] && [ "$(stat -c %a "$dest" 2>/dev/null)" = 644 ] \
        && [ "$(os_file_state "$(os_amdsev_descriptor_path)" "$(os_amdsev_descriptor_text)")" = ok ]
}

# os_amdsev_state: "off" (not asked, none installed), "installed" (the
# published copy, 0644, and its descriptor here, not asked this run),
# "broken" (not asked, a copy or descriptor here that is not that: another
# SHA-256, another mode, another text), "fetch" (asked from the control
# plane, not installed yet), "nosrc FILE" (asked, no such file), "wrongsrc
# SHA" (asked, not the published firmware), "missing" (asked, the copy or
# the descriptor to write), "ok".
os_amdsev_state() {
    local dest d
    dest=$(os_amdsev_dest)
    if [ -z "$OS_AMDSEV_SRC" ] && [ -n "$OS_AMDSEV_CP" ]; then
        if os_amdsev_installed_ok; then echo ok; else echo fetch; fi
        return 0
    fi
    if [ -z "$OS_AMDSEV_SRC" ]; then
        if os_amdsev_installed_ok; then echo installed
        elif [ -e "$dest" ] || [ -e "$(os_amdsev_descriptor_path)" ]; then echo broken
        else echo off; fi
        return 0
    fi
    [ -f "$OS_AMDSEV_SRC" ] || { echo "nosrc ${OS_AMDSEV_SRC}"; return 0; }
    d=$(os_sha "$OS_AMDSEV_SRC")
    [ "$d" = "$OS_AMDSEV_SHA256" ] || { echo "wrongsrc ${d:-unread}"; return 0; }
    [ "$(os_sha "$dest")" = "$OS_AMDSEV_SHA256" ] && [ "$(stat -c %a "$dest" 2>/dev/null)" = 644 ] \
        && [ "$(os_file_state "$(os_amdsev_descriptor_path)" "$(os_amdsev_descriptor_text)")" = ok ] \
        || { echo missing; return 0; }
    echo ok
}

# os_amdsev_apply: the AmdSev OVMF copied 0644 beside the package's copy, its
# SHA-256 the published one after the copy, then its descriptor.
os_amdsev_apply() {
    local dest d
    dest=$(os_amdsev_dest)
    [ "$(os_sha "$OS_AMDSEV_SRC")" = "$OS_AMDSEV_SHA256" ] || { echo "${OS_AMDSEV_SRC} is not the published AmdSev OVMF (${OS_AMDSEV_SHA256})"; return 1; }
    mkdir -p "$OS_FW_DIR" && cp -f "$OS_AMDSEV_SRC" "${dest}.occam-new" && chmod 0644 "${dest}.occam-new" \
        && mv -f "${dest}.occam-new" "$dest" || return 1
    d=$(os_sha "$dest")
    [ "$d" = "$OS_AMDSEV_SHA256" ] || { echo "${dest}: SHA-256 ${d:-unread} after the copy"; return 1; }
    echo "copied ${OS_AMDSEV_SRC} to ${dest} (0644), SHA-256 ${d}"
    os_amdsev_descriptor_text | os_write_file "$(os_amdsev_descriptor_path)" 0644 || return 1
    echo "EVERY SEV-SNP guest of this host now boots the AmdSev OVMF: a disk-booted guest no longer boots here (a dedicated host)"
}

# os_vcpu_sig_line FILE: "family F model M stepping S sig 0xXXXXXXXX" from
# /proc/cpuinfo's first processor, the CPUID leaf 1 EAX a guest of
# `-cpu host` carries, or "unread". occam_shared::snp_vmsa::cpu_sig is the
# reference; the vectors (26, 2, 1) = 0x00b00f21, (23, 1, 2) = 0x00800f12 and
# (25, 17, 0) = 0x00a10f10 hold this copy and the SDK's occam.image.vcpu_sig.
os_vcpu_sig_line() {
    [ -r "$1" ] || { echo unread; return 0; }
    awk -F: '
        /^cpu family/ && f == "" { gsub(/[[:space:]]/, "", $2); f = $2 }
        /^model[[:space:]]*:/ && m == "" { gsub(/[[:space:]]/, "", $2); m = $2 }
        /^stepping/ && s == "" { gsub(/[[:space:]]/, "", $2); s = $2 }
        END {
            if (f !~ /^[0-9]+$/ || m !~ /^[0-9]+$/ || s !~ /^[0-9]+$/ || f < 1) { print "unread"; exit }
            fl = f; fh = 0; if (f > 15) { fl = 15; fh = f - 15 }
            sig = fh * 1048576 + int(m / 16) * 65536 + fl * 256 + (m % 16) * 16 + s
            printf "family %d model %d stepping %d sig 0x%08x (%d)\n", f, m, s, sig, sig }' "$1" 2>/dev/null || echo unread
}

# os_dev_sev_stat: "GROUP MODE" of /dev/sev, "absent" (OCCAM_DEV_SEV_STAT,
# a file holding that line, in a test).
os_dev_sev_stat() {
    if [ -n "${OCCAM_DEV_SEV_STAT:-}" ]; then cat "$OCCAM_DEV_SEV_STAT" 2>/dev/null || echo absent; return 0; fi
    [ -e "$OS_DEV_SEV" ] || { echo absent; return 0; }
    stat -c '%G %a' "$OS_DEV_SEV" 2>/dev/null || echo absent
}

# os_sev_node_verdict "GROUP MODE": "ok" for kvm and 660, "absent", or
# "wrong GROUP MODE".
os_sev_node_verdict() {
    case "$1" in
        "kvm 660") echo ok ;;
        absent|'') echo absent ;;
        *) echo "wrong $1" ;;
    esac
}

# os_udev_reload: udev reads the rule again and applies it to /dev/sev.
os_udev_reload() {
    "$OS_UDEVADM" control --reload-rules || return 1
    "$OS_UDEVADM" trigger --name-match=sev || return 1
    "$OS_UDEVADM" settle || true
    local st
    st=$(os_dev_sev_stat)
    [ "$st" != absent ] || { echo "no ${OS_DEV_SEV} yet: the rule applies when it appears"; return 0; }
    [ "$(os_sev_node_verdict "$st")" = ok ] || { echo "/dev/sev is '${st}' after the rules were reloaded, not 'kvm 660'"; return 1; }
    echo "/dev/sev: group kvm, mode 0660"
}

# os_apparmor_state: "noapparmor" (no AppArmor directory), "noabstraction"
# (no libvirt-qemu abstraction), "noinclude" (it does not include its local
# file: a line added there would be read by nothing), "missing" (the local
# file lacks /dev/sev rw,), or "ok".
os_apparmor_has_line() { grep -qE '^[[:space:]]*/dev/sev[[:space:]]+rw[[:space:]]*,[[:space:]]*$' "$1" 2>/dev/null; }
os_apparmor_state() {
    local abs
    abs=$(os_apparmor_abstraction)
    [ -d "$OS_APPARMOR_DIR" ] || { echo noapparmor; return 0; }
    [ -f "$abs" ] || { echo noabstraction; return 0; }
    grep -qE '^[[:space:]]*#?include([[:space:]]+if[[:space:]]+exists)?[[:space:]]+<local/abstractions/libvirt-qemu>' "$abs" \
        || { echo noinclude; return 0; }
    os_apparmor_has_line "$(os_apparmor_local)" || { echo missing; return 0; }
    echo ok
}

# os_apparmor_local_text: the local file as it is, with /dev/sev rw, added
# when absent (every other line kept).
os_apparmor_local_text() {
    local f
    f=$(os_apparmor_local)
    [ ! -f "$f" ] || { cat "$f"; [ -z "$(tail -c 1 "$f")" ] || echo; }
    if ! os_apparmor_has_line "$f"; then
        printf '%s\n' '# oCCAM (openstack prepare): QEMU opens /dev/sev for AMD SEV-SNP guests.' "$OS_APPARMOR_LINE"
    fi
}

# os_nova_ratio FILE: the value of ram_allocation_ratio in [DEFAULT],
# "absent", "nofile", or "unprintable" when it is not a number. Never any
# other line of the file: it holds transport_url's password.
os_nova_ratio() {
    [ -r "$1" ] || { echo nofile; return 0; }
    local v
    v=$(awk '
        /^[[:space:]]*\[/ { s = $0; gsub(/[][[:space:]]/, "", s); sec = s; next }
        sec == "DEFAULT" && /^[[:space:]]*ram_allocation_ratio[[:space:]]*=/ {
            v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]+$/, "", v); val = v; found = 1 }
        END { if (found) print "=" val; else print "absent" }' "$1")
    case "$v" in
        absent) echo absent ;;
        =*) v=${v#=}; if [[ "$v" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then echo "$v"; else echo unprintable; fi ;;
    esac
}

# os_nova_ratio_verdict VALUE: "ok" for 1.0, else VALUE's class.
os_nova_ratio_verdict() {
    case "$1" in
        nofile|absent|unprintable) echo "$1" ;;
        *) if awk -v v="$1" 'BEGIN { exit !(v + 0 == 1) }'; then echo ok; else echo other; fi ;;
    esac
}

# os_nova_ratio_insert: nova.conf on stdin, on stdout the same with
# ram_allocation_ratio = 1.0 under [DEFAULT] (a [DEFAULT] made at the top
# when the file has none); every other line byte for byte.
os_nova_ratio_insert() {
    local text
    text=$(cat; echo x); text=${text%x}
    if grep -qE '^[[:space:]]*\[DEFAULT\][[:space:]]*$' <<< "$text"; then
        printf '%s' "$text" | awk '
            !done && /^[[:space:]]*\[DEFAULT\][[:space:]]*$/ {
                print; print "# oCCAM (openstack prepare): SEV-SNP guest memory is pinned, never overcommitted"
                print "ram_allocation_ratio = 1.0"; done = 1; next }
            { print }'
    else
        printf '%s\n' '[DEFAULT]' '# oCCAM (openstack prepare): SEV-SNP guest memory is pinned, never overcommitted' 'ram_allocation_ratio = 1.0' ''
        printf '%s' "$text"
    fi
}

# os_nova_apply: the ratio written into nova.conf (kept first, its owner
# and mode kept), read back; nothing of the file printed.
os_nova_apply() {
    local out
    out=$(os_nova_ratio_insert < "$OS_NOVA_CONF" | os_write_file "$OS_NOVA_CONF" 0640) || { printf '%s\n' "$out"; return 1; }
    printf '%s\n' "$out"
    [ "$(os_nova_ratio_verdict "$(os_nova_ratio "$OS_NOVA_CONF")")" = ok ] || { echo "ram_allocation_ratio not read back as 1.0"; return 1; }
    echo "ram_allocation_ratio = 1.0 in [DEFAULT] of ${OS_NOVA_CONF} (a configuration management tool may write the file over: set it there too)"
}

# os_domcaps_verdict: virsh domcapabilities on stdin; "ok SECTYPES" when
# launchSecurity is supported with sev-snp among its sectype values,
# "nosnp SECTYPES", "unsupported", or "unread" (nothing read).
os_domcaps_verdict() {
    awk '
        NF { any = 1 }
        /<launchSecurity/ { inls = 1; if ($0 ~ /supported=.yes./) sup = 1 }
        inls && /<value>/ { v = $0; gsub(/.*<value>|<\/value>.*/, "", v); vals = vals (vals != "" ? "," : "") v }
        inls && (/<\/launchSecurity>/ || /<launchSecurity[^>]*\/>/) { inls = 0 }
        END {
            if (!any) print "unread"
            else if (!sup) print "unsupported"
            else if (("," vals ",") ~ /,sev-snp,/) print "ok " vals
            else print "nosnp " (vals == "" ? "none" : vals) }'
}

# os_domcaps_state: the verdict of the running libvirt.
os_domcaps_state() {
    command -v "$OS_VIRSH" >/dev/null 2>&1 || { echo novirsh; return 0; }
    "$OS_VIRSH" -c qemu:///system domcapabilities 2>/dev/null | os_domcaps_verdict
}

# os_restart_services LIBVIRT NOVA: libvirt (virtqemud or libvirtd,
# whichever is active) restarted when LIBVIRT is yes, nova-compute when NOVA
# is yes and it is active.
os_restart_services() {
    local u restarted=0
    if [ "$1" = yes ]; then
        for u in virtqemud libvirtd; do
            if "$OS_SYSTEMCTL" is-active --quiet "$u"; then
                "$OS_SYSTEMCTL" restart "$u" || return 1
                echo "restarted ${u}"; restarted=1
            fi
        done
        [ "$restarted" -eq 1 ] || echo "neither virtqemud nor libvirtd is active: nothing to restart (its next start reads the new configuration)"
    fi
    [ "$2" = yes ] || return 0
    if "$OS_SYSTEMCTL" is-active --quiet nova-compute; then
        "$OS_SYSTEMCTL" restart nova-compute || return 1
        echo "restarted nova-compute"
    else
        echo "nova-compute is not active: not restarted"
    fi
}

os_descriptor_apply() { os_fw_descriptor_text | os_write_file "$(os_fw_descriptor_path)" 0644; }
os_udev_apply() { os_udev_text | os_write_file "$(os_udev_path)" 0644; }
os_apparmor_apply() { os_apparmor_local_text | os_write_file "$(os_apparmor_local)" 0644; }
os_apparmor_reload() { "$OS_SYSTEMCTL" reload apparmor && echo "AppArmor reloaded"; }

# os_nova_serial FILE: "enabled=<true|false|absent> proxy=<address|absent>
# range=<lo>:<hi>" from [serial_console] of nova.conf, those three keys
# only (the file holds transport_url's password); "nofile" when unreadable.
# An address or a range that is not plain is "unprintable", never printed.
os_nova_serial() {
    [ -r "$1" ] || { echo nofile; return 0; }
    local en px rg
    IFS=' ' read -r en px rg <<< "$(awk '
        function val(line) { sub(/^[^=]*=[[:space:]]*/, "", line); sub(/[[:space:]]+$/, "", line); return line }
        /^[[:space:]]*\[/ { s = $0; gsub(/[][[:space:]]/, "", s); sec = s; next }
        sec == "serial_console" && /^[[:space:]]*enabled[[:space:]]*=/ { en = val($0) }
        sec == "serial_console" && /^[[:space:]]*proxyclient_address[[:space:]]*=/ { px = val($0) }
        sec == "serial_console" && /^[[:space:]]*port_range[[:space:]]*=/ { rg = val($0) }
        END { printf "%s %s %s\n", (en == "" ? "-" : en), (px == "" ? "-" : px), (rg == "" ? "-" : rg) }' "$1")"
    case "${en,,}" in true|1|yes|on) en=true ;; false|0|no|off) en=false ;; -) en=absent ;; *) en=unprintable ;; esac
    case "$px" in -) px=absent ;; *) [[ "$px" =~ ^[0-9A-Fa-f.:]+$ ]] || px=unprintable ;; esac
    case "$rg" in -) rg=10000:20000 ;; *) [[ "$rg" =~ ^[0-9]+:[0-9]+$ ]] || rg=unprintable ;; esac
    echo "enabled=${en} proxy=${px} range=${rg}"
}

# os_is_loopback ADDRESS: an address only this host reaches.
os_is_loopback() { [[ "$1" =~ ^127\. ]] || [ "$1" = "::1" ] || [ "$1" = "[::1]" ] || [ "$1" = localhost ]; }

# os_serial_listeners LO HI: `ss -ltnp` on stdin; on stdout the listeners
# of a port in LO..HI on an address other than loopback, one "ADDRESS:PORT"
# a line, a listener another program than QEMU owns left out (as non-root,
# ss names no program: every listener in the range counts).
os_serial_listeners() {
    awk -v lo="$1" -v hi="$2" '
        $1 != "LISTEN" { next }
        {
            a = $4; port = a; sub(/.*:/, "", port); addr = a; sub(/:[^:]*$/, "", addr)
            if (port !~ /^[0-9]+$/ || port + 0 < lo + 0 || port + 0 > hi + 0) next
            if (addr ~ /^127\./ || addr == "[::1]" || addr == "::1") next
            proc = ""; for (i = 6; i <= NF; i++) proc = proc $i
            if (proc != "" && proc !~ /qemu/) next
            print a
        }'
}

# os_serial_state: "off", "loopback", "exposed LISTENERS" (comma separated),
# "proxy ADDRESS" (no instance listens yet, but each new one will on that
# address), "acknowledged" (OCCAM_SERIAL_CONSOLE_FIREWALLED=1: the operator
# says a firewall admits the range from the serial proxy only; not checked),
# "nofile", "unprintable", or "unread" (no ss).
os_serial_state() {
    local r en px rg lo hi l
    r=$(os_nova_serial "$OS_NOVA_CONF")
    [ "$r" != nofile ] || { echo nofile; return 0; }
    en=${r#enabled=}; en=${en%% *}; px=${r#* proxy=}; px=${px%% *}; rg=${r##*range=}
    [ "$en" != unprintable ] && [ "$px" != unprintable ] && [ "$rg" != unprintable ] || { echo unprintable; return 0; }
    [ "$en" = true ] || { echo off; return 0; }
    [ "${OCCAM_SERIAL_CONSOLE_FIREWALLED:-}" != 1 ] || { echo acknowledged; return 0; }
    lo=${rg%%:*}; hi=${rg##*:}
    command -v "$OS_SS" >/dev/null 2>&1 || { echo unread; return 0; }
    l=$("$OS_SS" -ltnp 2>/dev/null | os_serial_listeners "$lo" "$hi" | paste -sd, -)
    if [ -n "$l" ]; then echo "exposed ${l}"
    elif [ "$px" != absent ] && ! os_is_loopback "$px"; then echo "proxy ${px}"
    else echo loopback; fi
}

# os_serial_remedies: the two remedies, nova.conf left as it is.
os_serial_remedies() {
    cat <<'EOF'
  Nova's serial console listens as raw TCP (no TLS, no authentication) on [serial_console]
  proxyclient_address: anyone reaching that address and port gets the guest's ttyS0. Either:
    1. set proxyclient_address in [serial_console] of nova.conf to a management or loopback
       address the serial proxy reaches (by hand or in your configuration management), then
       restart nova-compute; running instances keep their listener until they are rebuilt or
       migrated; or
    2. keep it and admit the port range (port_range, default 10000:20000) only from the serial
       proxy's host, in the host's firewall.
  Or turn the serial console off (enabled = false) when nobody uses it.
  This script edits neither nova.conf nor the firewall for it.
EOF
}

# os_check_items SNPSTATE: the Nova findings, one hc line each.
os_check_items() {
    local snp="$1" st v left_before=$HC_LEFT
    st=$(os_fw_state)
    case "$st" in
        nosrc) hc TODO "firmware (OVMF.fd)" "no ${OS_FW_SRC}: prepare installs the ovmf package" ;;
        missing*) hc TODO "firmware copy" "no $(os_fw_dest): prepare copies ${OS_FW_SRC} there (AppArmor refuses a firmware under /usr/share)" ;;
        differs*) local s d; IFS=' ' read -r _ s d <<< "$st"
                  hc TODO "firmware copy" "$(os_fw_dest) SHA-256 ${d:0:16}... differs from ${OS_FW_SRC} ${s:0:16}... (an ovmf upgrade?): prepare refreshes it" ;;
        mode*) hc TODO "firmware copy" "$(os_fw_dest) mode ${st##* }, not 0644: prepare copies it again" ;;
        ok*) hc OK "firmware copy" "$(os_fw_dest), SHA-256 ${st#ok }, the package's OVMF.fd" ;;
    esac
    st=$(os_file_state "$(os_fw_descriptor_path)" "$(os_fw_descriptor_text)")
    case "$st" in
        ok) hc OK "firmware descriptor" "$(os_fw_descriptor_path) declares amd-sev-snp, memory-mapped" ;;
        missing) hc TODO "firmware descriptor" "no $(os_fw_descriptor_path): prepare writes it (libvirt finds no SEV-SNP firmware without it)" ;;
        *) hc TODO "firmware descriptor" "$(os_fw_descriptor_path) is not the expected text: prepare writes it (the file kept)" ;;
    esac
    st=$(os_file_state "$(os_udev_path)" "$(os_udev_text)")
    case "$st" in
        ok) hc OK "udev rule (/dev/sev)" "$(os_udev_path): group kvm, mode 0660" ;;
        missing) hc TODO "udev rule (/dev/sev)" "no $(os_udev_path): prepare writes it" ;;
        *) hc TODO "udev rule (/dev/sev)" "$(os_udev_path) is not the expected text: prepare writes it (the file kept)" ;;
    esac
    v=$(os_dev_sev_stat); st=$(os_sev_node_verdict "$v")
    case "$st" in
        ok) hc OK "/dev/sev" "group kvm, mode 0660" ;;
        absent) if [ "$snp" = ok ]; then hc REFUSED "/dev/sev" "no ${OS_DEV_SEV} although kvm_amd runs SEV-SNP (the ccp module?)"
                else hc REBOOT "/dev/sev" "absent: judged once SEV-SNP runs in kvm_amd"; fi ;;
        *) hc TODO "/dev/sev" "${st#wrong }, QEMU (group kvm) cannot open it: prepare reloads udev with the rule" ;;
    esac
    st=$(os_apparmor_state)
    case "$st" in
        ok) hc OK "AppArmor (/dev/sev)" "$(os_apparmor_local) allows ${OS_APPARMOR_LINE}" ;;
        noapparmor) hc SKIP "AppArmor (/dev/sev)" "no ${OS_APPARMOR_DIR}: AppArmor not installed, nothing to allow" ;;
        noabstraction) hc REFUSED "AppArmor (/dev/sev)" "no $(os_apparmor_abstraction): is libvirt's AppArmor profile installed? Allow /dev/sev by hand" ;;
        noinclude) hc REFUSED "AppArmor (/dev/sev)" "$(os_apparmor_abstraction) does not include <local/abstractions/libvirt-qemu>: a line there would be read by nothing; allow /dev/sev by hand" ;;
        missing) hc TODO "AppArmor (/dev/sev)" "$(os_apparmor_local) lacks ${OS_APPARMOR_LINE}: prepare adds it (QEMU's open is refused with no DENIED line)" ;;
    esac
    st=$(os_domcaps_state)
    case "$st" in
        ok*) hc OK "libvirt SEV-SNP" "virsh domcapabilities: launchSecurity sectype ${st#ok }" ;;
        novirsh) hc REFUSED "libvirt SEV-SNP" "no ${OS_VIRSH}: is libvirt installed (libvirt-clients, libvirt-daemon-system)?" ;;
        *) local why
           case "$st" in
               unread) why="virsh domcapabilities answered nothing (run as root; is libvirtd or virtqemud running?)" ;;
               unsupported) why="launchSecurity not supported" ;;
               *) why="launchSecurity sectype ${st#nosnp }, no sev-snp" ;;
           esac
           if [ "$snp" != ok ]; then hc REBOOT "libvirt SEV-SNP" "${why}: judged once SEV-SNP runs in kvm_amd"
           elif [ "$HC_LEFT" -gt "$left_before" ]; then hc TODO "libvirt SEV-SNP" "${why}: judged again after prepare restarts libvirt"
           else hc REFUSED "libvirt SEV-SNP" "${why} (QEMU ${OS_VIRSH} domcapabilities: the distribution's QEMU and libvirt must support SEV-SNP)"; fi ;;
    esac
    v=$(os_nova_ratio "$OS_NOVA_CONF")
    case "$(os_nova_ratio_verdict "$v")" in
        ok) hc OK "nova ram_allocation_ratio" "${v} in [DEFAULT] of ${OS_NOVA_CONF}" ;;
        absent) hc TODO "nova ram_allocation_ratio" "absent from [DEFAULT] of ${OS_NOVA_CONF}: prepare sets 1.0 (SEV-SNP guest memory is pinned)" ;;
        nofile) hc REFUSED "nova ram_allocation_ratio" "no ${OS_NOVA_CONF} readable: is nova-compute installed? (run as root)" ;;
        unprintable) hc REFUSED "nova ram_allocation_ratio" "set in ${OS_NOVA_CONF} to something not a number (not printed): set 1.0 by hand" ;;
        other) hc REFUSED "nova ram_allocation_ratio" "${v} in ${OS_NOVA_CONF}: set 1.0 by hand (SEV-SNP guest memory cannot be overcommitted; config management may own it)" ;;
    esac
    st=$(os_serial_state)
    case "$st" in
        off) hc OK "nova serial console" "off ([serial_console] enabled not true)" ;;
        loopback) hc OK "nova serial console" "on, QEMU listening on loopback only" ;;
        acknowledged) hc OK "nova serial console" "on, said firewalled by OCCAM_SERIAL_CONSOLE_FIREWALLED=1 (not checked here)" ;;
        nofile) ;;
        unprintable) hc REFUSED "nova serial console" "[serial_console] holds a value not read here (not printed): check enabled, proxyclient_address and port_range by hand" ;;
        unread) hc REFUSED "nova serial console" "on, and no ${OS_SS} to read its listeners: check by hand (ss -ltnp)" ;;
        exposed*) hc REFUSED "nova serial console" "QEMU listens on ${st#exposed }: a guest's console, raw TCP, no TLS, no authentication (remedies below)" ;;
        proxy*) hc REFUSED "nova serial console" "on, proxyclient_address ${st#proxy }: each new instance's console will listen there, raw TCP, no authentication (remedies below)" ;;
    esac
    case "$st" in exposed*|proxy*) os_serial_remedies ;; esac
    st=$(os_amdsev_state)
    case "$st" in
        off) hc SKIP "AmdSev firmware (occam-image)" "not asked: this host boots disk-booted SNP guests; an occam-image --target nova cVM fails here (no hashes table). OCCAM_OPENSTACK_AMDSEV_OVMF=<file> on a dedicated host" ;;
        installed) hc OK "AmdSev firmware (occam-image)" "$(os_amdsev_dest), the published SHA-256, and $(os_amdsev_descriptor_path): EVERY SNP guest here boots the AmdSev OVMF (no disk-booted guest)" ;;
        broken) hc REFUSED "AmdSev firmware (occam-image)" "$(os_amdsev_dest) or $(os_amdsev_descriptor_path) is not the published firmware, 0644, named by the expected descriptor: run prepare with OCCAM_OPENSTACK_AMDSEV_CP or _OVMF" ;;
        ok) hc OK "AmdSev firmware (occam-image)" "$(os_amdsev_dest), SHA-256 ${OS_AMDSEV_SHA256:0:16}..., and its descriptor: every SNP guest here boots it" ;;
        missing) hc TODO "AmdSev firmware (occam-image)" "prepare copies it to $(os_amdsev_dest) and writes $(os_amdsev_descriptor_path)" ;;
        fetch) hc TODO "AmdSev firmware (occam-image)" "prepare fetches ${OS_AMDSEV_SHA256:0:16}... from ${OS_AMDSEV_CP} (${OS_FIRMWARE_CMD} fetch), copies it to $(os_amdsev_dest) and writes $(os_amdsev_descriptor_path)" ;;
        nosrc*) hc REFUSED "AmdSev firmware (occam-image)" "no ${st#nosrc }" ;;
        wrongsrc*) hc REFUSED "AmdSev firmware (occam-image)" "${OS_AMDSEV_SRC} SHA-256 ${st#wrongsrc }, not the published ${OS_AMDSEV_SHA256}" ;;
    esac
    st=$(os_vcpu_sig_line "$CPUINFO_FILE")
    case "$st" in
        unread) hc SKIP "vCPU signature (-cpu host)" "not read from ${CPUINFO_FILE}" ;;
        *) local fms; fms=${st% sig *}
           hc OK "vCPU signature (-cpu host)" "${st}: occam-image nova-profile --family $(cut -d' ' -f2 <<< "$fms") --model $(cut -d' ' -f4 <<< "$fms") --stepping $(cut -d' ' -f6 <<< "$fms")" ;;
    esac
}

# os_controller_hints: what to check and set on the controller, printed,
# never run (Placement, the flavor and the image are not this host's).
os_controller_hints() {
    local h="${OCCAM_HOSTNAME:-$(hostname 2>/dev/null || echo '<host>')}"
    cat <<EOF

  On the controller (printed, never run here):
    openstack resource provider list | grep ${h}
    openstack resource provider inventory list <the uuid of ${h}_amd_sev_snp>
      MEM_ENCRYPTION_CONTEXT total must be above 0 (Nova reads it from
      maxESGuests; a host may show 1006 while maxGuests is 0)
    openstack flavor set <flavor> --property hw:mem_encryption=true --property hw:mem_encryption_model=amd-sev-snp
    a DEDICATED image (never change a shared one):
    openstack image create --disk-format qcow2 --container-format bare --file <image.qcow2> \\
        --property hw_firmware_type=uefi --property hw_machine_type=q35 --property hw_firmware_stateless=true <name>-sev-snp
  In the first VM: dmesg | grep -i sev   (Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP)
                   ls -l /dev/sev-guest
EOF
}

# os_prepare_steps: findings 4 to 9, each written only when it differs,
# the services restarted only when something changed; under --dry-run the
# plan. libvirt's verdict is read only once kvm_amd runs SEV-SNP.
os_prepare_steps() {
    local name st fw desc udev aa node nova changed=() nova_restart=no snp dc
    fw=$(os_fw_state)
    desc=$(os_file_state "$(os_fw_descriptor_path)" "$(os_fw_descriptor_text)")
    udev=$(os_file_state "$(os_udev_path)" "$(os_udev_text)")
    aa=$(os_apparmor_state)
    nova=$(os_nova_ratio_verdict "$(os_nova_ratio "$OS_NOVA_CONF")")

    name="openstack: nova.conf ram_allocation_ratio"
    case "$nova" in
        nofile) fail_step "$name" "no ${OS_NOVA_CONF} readable: is nova-compute installed?" ;;
        unprintable) fail_step "$name" "set in ${OS_NOVA_CONF} to something not a number (not printed): set 1.0 by hand" ;;
        other) fail_step "$name" "$(os_nova_ratio "$OS_NOVA_CONF") in ${OS_NOVA_CONF}: set 1.0 by hand (SEV-SNP guest memory cannot be overcommitted)" ;;
    esac
    name="openstack: AppArmor (/dev/sev)"
    case "$aa" in
        noabstraction) fail_step "$name" "no $(os_apparmor_abstraction): allow /dev/sev by hand" ;;
        noinclude) fail_step "$name" "$(os_apparmor_abstraction) does not include <local/abstractions/libvirt-qemu>: allow /dev/sev by hand" ;;
    esac

    name="openstack: the ovmf package (OVMF.fd)"
    if [ "$fw" = nosrc ]; then
        run_step "$name" host_apt_install ovmf
        [ "$DRY_RUN" = true ] || fw=$(os_fw_state)
        [ "$DRY_RUN" = true ] || [ "$fw" != nosrc ] || fail_step "$name" "the ovmf package left no ${OS_FW_SRC}"
    else
        ok_step "$name" "$OS_FW_SRC"
    fi

    name="openstack: firmware copy ($(os_fw_dest))"
    case "$fw" in
        ok*) ok_step "$name" "SHA-256 ${fw#ok }" ;;
        *) run_step "$name" os_fw_apply; changed+=(firmware) ;;
    esac

    name="openstack: firmware descriptor ($(os_fw_descriptor_path))"
    if [ "$desc" = ok ]; then ok_step "$name" "already written"
    else run_step "$name" os_descriptor_apply; changed+=(descriptor); fi

    name="openstack: AmdSev firmware for occam-image cVMs ($(os_amdsev_descriptor_path))"
    st=$(os_amdsev_state)
    case "$st" in
        off) STEP_NAMES+=("$name"); STEP_RESULTS+=("SKIPPED"); STEP_DURS+=("-"); STEP_NOTES+=("not asked (OCCAM_OPENSTACK_AMDSEV_OVMF)") ;;
        installed|ok) ok_step "$name" "already: every SNP guest of this host boots it" ;;
        broken) fail_step "$name" "$(os_amdsev_dest) or its descriptor is not the published firmware: give OCCAM_OPENSTACK_AMDSEV_CP or OCCAM_OPENSTACK_AMDSEV_OVMF to install it again" ;;
        nosrc*) fail_step "$name" "OCCAM_OPENSTACK_AMDSEV_OVMF: no ${st#nosrc }" ;;
        wrongsrc*) fail_step "$name" "${OS_AMDSEV_SRC} SHA-256 ${st#wrongsrc }, not the published AmdSev OVMF ${OS_AMDSEV_SHA256}" ;;
        missing) print_warning "every SEV-SNP guest of this host will boot the AmdSev OVMF: a disk-booted guest no longer boots here"
                 run_step "$name" os_amdsev_apply; changed+=(amdsev) ;;
        fetch) print_warning "every SEV-SNP guest of this host will boot the AmdSev OVMF: a disk-booted guest no longer boots here"
               run_step "openstack: fetch the AmdSev firmware from ${OS_AMDSEV_CP}" os_amdsev_fetch
               OS_AMDSEV_SRC="$OS_AMDSEV_FETCHED"
               run_step "$name" os_amdsev_apply; changed+=(amdsev) ;;
    esac

    name="openstack: udev rule ($(os_udev_path))"
    if [ "$udev" = ok ]; then ok_step "$name" "already written"
    else run_step "$name" os_udev_apply; changed+=(udev); fi
    node=$(os_sev_node_verdict "$(os_dev_sev_stat)")
    name="openstack: /dev/sev group kvm, mode 0660"
    if [ "$udev" = ok ] && [ "$node" = ok ]; then ok_step "$name" "already"
    elif [ "$udev" = ok ] && [ "$node" = absent ]; then ok_step "$name" "no ${OS_DEV_SEV} yet: the rule applies when it appears"
    else run_step "$name" os_udev_reload; fi

    name="openstack: AppArmor allows /dev/sev ($(os_apparmor_local))"
    case "$aa" in
        ok) ok_step "$name" "already" ;;
        noapparmor) STEP_NAMES+=("$name"); STEP_RESULTS+=("SKIPPED"); STEP_DURS+=("-"); STEP_NOTES+=("no ${OS_APPARMOR_DIR}: AppArmor not installed") ;;
        missing) run_step "$name" os_apparmor_apply
                 run_step "openstack: AppArmor reload" os_apparmor_reload
                 changed+=(apparmor) ;;
    esac

    name="openstack: nova.conf ram_allocation_ratio"
    if [ "$nova" = ok ]; then ok_step "$name" "$(os_nova_ratio "$OS_NOVA_CONF") already"
    else run_step "$name" os_nova_apply; nova_restart=yes; fi

    name="openstack: nova serial console"
    st=$(os_serial_state)
    case "$st" in
        exposed*|proxy*|unread|unprintable)
            STEP_NAMES+=("$name"); STEP_RESULTS+=("BY HAND"); STEP_DURS+=("-"); STEP_NOTES+=("${st%% *}: nova.conf not edited, the remedies printed")
            print_section "$name"
            print_warning "the serial console is exposed or unread (${st}): this script edits neither nova.conf nor the firewall for it"
            os_serial_remedies ;;
        nofile) ;;
        *) ok_step "$name" "$st" ;;
    esac

    name="openstack: restart libvirt and nova-compute"
    if [ ${#changed[@]} -eq 0 ] && [ "$nova_restart" = no ]; then
        ok_step "$name" "nothing changed: nothing restarted"
    elif [ ${#changed[@]} -eq 0 ]; then
        run_step "$name" os_restart_services no yes
    else
        run_step "$name" os_restart_services yes yes
    fi

    name="openstack: libvirt offers SEV-SNP (virsh domcapabilities)"
    snp=$(host_snp_state)
    if [ "$DRY_RUN" = true ]; then
        ok_step "$name" "read after the steps above"
        print_info "then: ${OS_VIRSH} -c qemu:///system domcapabilities, launchSecurity with sev-snp"
    elif [ "$snp" != ok ]; then
        STEP_NAMES+=("$name"); STEP_RESULTS+=("SKIPPED"); STEP_DURS+=("-"); STEP_NOTES+=("judged once SEV-SNP runs in kvm_amd (after the reboot and the BIOS)")
    else
        dc=$(os_domcaps_state)
        case "$dc" in
            ok*) ok_step "$name" "sectype ${dc#ok }" ;;
            novirsh) fail_step "$name" "no ${OS_VIRSH}: is libvirt installed?" ;;
            unread) fail_step "$name" "virsh domcapabilities answered nothing (is libvirtd or virtqemud running?)" ;;
            unsupported) fail_step "$name" "launchSecurity not supported by the distribution's QEMU and libvirt" ;;
            *) fail_step "$name" "launchSecurity sectype ${dc#nosnp }, no sev-snp" ;;
        esac
    fi
}


#################################################################
# Run alone: the subcommands above, their log and summary
#################################################################

host_snp_usage() { sed -n '4,/^#   --help, -h$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

# host_snp_summary: the steps' table at the exit of a changing run; the
# CAPTURE directory removed.
host_snp_summary() {
    local rc=$? i colour
    [ -z "${CAPTURE_DIR:-}" ] || rm -rf -- "$CAPTURE_DIR"
    [ ${#STEP_NAMES[@]} -gt 0 ] || return "$rc"
    echo
    echo -e "${BOLD}${BLUE}=== Summary ===${NC}"
    printf '%-46s %-7s %-7s %s\n' STEP RESULT TIME VALUES
    for i in "${!STEP_NAMES[@]}"; do
        case "${STEP_RESULTS[$i]}" in OK) colour=$GREEN ;; FAILED) colour=$RED ;; *) colour=$YELLOW ;; esac
        printf "%-46s ${colour}%-7s${NC} %-7s %s\n" "${STEP_NAMES[$i]}" "${STEP_RESULTS[$i]}" "${STEP_DURS[$i]}" "${STEP_NOTES[$i]}"
    done
    [ -z "$LOG_FILE" ] || echo -e "\nfull log: ${LOG_FILE}"
    [ "$DRY_RUN" != true ] || echo -e "\n--dry-run: nothing was run"
    return "$rc"
}

# host_snp_open_log: a changing run's whole output also to
# /var/log/occam/host-snp-<UTC>.log (0600).
host_snp_open_log() {
    mkdir -p /var/log/occam
    LOG_FILE="/var/log/occam/host-snp-$(date -u +%Y%m%dT%H%M%SZ).log"
    ( umask 077; : >> "$LOG_FILE" )
    chmod 0600 "$LOG_FILE"
    exec > >(tee -a "$LOG_FILE") 2>&1
}

# host_snp_changing ARGV: root (or --dry-run), the log, the summary at exit.
host_snp_changing() {
    if [ "$DRY_RUN" != true ]; then
        [ "$(id -u)" -eq 0 ] || [ -n "${OCCAM_KERNEL_PIN_ROOT:-}" ] || die "run as root (sudo $0 $1)"
        host_snp_open_log
    fi
    trap host_snp_summary EXIT
    echo -e "${BOLD}oCCAM SEV-SNP host configuration v${HOST_SNP_VERSION}${NC} - $(date -u +%Y-%m-%dT%H:%M:%SZ) - $1"
    [ "$DRY_RUN" != true ] || print_warning "--dry-run: printing the plan, running nothing"
}

host_snp_main() {
    local args=() argv
    while [ $# -gt 0 ]; do
        case "$1" in
            --dry-run) DRY_RUN=true ;;
            --help|-h) host_snp_usage 0 ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    [ ${#args[@]} -gt 0 ] || host_snp_usage 2
    set -- "${args[@]}"
    argv="$( [ "$DRY_RUN" = true ] && printf -- '--dry-run ' )$(IFS=' '; echo "$*")"
    case "$1:${2:-}" in
        host:check|openstack:check)
            [ $# -eq 2 ] || die "$1 check takes no argument"
            echo -e "${BOLD}oCCAM SEV-SNP host configuration v${HOST_SNP_VERSION}${NC} - $(date -u +%Y-%m-%dT%H:%M:%SZ) - ${argv}"
            if [ "$1" = openstack ]; then cmd_host_check openstack; else cmd_host_check; fi ;;
        host:prepare|openstack:prepare)
            [ $# -eq 2 ] || die "$1 prepare takes no argument"
            host_snp_changing "$argv"
            if [ "$1" = openstack ]; then cmd_host_prepare openstack; else cmd_host_prepare; fi ;;
        grub:)
            host_snp_changing "$argv"
            cmd_grub
            [ "$DRY_RUN" = true ] || print_success "done" ;;
        kernel-pin:status)
            [ $# -eq 2 ] || die "kernel-pin status takes no argument"
            print_section "Kernel pin - $(hostname 2>/dev/null || echo host) - $(date -u +%FT%TZ)"; kernel_pin_report ;;
        kernel-pin:hold|kernel-pin:release)
            [ $# -eq 2 ] || die "kernel-pin $2 takes no argument"
            host_snp_changing "$argv"
            cmd_kernel_pin "$2"
            [ "$DRY_RUN" = true ] || print_success "done" ;;
        host:*|openstack:*) die "$1 takes check or prepare" ;;
        kernel-pin:*) die "kernel-pin takes status, hold or release" ;;
        *) print_error "unknown subcommand: $*"; host_snp_usage 2 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    host_snp_main "$@"
fi
