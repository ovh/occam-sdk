#!/usr/bin/env bash

#################################################################
# oCCAM Platform Audit v1.0.0
#
# Purpose: Audit a bare-metal server for TEE compatibility
#          (Intel TDX, AMD SEV-SNP, NVIDIA GPU CC). Intel SGX is not
#          supported.
#
# Generates a full compatibility report in:
#   OCCAM_AUDIT_LOG_DIR/Audit_<hostname>_<date>.log (default: a directory
#   log/ beside this file; deployment/log/ when this file is the source
#   repository's deployment/host/host-audit.sh)
#
# Usage:
#   sudo ./host-audit.sh [--gpu-cc-query]
#   (host-tee.sh --audit runs it first, then the platform's own check)
#
# Read-only. --gpu-cc-query asks NVIDIA's gpu-admin-tools for
# each GPU's CC mode through VFIO, which can reset an idle GPU: give it only
# while no cVM holds the GPUs. Section 9b records the versions the machine
# runs (OS, kernel, BIOS, SEV firmware lines, QEMU, OVMF; on the oCCAM
# host itself also k3s, images and the build toolchain, see AUDIT_MODE).
#
# The kernel's SEV, ASID, PSP-firmware and IOMMU lines are read from the
# kernel log since boot (`journalctl -k -b 0`, `dmesg` as a fallback), not
# from the dmesg ring alone.
#
# Sourcing this file defines its functions and runs nothing: the log
# redirection and main are guarded.
#
# Supports: Ubuntu 22.04+, Debian 12+, RHEL 9+
#################################################################

set -uo pipefail
IFS=$'\n\t'

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Where the report and gpu-host.env are by default: beside this file, or
# deployment/ when this file is the source repository's
# deployment/host/host-audit.sh (the operator's report and pins stay there).
if [ "$(basename "$SCRIPT_DIR")" = host ] && [ "$(basename "$(dirname "$SCRIPT_DIR")")" = deployment ]; then
    readonly AUDIT_HOME="$(dirname "$SCRIPT_DIR")"
else
    readonly AUDIT_HOME="$SCRIPT_DIR"
fi
readonly LOG_DIR="${OCCAM_AUDIT_LOG_DIR:-${AUDIT_HOME}/log}"
# Who reads the report. "operator" when this file is the source repository's
# deployment/host/host-audit.sh: the oCCAM host's own checks too (its
# decision-plane guests, its control plane, its build toolchain, its timers).
# "customer" otherwise, the copy the SDK ships (occam-host audit): the
# platform only. OCCAM_AUDIT_MODE overrides the choice.
if [ -n "${OCCAM_AUDIT_MODE:-}" ]; then
    AUDIT_MODE="$OCCAM_AUDIT_MODE"
elif [ "$AUDIT_HOME" != "$SCRIPT_DIR" ]; then
    AUDIT_MODE=operator
else
    AUDIT_MODE=customer
fi
case "$AUDIT_MODE" in
    operator|customer) ;;
    *) echo "OCCAM_AUDIT_MODE must be operator or customer, not '${AUDIT_MODE}'" >&2; AUDIT_MODE=customer ;;
esac
readonly VERSION="1.0.0"
readonly HOSTNAME_SHORT="$(hostname -s)"
readonly AUDIT_DATE="$(date +%Y%m%d_%H%M%S)"
readonly LOG_FILE="${LOG_DIR}/Audit_${HOSTNAME_SHORT}_${AUDIT_DATE}.log"

# Counters
PASS=0
WARN=0
FAIL=0
SKIP=0

# Detected platform
PLATFORM=""         # "intel" or "amd"
CPU_MODEL=""
CPU_FAMILY=""
CPU_MODEL_NUM=""    # decimal, /proc/cpuinfo's "model"
TEE_CAPABLE=""      # "TDX", "SEV_SNP", "NONE"
GPU_VENDOR=""       # "nvidia", "amd", "none"
GPU_CC_CAPABLE=""   # "yes" or "no"

# Colors
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;36m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly DIM='\033[2m'
readonly NC='\033[0m'

#################################################################
# Display Functions
#################################################################

print_banner() {
    echo -e "${BLUE}"
    cat <<'BANNER'
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║      ██████╗  ██████╗ ██████╗  █████╗ ███╗   ███╗           ║
║     ██╔═══██╗██╔════╝██╔════╝ ██╔══██╗████╗ ████║           ║
║     ██║   ██║██║     ██║      ███████║██╔████╔██║           ║
║     ██║   ██║██║     ██║      ██╔══██║██║╚██╔╝██║           ║
║     ╚██████╔╝╚██████╗╚██████╗██║  ██║██║ ╚═╝ ██║           ║
║      ╚═════╝  ╚═════╝ ╚═════╝╚═╝  ╚═╝╚═╝     ╚═╝           ║
║                                                              ║
║     OVHcloud Confidential Computing Attestation Manager      ║
║              Platform Audit v1.0.0                           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
BANNER
    echo -e "${NC}"
}

print_section() {
    local title="$1"
    local num="$2"
    echo ""
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}${BLUE}  ${num}. ${title}${NC}"
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
}

check_pass() {
    echo -e "  ${GREEN}[PASS]${NC} $*"
    PASS=$((PASS + 1))
}

check_fail() {
    echo -e "  ${RED}[FAIL]${NC} $*"
    FAIL=$((FAIL + 1))
}

check_warn() {
    echo -e "  ${YELLOW}[WARN]${NC} $*"
    WARN=$((WARN + 1))
}

check_skip() {
    echo -e "  ${DIM}[SKIP]${NC} $*"
    SKIP=$((SKIP + 1))
}

check_info() {
    echo -e "  ${BLUE}[INFO]${NC} $*"
}

#################################################################
# Logging - tee to both terminal and log file
#################################################################

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    mkdir -p "$LOG_DIR"
    exec > >(tee -a "$LOG_FILE") 2>&1
fi

#################################################################
# Kernel log parsers - pure functions of their standard input
#################################################################

# The SEV, ASID, PSP-firmware and IOMMU lines are printed once, at boot. This
# reads them from the kernel log since boot, not from `dmesg` alone: on a
# host up nine days, running four SEV-SNP guests, the ring had overwritten
# every one of them (the audit printed "No SEV ASID info in dmesg", "IOMMU
# SNP feature not detected" and "[FAIL] No IOMMU detected" on a working
# SNP host), while `journalctl -k -b 0` still held
# "kvm_amd: SEV-SNP enabled (ASIDs 1 - 4)" and "AMD-Vi: IOMMU SNP support
# enabled." main() now reads the log once into KERNEL_LOG with kernel_log()
# (section 9b). The parsers take the log on standard input - callers pass it
# as a here-string, never through a pipe, so `pipefail` cannot turn an early
# `grep -q` exit into a false negative - and print a value or nothing, so
# the self-test feeds them lines read on real hosts.
KERNEL_LOG=""
readonly SME_FIX_MSG="Enable SMEE in the BIOS, add mem_encrypt=on to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, run update-grub, reboot"

# os_release_value KEY [FILE] - the value of KEY in os-release, unquoted.
# Parsed, never sourced: os-release defines VERSION, which this script holds
# readonly, and `. /etc/os-release` printed "VERSION: readonly variable" on
# every run.
os_release_value() {
    local key="$1" file="${2:-/etc/os-release}"
    [[ -r "$file" ]] || return 0
    sed -n "s/^${key}=//p" "$file" | head -1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# asid_count KIND - KIND is SEV, SEV-ES or SEV-SNP. Prints how many ASIDs
# kvm_amd reported for it: "kvm_amd: SEV-SNP enabled (ASIDs 1 - 4)" -> 4,
# "kvm_amd: SEV-ES disabled (ASIDs 0 - 0)" -> 0, "kvm_amd: SEV-ES disabled"
# -> 0. Nothing when the log has no line for KIND. The space after KIND keeps
# SEV from matching SEV-ES.
asid_count() {
    local kind="$1" line lo hi
    line=$(grep -E "kvm_amd: ${kind} (enabled|disabled)" | tail -1)
    [[ -n "$line" ]] || return 0
    if [[ "$line" =~ \(ASIDs\ ([0-9]+)\ -\ ([0-9]+)\) ]]; then
        lo=${BASH_REMATCH[1]}
        hi=${BASH_REMATCH[2]}
        if [[ "$line" == *disabled* ]] || (( hi == 0 || hi < lo )); then
            echo 0
        else
            echo $((hi - lo + 1))
        fi
    elif [[ "$line" == *disabled* ]]; then
        echo 0
    fi
    return 0
}

# firmware_api KIND - KIND is SEV or SEV-SNP. From the ccp driver's line
# ("ccp 0000:a9:00.5: SEV API:1.58 build:6") prints "1.58 build 6", or
# nothing. It is the firmware version wherever /sys/firmware/sev/ does not
# exist, which is the case on kernel 7.0.
firmware_api() {
    local kind="$1"
    grep -oE "(^|[^-])${kind} API:[0-9]+\.[0-9]+ build:[0-9]+" | tail -1 \
        | sed -E 's/.*API:([0-9]+\.[0-9]+) build:([0-9]+)/\1 build \2/'
    return 0
}

# iommu_snp_line - the "AMD-Vi: IOMMU SNP support enabled." line, or nothing.
iommu_snp_line() {
    grep -iE 'AMD-Vi.*SNP support enabled' | tail -1
    return 0
}

# iommu_passthrough_line - the kernel's refusal of SNP for the IOMMU's sake,
# "AMD-Vi: SNP: IOMMU disabled or configured in passthrough mode, SNP cannot
# be supported.", or nothing. The kernel prints it when the IOMMU is off in
# the BIOS or runs in passthrough mode (`iommu=pt`); SEV-SNP is then off,
# whatever the BIOS says. The wording is the one quoted by the OVHcloud
# SEV/SNP configuration guide (2025, Ubuntu 24.04; public sources: OVHcloud
# KB0044018 and AMD 58207).
iommu_passthrough_line() {
    grep -iE 'SNP: IOMMU disabled or configured in passthrough mode' | tail -1
    return 0
}

# sme_active_line - the host kernel's "Memory Encryption Features active:
# AMD SME" line, or nothing. A guest prints the same prefix with "AMD SEV
# SEV-ES SEV-SNP" and no SME, which must not count: the pattern asks for the
# word SME itself.
sme_active_line() {
    grep -E 'Memory Encryption Features active:.*(^|[^-[:alnum:]])SME([^-[:alnum:]]|$)' | tail -1
    return 0
}

# iommu_lines - the kernel's IOMMU lines (AMD-Vi, DMAR, IOMMU), at most ten.
iommu_lines() {
    grep -iE 'IOMMU|DMAR|AMD-Vi' | head -10
    return 0
}

# --- Intel TDX, host and guest ---------------------------------
# /dev/tdx_guest (or the older /dev/tdx-guest) exists inside a TD only, as
# /dev/sev-guest exists inside an SEV-SNP guest only (section 4): a TDX
# host, whose kernel prints "virt/tdx: module initialized" and whose
# kvm_intel.tdx reads Y, and a TD are two valid roles, each judged by its
# own checks. The parsers below
# read the kernel log on standard input, as the ones above do.

# tdx_module_line - the kernel's "virt/tdx: module initialized" line (the TDX
# host's module brought up by the kernel), or nothing.
tdx_module_line() {
    grep -E 'virt/tdx: (TDX )?module initialized' | tail -1
    return 0
}

# tdx_init_failure_line - the kernel's refusal to bring the TDX module up,
# "virt/tdx: initialization failed: Hibernation support is enabled" or
# "virt/tdx: module initialization failed (-N)" (arch/x86/virt/vmx/tdx/tdx.c,
# its pr_err lines under pr_fmt "virt/tdx: "), or nothing. Read in the
# kernel's sources.
tdx_init_failure_line() {
    grep -E 'virt/tdx: .*initiali[sz]ation failed' | tail -1
    return 0
}

# tme_enabled_line - the kernel's "x86/tme: enabled by BIOS" line (Total
# Memory Encryption, which TDX needs), or nothing.
tme_enabled_line() {
    grep -E 'x86/tme: enabled by BIOS' | tail -1
    return 0
}

# intel_iommu_log_line - the line the Intel IOMMU driver prints once it runs:
# "DMAR: Intel(R) Virtualization Technology for Directed I/O" at the end of
# its initialisation, or "DMAR: IOMMU enabled" when intel_iommu=on was given
# (drivers/iommu/intel/iommu.c). Nothing otherwise.
intel_iommu_log_line() {
    grep -E 'DMAR: (Intel\(R\) Virtualization Technology for Directed I/O|IOMMU enabled)' | tail -1
    return 0
}

# kconfig_value KEY FILE - KEY's value in a kernel config file (y, m, a
# string), or nothing when KEY is unset or FILE unreadable.
kconfig_value() {
    [[ -r "$2" ]] || return 0
    sed -n "s/^$1=//p" "$2" | head -1
    return 0
}

# efi_secure_boot_state [DIR] - "enabled", "disabled" or "unknown" from the
# UEFI variable SecureBoot (global variable GUID 8be4df61-...), whose efivarfs
# file holds four bytes of attributes then the value: byte 4 is 1 when Secure
# Boot is on. Read without mokutil, which a host may not have. DIR defaults to
# OCCAM_AUDIT_EFIVARS, else /sys/firmware/efi/efivars.
efi_secure_boot_state() {
    local dir="${1:-${OCCAM_AUDIT_EFIVARS:-/sys/firmware/efi/efivars}}" b
    local f="${dir}/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    if [[ -r "$f" ]]; then
        b=$(od -An -tu1 -j4 -N1 "$f" 2>/dev/null | tr -d ' \n')
        case "$b" in
            1) echo enabled; return 0 ;;
            0) echo disabled; return 0 ;;
        esac
    fi
    echo unknown
    return 0
}

# cpu_core_count - physical cores from `lscpu` on standard input: Socket(s)
# times Core(s) per socket. Nothing when either line is missing. Section 1
# counted /proc/cpuinfo's processor lines as cores, and printed "256 / 256"
# for two 64-core Xeon 6767P with Hyper-Threading.
cpu_core_count() {
    local IFS=$' \t\n' line sockets="" per=""
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        [[ "$line" =~ ^Socket\(s\):[[:space:]]*([0-9]+) ]] && sockets="${BASH_REMATCH[1]}"
        [[ "$line" =~ ^Core\(s\)\ per\ socket:[[:space:]]*([0-9]+) ]] && per="${BASH_REMATCH[1]}"
    done
    [[ -n "$sockets" && -n "$per" ]] && echo $((sockets * per))
    return 0
}

# cpuinfo_core_count - physical cores from /proc/cpuinfo on standard input,
# when lscpu is unavailable: the distinct (physical id, core id) pairs.
# Nothing when the file names none.
cpuinfo_core_count() {
    awk -F': *' '/^physical id/ {p=$2} /^core id/ {seen[p ":" $2]=1} END {n=0; for (k in seen) n++; if (n) print n}'
    return 0
}

# snp_guests_needed [DECISION_PLANE_GUEST_SCRIPT] - how many SEV-SNP guests
# this deployment runs at once: its lab guest, DP_MAX_GUESTS
# decision-plane guests and one more node. DP_MAX_GUESTS is taken from
# the environment when set, as decision-plane-guest.sh does, else from that
# script's own default, so the two cannot drift apart.
snp_guests_needed() {
    local script="${1:-${SCRIPT_DIR}/../snp/decision-plane-guest.sh}" dp="${DP_MAX_GUESTS:-}"
    if [[ -z "$dp" && -r "$script" ]]; then
        dp=$(sed -n 's/^DP_MAX_GUESTS="\${DP_MAX_GUESTS:-\([0-9][0-9]*\)}".*/\1/p' "$script" | head -1)
    fi
    [[ "$dp" =~ ^[0-9]+$ ]] || dp=2
    echo $((dp + 2))
}

# snp_asid_verdict SNP_ASIDS NEEDED - "unknown" (no ASID line), "none" (0),
# "short" (fewer than the deployment's guests) or "enough". Four is enough:
# it is a working SEV-SNP host's configuration.
snp_asid_verdict() {
    local have="$1" need="$2"
    if [[ -z "$have" ]]; then
        echo unknown
    elif (( have == 0 )); then
        echo none
    elif (( have < need )); then
        echo short
    else
        echo enough
    fi
}

#################################################################
# GPU host parsers - pure functions of their standard input
#################################################################

# Section 5 reads an NVIDIA GPU host the way NVIDIA's Confidential Computing
# Deployment Guide prepares one (DU-12302-001 v7.1, April 2026): no NVIDIA
# driver on the host (p.13-14), every GPU bound to vfio-pci (p.15), Fabric
# Manager for multi-GPU Blackwell (p.14), the CC mode set and read with
# NVIDIA's gpu-admin-tools (p.16-17). It never runs nvidia-smi on the host,
# which a host prepared that way does not have. Every line below follows
# NVIDIA's documentation. The parsers follow the convention of the
# kernel-log parsers above: standard input, a value or nothing, return 0,
# called with a here-string. Each sets IFS for itself, because this script
# runs with IFS set to newline and tab, where `read a b c` would not split a
# line on its spaces.

# The modules a confidential-GPU host must not load: NVIDIA DU-12302-001
# v7.1 p.13-14 (/etc/modprobe.d/blacklist-nvidia.conf).
GPU_HOST_MODULES=(nvidia nvidia_drm nvidia_modeset nvidia_uvm nouveau)
# The modules it loads at boot for the passthrough (p.13,
# /etc/modules-load.d/vfio.conf; ib_umad drives the NVSwitches).
GPU_AUTOLOAD_MODULES=(vfio vfio_pci ib_umad)
# The keys of deployment/gpu-host.env (template deployment/config/gpu-host.env.example).
GPU_HOST_ENV_KEYS=(GPU_EXPECTED_COUNT GPU_EXPECTED_DEVICE_ID GPU_EXPECTED_VBIOS GPU_EXPECTED_DRIVER GPU_FABRIC_MANAGER_VERSION GPU_ADMIN_TOOL GPU_CC_MODE)

# pci_inventory [DIR] - one line per PCI function under DIR
# (/sys/bus/pci/devices): "BDF VENDOR DEVICE CLASS DRIVER", the three ids as
# sysfs writes them (0x10de, 0x2901, 0x030200), DRIVER the name the
# function's `driver` link points to, or "-". The only reader of the bus in
# this section; nothing when DIR does not exist.
pci_inventory() {
    local dir="${1:-/sys/bus/pci/devices}" d vendor device class drv link
    [[ -d "$dir" ]] || return 0
    for d in "$dir"/*; do
        [[ -r "$d/vendor" && -r "$d/class" ]] || continue
        vendor="" device="" class="" drv="-"
        read -r vendor <"$d/vendor" || true
        [[ -r "$d/device" ]] && { read -r device <"$d/device" || true; }
        read -r class <"$d/class" || true
        if [[ -L "$d/driver" ]]; then
            link=$(readlink "$d/driver" 2>/dev/null) && drv="${link##*/}"
        fi
        printf '%s %s %s %s %s\n' "${d##*/}" "${vendor:--}" "${device:--}" "${class:--}" "${drv:--}"
    done
    return 0
}

# gpu_inventory_lines - pci_inventory of this host
# (OCCAM_AUDIT_SYSFS_PCI, default /sys/bus/pci/devices); a test redefines it.
gpu_inventory_lines() {
    pci_inventory "${OCCAM_AUDIT_SYSFS_PCI:-/sys/bus/pci/devices}"
}

# nvidia_gpu_functions - from pci_inventory lines, "BDF DEVICE DRIVER" for
# each NVIDIA GPU: vendor 0x10de, class 0x030000 (VGA) or 0x030200 (3D
# controller), DEVICE without its 0x, lower case. The rule of NVIDIA's
# gpu-admin-tools (pci/devices.py:83-87 and pci/discovery.py:65-68 at
# 44f261a7), which sets and reads the CC mode.
nvidia_gpu_functions() {
    local IFS=$' \t\n' bdf vendor device class drv
    while read -r bdf vendor device class drv _ || [[ -n "${bdf:-}" ]]; do
        [[ "${vendor,,}" == "0x10de" ]] || continue
        case "${class,,}" in
            0x030000|0x030200)
                device="${device,,}"
                printf '%s %s %s\n' "$bdf" "${device#0x}" "${drv:--}" ;;
        esac
    done
    return 0
}

# nvidia_nvswitch_functions - the same for NVIDIA NVSwitches (class
# 0x068000, the same gpu-admin-tools lines).
nvidia_nvswitch_functions() {
    local IFS=$' \t\n' bdf vendor device class drv
    while read -r bdf vendor device class drv _ || [[ -n "${bdf:-}" ]]; do
        [[ "${vendor,,}" == "0x10de" && "${class,,}" == "0x068000" ]] || continue
        device="${device,,}"
        printf '%s %s %s\n' "$bdf" "${device#0x}" "${drv:--}"
    done
    return 0
}

# vfio_binding_verdict - from nvidia_gpu_functions lines, "all-bound" when
# every function is bound to vfio-pci, else "unbound: BDF(driver) ..." with
# "none" for a function no driver holds. Nothing for no line.
vfio_binding_verdict() {
    local IFS=$' \t\n' bdf dev drv n=0 unbound=""
    while read -r bdf dev drv _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" ]] || continue
        n=$((n + 1))
        [[ "$drv" == "vfio-pci" ]] && continue
        [[ -z "$drv" || "$drv" == "-" ]] && drv="none"
        unbound+=" ${bdf}(${drv})"
    done
    if [[ -n "$unbound" ]]; then
        echo "unbound:${unbound}"
    elif (( n > 0 )); then
        echo "all-bound"
    fi
    return 0
}

# host_nvidia_modules - from /proc/modules lines, the modules of
# GPU_HOST_MODULES that are loaded, space-separated in that list's order, or
# nothing. A name is compared whole: nvme and nvidia_peermem are not in it.
host_nvidia_modules() {
    local IFS=$' \t\n' name m loaded=" " out=""
    while read -r name _ || [[ -n "${name:-}" ]]; do
        [[ -n "$name" ]] && loaded+="${name} "
    done
    for m in "${GPU_HOST_MODULES[@]}"; do
        [[ "$loaded" == *" ${m} "* ]] && out+="${out:+ }${m}"
    done
    [[ -n "$out" ]] && echo "$out"
    return 0
}

# blacklist_modules - from the text of /etc/modprobe.d/*.conf, each module
# named by a `blacklist NAME` line, one per line; comment lines ignored.
blacklist_modules() {
    local IFS=$' \t\n' word name
    while read -r word name _ || [[ -n "${word:-}" ]]; do
        [[ "$word" == "blacklist" && -n "${name:-}" ]] && echo "$name"
    done
    return 0
}

# autoload_modules - from the text of /etc/modules-load.d/*.conf, each module
# it loads at boot, one per line, exactly as written: comment lines (# and ;)
# and blank lines ignored. Case is kept, because the kernel keeps it: the
# guide's vfio.conf (p.13) writes "Vfio_pci", which loads nothing.
autoload_modules() {
    local IFS=$' \t\n' name
    while read -r name _ || [[ -n "${name:-}" ]]; do
        [[ -z "$name" || "$name" == \#* || "$name" == \;* ]] && continue
        echo "$name"
    done
    return 0
}

# fabric_manager_verdict GPU_COUNT ACTIVE - with fabricmanager.cfg on
# standard input: "not-required" for one GPU or none; else "inactive" unless
# ACTIVE is "active" (systemctl is-active nvidia-fabricmanager); else "ok"
# when PARTITION_RAIL_POLICY is symmetric, which multi-GPU Blackwell CC
# requires (DU-12302-001 v7.1 p.14), "policy=<value>" for another value
# (the shipped default is greedy) and "policy=missing" for none. Comment
# lines are ignored, spaces around `=` tolerated, the last setting wins.
fabric_manager_verdict() {
    local count="${1:-0}" active="${2:-}" IFS=$' \t\n' line value="" seen=no
    [[ "$count" =~ ^[0-9]+$ ]] || count=0
    if (( count <= 1 )); then
        echo "not-required"
        return 0
    fi
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ "$line" == \#* ]] && continue
        if [[ "$line" =~ ^PARTITION_RAIL_POLICY[[:space:]]*=[[:space:]]*([^[:space:]#]*) ]]; then
            value="${BASH_REMATCH[1]}"
            seen=yes
        fi
    done
    if [[ "$active" != "active" ]]; then
        echo "inactive"
    elif [[ "$seen" == no || -z "$value" ]]; then
        echo "policy=missing"
    elif [[ "${value,,}" == "symmetric" ]]; then
        echo "ok"
    else
        echo "policy=${value}"
    fi
    return 0
}

# secure_boot_state - from `mokutil --sb-state`: "enabled" or "disabled" for
# a line that says exactly "SecureBoot enabled" or "SecureBoot disabled",
# else "unknown".
secure_boot_state() {
    local IFS=$' \t\n' line state="unknown"
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*SecureBoot[[:space:]]+(enabled|disabled)[[:space:]]*$ ]] && state="${BASH_REMATCH[1]}"
    done
    echo "$state"
    return 0
}

# cc_mode_lines - from the output of gpu-admin-tools' --query-cc-mode, one
# "BDF MODE" line per GPU it read, MODE as the tool writes it (on, off,
# devtools, invalid-devtools-only-fix-by-setting-cc-mode), and "BDF
# unsupported" where it refused. The lines it prints are, at 44f261a7:
#   info(f"{gpu} CC mode is {cc_mode}")                     cli/per_gpu.py:226
#   error(f"Querying CC mode is not supported on {gpu}")     cli/per_gpu.py:222
# with {gpu} "GPU %s %s %s BAR0 0x%x" (bdf, name, device, BAR0;
# nvidia_gpu_tools.py:4688-4689) after the log prefix of cli/main.py:327-329.
# Any other line, an NVSwitch's included, yields nothing. Composed from those
# format strings, not from a run: the first real run is to be compared.
cc_mode_lines() {
    local IFS=$' \t\n' line
    local bdf_re='[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]'
    local on_re="(^|[[:space:]])GPU (${bdf_re}) .* CC mode is ([a-z-]+)[[:space:]]*$"
    local no_re="Querying CC mode is not supported on GPU (${bdf_re})( |$)"
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        line="${line%$'\r'}"
        if [[ "$line" =~ $on_re ]]; then
            echo "${BASH_REMATCH[2],,} ${BASH_REMATCH[3]}"
        elif [[ "$line" =~ $no_re ]]; then
            echo "${BASH_REMATCH[1],,} unsupported"
        fi
    done
    return 0
}

# cc_mode_verdict BDF... - with cc_mode_lines output on standard input, the
# verdict over the GPU functions named: "unread: BDF ..." when one has no
# line, else "devtools" when one is in devtools, "on" when every one is on,
# "off" when every one is off, and "mixed" otherwise (an unsupported or
# invalid mode, or two different lines for one function, included).
cc_mode_verdict() {
    local IFS=$' \t\n' bdf mode
    local -A seen=()
    while read -r bdf mode _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" && -n "${mode:-}" ]] || continue
        if [[ -n "${seen[$bdf]:-}" && "${seen[$bdf]}" != "$mode" ]]; then
            seen[$bdf]="conflict"
        else
            seen[$bdf]="$mode"
        fi
    done
    local missing="" n_on=0 n_off=0 n_dev=0 n=0
    for bdf in "$@"; do
        n=$((n + 1))
        mode="${seen[${bdf,,}]:-}"
        case "$mode" in
            "") missing+=" ${bdf}" ;;
            on) n_on=$((n_on + 1)) ;;
            off) n_off=$((n_off + 1)) ;;
            devtools) n_dev=$((n_dev + 1)) ;;
        esac
    done
    if [[ -n "$missing" ]]; then
        echo "unread:${missing}"
    elif (( n == 0 )); then
        return 0
    elif (( n_dev > 0 )); then
        echo "devtools"
    elif (( n_on == n )); then
        echo "on"
    elif (( n_off == n )); then
        echo "off"
    else
        echo "mixed"
    fi
    return 0
}

# pcie_acs_count - from `lspci -vvv`, how many ACSCtl lines have Source
# Validation enabled: "SrcValid+". "SrcValid-" is ACS present and disabled;
# the pattern of 21fdbecd ("ACSCtl.*SrcValid") counted it too. Always a
# number.
pcie_acs_count() {
    local IFS=$' \t\n' line n=0
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        [[ "$line" == *ACSCtl:* && "$line" == *SrcValid+* ]] && n=$((n + 1))
    done
    echo "$n"
    return 0
}

# gpu_host_env_value KEY - with deployment/gpu-host.env on standard input,
# the value of KEY, one pair of surrounding quotes stripped, nothing
# expanded or executed: $(...) and $VAR stay literal text. Parsed, never
# sourced, as os_release_value and snp-host.env are. The last setting wins.
gpu_host_env_value() {
    local key="$1" IFS=$' \t\n' line value="" found=no
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        line="${line%$'\r'}"
        [[ "$line" == "${key}="* ]] || continue
        value="${line#"${key}="}"
        if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then
            value="${BASH_REMATCH[1]}"
        fi
        found=yes
    done
    [[ "$found" == yes ]] && printf '%s\n' "$value"
    return 0
}

# gpu_host_env_unknown_keys - the keys of gpu-host.env that are not in
# GPU_HOST_ENV_KEYS, one per line; comments and blank lines ignored.
gpu_host_env_unknown_keys() {
    local IFS=$' \t\n' line key k known
    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        key="${line%%=*}"
        known=no
        for k in "${GPU_HOST_ENV_KEYS[@]}"; do
            [[ "$key" == "$k" ]] && known=yes
        done
        [[ "$known" == no ]] && echo "$key"
    done
    return 0
}

#################################################################
# 0. Pre-flight
#################################################################

audit_preflight() {
    print_section "Pre-flight Checks" "0"

    # Root check
    if [[ $EUID -ne 0 ]]; then
        check_fail "Must run as root (current UID: $EUID)"
        echo -e "\n  Run: ${BOLD}sudo $0${NC}"
        exit 1
    fi
    check_pass "Running as root"

    # OS detection - parsed, not sourced (see os_release_value)
    if [[ -f /etc/os-release ]]; then
        check_info "OS: $(os_release_value PRETTY_NAME)"
    else
        check_warn "Cannot detect OS (/etc/os-release missing)"
    fi

    check_info "Hostname: $(hostname -f)"
    check_info "Date: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    check_info "Uptime: $(uptime -p 2>/dev/null || uptime)"
}

#################################################################
# 1. CPU Detection
#################################################################

audit_cpu() {
    print_section "CPU Detection" "1"

    # Vendor detection
    local vendor
    vendor=$(grep -m1 'vendor_id' /proc/cpuinfo | awk '{print $NF}')

    if [[ "$vendor" == "GenuineIntel" ]]; then
        PLATFORM="intel"
        check_pass "CPU Vendor: Intel"
    elif [[ "$vendor" == "AuthenticAMD" ]]; then
        PLATFORM="amd"
        check_pass "CPU Vendor: AMD"
    else
        PLATFORM="unknown"
        check_fail "Unknown CPU vendor: ${vendor}"
    fi

    # Model
    CPU_MODEL=$(grep -m1 'model name' /proc/cpuinfo | sed 's/.*: //')
    check_info "CPU Model: ${CPU_MODEL}"

    # Family / stepping
    CPU_FAMILY=$(grep -m1 'cpu family' /proc/cpuinfo | awk '{print $NF}')
    local model_num stepping cores threads
    model_num=$(grep -m1 '^model' /proc/cpuinfo | awk '{print $NF}')
    stepping=$(grep -m1 'stepping' /proc/cpuinfo | awk '{print $NF}')
    CPU_MODEL_NUM="$model_num"
    threads=$(grep -c '^processor' /proc/cpuinfo)
    cores=$(lscpu 2>/dev/null | cpu_core_count)
    [[ -n "$cores" ]] || cores=$(cpuinfo_core_count </proc/cpuinfo)
    [[ -n "$cores" ]] || cores="?"

    check_info "Family: ${CPU_FAMILY}  Model: ${model_num}  Stepping: ${stepping}"
    check_info "Cores/Threads: ${cores} / ${threads}"

    # Sockets
    local sockets
    sockets=$(lscpu 2>/dev/null | grep 'Socket(s)' | awk '{print $NF}' || echo "?")
    check_info "Sockets: ${sockets}"

    # Microcode
    local ucode
    ucode=$(grep -m1 'microcode' /proc/cpuinfo | awk '{print $NF}')
    check_info "Microcode: ${ucode}"

    # CPU flags relevant to TEE
    local flags
    flags=$(grep -m1 'flags' /proc/cpuinfo | sed 's/.*: //')

    if [[ "$PLATFORM" == "intel" ]]; then
        echo ""
        audit_intel_flags "$flags"
    elif [[ "$PLATFORM" == "amd" ]]; then
        echo ""
        check_info "AMD TEE flags:"
        for flag in svm sme sev sev_snp; do
            if echo "$flags" | grep -qw "$flag"; then
                check_pass "  CPU flag: ${flag}"
            else
                check_info "  CPU flag: ${flag} - not present"
            fi
        done
        audit_amd_sme "$flags"
    fi
}

# audit_intel_flags CPU_FLAGS - the Intel CPU flags a TDX role needs. In a TD
# (flag tdx_guest) that flag alone; on a host sgx and sgx_lc (the host quotes
# through Intel's TD Quoting Enclave, an SGX enclave, though the product
# attests no SGX enclave), each a FAIL when absent, and tme (Total Memory
# Encryption) and tdx_host_platform (the kernel sets it once the BIOS has
# enabled TDX), each a WARN when absent. SMX (TXT) is no TDX requirement and
# tm2 is thermal monitoring; smx is shown as INFO, tm2 not at all. A function of its argument, for the
# self-test.
audit_intel_flags() {
    local flags=" $1 " flag
    if [[ "$flags" == *" tdx_guest "* ]]; then
        check_info "Intel TEE flags (a TD):"
        check_pass "  CPU flag: tdx_guest (this machine is a TD)"
    else
        check_info "Intel TEE flags (a TDX host):"
        for flag in tme sgx sgx_lc tdx_host_platform; do
            if [[ "$flags" == *" ${flag} "* ]]; then
                check_pass "  CPU flag: ${flag}"
            else
                case "$flag" in
                    tme) check_warn "  CPU flag: tme - not present. TDX needs TME and TME-MT (multi-key) enabled in the BIOS" ;;
                    sgx|sgx_lc) check_fail "  CPU flag: ${flag} - not present. A TDX host quotes through Intel's TD Quoting Enclave, an SGX enclave: no TD here gets a quote without it. Enable SGX (and its launch control) in the BIOS" ;;
                    *) check_warn "  CPU flag: tdx_host_platform - not present. The kernel sets it once the BIOS enables TDX: enable TDX and the SEAM Loader in the BIOS" ;;
                esac
            fi
        done
    fi
    if [[ "$flags" == *" smx "* ]]; then
        check_info "  CPU flag: smx present (Intel TXT; not a TDX requirement)"
    fi
}

# audit_amd_sme CPU_FLAGS - SME, the host's own memory encryption, is
# required on an oCCAM host by design: the host's memory is encrypted too,
# not only the guests'. It is active when the kernel prints "Memory
# Encryption Features active: AMD SME" or /proc/cpuinfo shows `sme`; it needs
# SMEE in the BIOS and `mem_encrypt=on` on the command line. SEV-SNP guests
# run without it - SNP does not need SME, this product does. Reads
# KERNEL_LOG; a function of its argument otherwise, for the self-test.
audit_amd_sme() {
    local flags="$1" line
    line=$(sme_active_line <<<"$KERNEL_LOG")
    if [[ -n "$line" ]]; then
        check_pass "SME active on the host (${line})"
    elif echo "$flags" | grep -qw sme; then
        check_pass "SME active on the host (CPU flag sme)"
    else
        check_fail "SME not active on the host - no 'Memory Encryption Features active: AMD SME' in the kernel log since boot, no sme CPU flag. oCCAM requires it (host memory encrypted, by design). ${SME_FIX_MSG}"
        [[ -n "$KERNEL_LOG" ]] || check_info "  (the kernel log was unavailable; the verdict rests on the CPU flag alone)"
    fi
}

#################################################################
# 2. Kernel Compatibility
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

# audit_kernel_pin - whether the running kernel can move under the host
# (unattended upgrades install a new kernel, which a reboot made for another
# reason then runs). A WARN when a newer kernel is installed (the next
# reboot runs it) and when the running kernel's packages are not held; never
# a FAIL. Read-only: the hold is `kernel-pin hold` of host-snp.sh or
# host-tdx.sh (host-tee.sh --configure holds it on Ubuntu once READY).
audit_kernel_pin() {
    local rel text reboot pin
    rel=$(kp_running_release)
    text=$(kp_dpkg_text)
    if [[ -z "$text" ]]; then
        check_info "Kernel pin: not read (dpkg-query lists no linux-* package: not a Debian/Ubuntu host)"
        return 0
    fi
    reboot=$(kp_reboot_verdict "$rel" "$text")
    if [[ "$reboot" == current ]]; then
        check_info "Kernel ${rel} is the newest kernel installed"
    elif [[ "$reboot" == unknown ]]; then
        check_info "Kernel ${rel} is no installed package: which kernel boots next is chosen outside apt (the newest packaged one: $(kp_newest_release "$text"))"
    else
        check_warn "Kernel ${reboot#pending } is installed and newer than the running ${rel}: the next reboot moves the kernel (and what a guest booted from its disk measures). Reboot on purpose, then re-audit and rebuild what it measures"
    fi
    pin=$(kp_pin_verdict "$rel" "$text")
    case "$pin" in
        held) check_info "Kernel ${rel} held (apt-mark hold; unattended-upgrades drop-in: $(kp_dropin_state))" ;;
        no-package) check_info "Kernel ${rel} is no installed Ubuntu package: apt does not move it" ;;
        not-held) check_warn "Kernel ${rel} not held: an unattended upgrade can install another, which the next reboot runs. Hold it: kernel-pin hold (host-snp.sh or host-tdx.sh)" ;;
        *) check_warn "Kernel ${rel} partly held, not: ${pin#partly }. Hold it: kernel-pin hold (host-snp.sh or host-tdx.sh)" ;;
    esac
}

audit_kernel() {
    print_section "Kernel Compatibility" "2"

    local kver
    kver=$(uname -r)
    check_info "Kernel version: ${kver}"
    audit_kernel_pin

    # Parse major.minor
    local major minor
    major=$(echo "$kver" | cut -d. -f1)
    minor=$(echo "$kver" | cut -d. -f2)

    # Kernel version checks per platform
    if [[ "$PLATFORM" == "intel" ]]; then
        # TDX requires 6.7+
        if [[ "$major" -gt 6 ]] || { [[ "$major" -eq 6 ]] && [[ "$minor" -ge 7 ]]; }; then
            check_pass "Kernel ${kver} supports TDX guest (requires 6.7+)"
        elif [[ "$major" -eq 6 ]] && [[ "$minor" -ge 2 ]]; then
            check_warn "Kernel ${kver} - TDX host only, no guest attestation. Upgrade to 6.7+"
        else
            check_fail "Kernel ${kver} - no TDX support. Requires 6.7+"
        fi

    elif [[ "$PLATFORM" == "amd" ]]; then
        # GUEST support and HOST support are different kernels, and this
        # script audits a HOST.
        #
        # SEV-SNP guest support (CONFIG_SEV_GUEST, /dev/sev-guest, the
        # configfs-tsm report path) has been in mainline since 6.x. The KVM
        # side that lets a hypervisor LAUNCH an SNP guest landed in 6.11.
        #
        # This check said `PASS - full SEV-SNP support` from 6.8, which is the
        # guest threshold, on a script whose whole subject is whether this
        # machine can host confidential VMs: a 6.8 kernel on an EPYC 9135 -
        # hardware that genuinely supports SNP - cannot launch an SNP guest,
        # and an operator reading a PASS would go looking in the BIOS for a
        # capability the kernel cannot expose either way.
        if [[ "$major" -gt 6 ]] || { [[ "$major" -eq 6 ]] && [[ "$minor" -ge 11 ]]; }; then
            check_pass "Kernel ${kver} - SEV-SNP HOST support (KVM SNP launch, 6.11+)"
        elif [[ "$major" -eq 6 ]] && [[ "$minor" -ge 8 ]]; then
            check_fail "Kernel ${kver} - SEV-SNP GUEST support only. Launching an SNP guest needs 6.11+ (KVM host patches), or the kernel built by AMDSEV's build.sh"
        elif [[ "$major" -eq 6 ]]; then
            check_fail "Kernel ${kver} - too old for SEV-SNP in either direction. Host needs 6.11+"
        else
            check_fail "Kernel ${kver} - no SEV-SNP support. Host needs 6.11+"
        fi
    fi

    # Kernel config checks
    local kconfig="/boot/config-${kver}"
    echo ""
    if [[ -f "$kconfig" ]]; then
        check_info "Kernel config: ${kconfig}"

        if [[ "$PLATFORM" == "intel" ]]; then
            # CONFIG_X86_SGX: the host's TD Quoting Enclave runs in SGX.
            for opt in CONFIG_INTEL_TDX_GUEST CONFIG_INTEL_TDX_HOST CONFIG_X86_SGX CONFIG_IOMMU_SUPPORT; do
                local val
                val=$(grep "^${opt}=" "$kconfig" 2>/dev/null | cut -d= -f2)
                if [[ "$val" == "y" || "$val" == "m" ]]; then
                    check_pass "Kernel config: ${opt}=${val}"
                else
                    check_fail "Kernel config: ${opt} - not set"
                fi
            done

        elif [[ "$PLATFORM" == "amd" ]]; then
            for opt in CONFIG_KVM_AMD_SEV CONFIG_SEV_GUEST CONFIG_AMD_MEM_ENCRYPT CONFIG_IOMMU_SUPPORT CONFIG_CRYPTO_DEV_CCP_DD; do
                local val
                val=$(grep "^${opt}=" "$kconfig" 2>/dev/null | cut -d= -f2)
                if [[ "$val" == "y" || "$val" == "m" ]]; then
                    check_pass "Kernel config: ${opt}=${val}"
                else
                    check_fail "Kernel config: ${opt} - not set"
                fi
            done
        fi
    else
        check_warn "Kernel config not found at ${kconfig}"
    fi

    # Boot parameters
    echo ""
    local cmdline
    cmdline=$(cat /proc/cmdline)
    check_info "Boot cmdline: ${cmdline}"

    if [[ "$PLATFORM" == "intel" ]]; then
        audit_intel_cmdline "$cmdline" "$kconfig"

    elif [[ "$PLATFORM" == "amd" ]]; then
        audit_amd_cmdline "$cmdline"
    fi
}

# tdx_guest_device - /dev/tdx_guest or the older /dev/tdx-guest when this
# machine is a TD, nothing on a host. The directory is OCCAM_AUDIT_DEV_ROOT
# (default /dev), as for gpu_confidential_guest_device, so that
# tools/test-audit-platform.sh runs this reader on a directory of its own.
tdx_guest_device() {
    local root="${OCCAM_AUDIT_DEV_ROOT:-/dev}" d
    for d in tdx_guest tdx-guest; do
        [[ -e "${root}/${d}" ]] && { echo "${root}/${d}"; return 0; }
    done
    return 0
}

# tdx_kvm_param - kvm_intel's tdx parameter: Y, N, or "absent" when
# /sys/module/kvm_intel/parameters/tdx does not exist. KVM sets it N when
# it cannot bring TDX up, so Y is the host's own word that TDX runs.
tdx_kvm_param() {
    local p=/sys/module/kvm_intel/parameters/tdx
    if [[ -r "$p" ]]; then cat "$p"; else echo absent; fi
    return 0
}

# tdx_registration_status - the platform's registration with Intel, as the
# UEFI variable SgxRegistrationStatus says it: complete, pending, unknown
# (no variable, or one not read), or unjudged (no host-tdx.sh beside this
# file). The byte is read by host-tdx.sh's reg_status_from_od, its one
# reading, sourced in a child bash (OCCAM_HOST_TDX names another copy).
tdx_registration_status() {
    local tdx="${OCCAM_HOST_TDX:-${SCRIPT_DIR}/host-tdx.sh}" od_line="" f st
    [[ -f "$tdx" ]] || { echo unjudged; return 0; }
    for f in /sys/firmware/efi/efivars/SgxRegistrationStatus-*; do
        [[ -f "$f" ]] && od_line=$(od -A d -t x1 "$f" 2>/dev/null | head -n 1 || true)
    done
    st=$(bash -c 'source "$1" >/dev/null 2>&1 || exit 3; reg_status_from_od "$2"' _ "$tdx" "$od_line" 2>/dev/null || true)
    case "$st" in
        complete|pending|unknown) echo "$st" ;;
        *) echo unjudged ;;
    esac
    return 0
}

# tdx_qgsd_state - the quote service's unit state as systemd says it
# (active, inactive, failed, ...), "unknown" when systemctl says nothing.
tdx_qgsd_state() {
    local s
    s=$(systemctl is-active qgsd 2>/dev/null || true)
    echo "${s:-unknown}"
    return 0
}

# intel_iommu_sysfs - the Intel IOMMU units the kernel registered
# (/sys/class/iommu/dmar*, OCCAM_AUDIT_SYSFS_IOMMU for the tests), on one
# line, or nothing.
intel_iommu_sysfs() {
    local dir="${OCCAM_AUDIT_SYSFS_IOMMU:-/sys/class/iommu}" d out=""
    for d in "$dir"/dmar*; do
        [[ -e "$d" ]] && out+="${out:+ }${d##*/}"
    done
    [[ -n "$out" ]] && echo "$out"
    return 0
}

# audit_intel_cmdline CMDLINE KCONFIG - the TDX host's kernel parameters
#. NVIDIA's Deployment Guide for Confidential Computing
# (DU-12302-001 v7.1, p.11-12) sets `nohibernate kvm_intel.tdx=1` and
# nothing else. It asks for no intel_iommu=on nor iommu=pt: Ubuntu 26.04's
# kernel enables the Intel IOMMU by default
# (CONFIG_INTEL_IOMMU_DEFAULT_ON=y), so the IOMMU is judged by the kernel's
# state (its dmar units, its DMAR line), never by
# the command line alone, and iommu=pt is never recommended (on AMD it turns
# SEV-SNP off: audit_amd_cmdline FAILs it). nohibernate: with
# CONFIG_HIBERNATION=y the kernel refuses to bring the TDX module up while
# hibernation is possible ("virt/tdx: initialization failed: Hibernation
# support is enabled", arch/x86/virt/vmx/tdx/tdx.c, read, not produced
# here). In a TD none of this is the guest's: said, not checked. Reads
# KERNEL_LOG; a function of its arguments otherwise.
audit_intel_cmdline() {
    local cmdline=" $1 " kconfig="$2"
    local guest
    guest=$(tdx_guest_device)
    if [[ -n "$guest" ]]; then
        check_info "TD guest (${guest}): the host's kernel parameters (kvm_intel.tdx=1, nohibernate, the IOMMU) are the host's, not checked here"
        return 0
    fi
    if [[ "$cmdline" == *" kvm_intel.tdx=1 "* ]]; then
        check_pass "GRUB: kvm_intel.tdx=1"
    else
        check_warn "GRUB: kvm_intel.tdx=1 - MISSING. Add to GRUB_CMDLINE_LINUX (NVIDIA DU-12302-001 v7.1 p.11-12)"
    fi

    local hib module
    module=$(tdx_module_line <<<"$KERNEL_LOG")
    if [[ "$cmdline" == *" nohibernate "* ]]; then
        check_pass "GRUB: nohibernate (the kernel brings TDX up only while hibernation is impossible)"
    else
        hib=$(kconfig_value CONFIG_HIBERNATION "$kconfig")
        if [[ "$hib" == "y" && -n "$module" ]]; then
            check_info "GRUB: nohibernate not on the command line; the kernel has CONFIG_HIBERNATION=y, yet the TDX module initialized ('${module}')"
        elif [[ "$hib" == "y" ]]; then
            check_warn "GRUB: nohibernate - MISSING. The kernel has CONFIG_HIBERNATION=y and refuses to bring TDX up while hibernation is possible ('virt/tdx: initialization failed: Hibernation support is enabled'). Add nohibernate to GRUB_CMDLINE_LINUX (NVIDIA DU-12302-001 v7.1 p.11-12)"
        elif [[ -z "$hib" && ! -r "$kconfig" ]]; then
            check_info "GRUB: nohibernate not on the command line; the kernel config is unreadable, so whether hibernation can block TDX is not known"
        else
            check_info "GRUB: nohibernate not needed (CONFIG_HIBERNATION is not y)"
        fi
    fi

    local units logline default_on evidence=""
    if [[ "$cmdline" == *" intel_iommu=off "* ]]; then
        check_fail "GRUB: intel_iommu=off - the Intel IOMMU (VT-d) is off, and passing GPUs through to a TD (vfio-pci) needs it. Remove it from /etc/default/grub, run update-grub, reboot"
    elif [[ "$cmdline" == *" intel_iommu=on "* ]]; then
        check_pass "GRUB: intel_iommu=on"
    else
        units=$(intel_iommu_sysfs)
        logline=$(intel_iommu_log_line <<<"$KERNEL_LOG")
        default_on=$(kconfig_value CONFIG_INTEL_IOMMU_DEFAULT_ON "$kconfig")
        [[ -n "$units" ]] && evidence="units ${units}"
        [[ -n "$logline" ]] && evidence+="${evidence:+; }'${logline}'"
        if [[ -n "$evidence" ]]; then
            check_pass "Intel IOMMU (VT-d) enabled by the kernel without intel_iommu=on (${evidence})${default_on:+; CONFIG_INTEL_IOMMU_DEFAULT_ON=${default_on}}"
        else
            check_warn "Intel IOMMU (VT-d) not seen enabled: no /sys/class/iommu/dmar* unit, no 'DMAR: Intel(R) Virtualization Technology for Directed I/O' line. Enable VT-d in the BIOS, and add intel_iommu=on unless the kernel enables it by default (CONFIG_INTEL_IOMMU_DEFAULT_ON=${default_on:-unset})"
        fi
    fi
    if [[ "$cmdline" == *" iommu=pt "* ]]; then
        check_info "GRUB: iommu=pt present - neither TDX nor NVIDIA DU-12302-001 v7.1 asks for it, and this audit does not recommend it"
    fi
}

# audit_amd_cmdline CMDLINE - the SEV host's kernel parameters.
#
# A working SEV-SNP host boots with
# `mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1` and without `iommu=pt`.
#
# `iommu=pt` is worse than not required: it turns SEV-SNP off. SNP needs the
# IOMMU enabled and not in passthrough mode, and with `iommu=pt` the kernel
# prints "AMD-Vi: SNP: IOMMU disabled or configured in passthrough mode, SNP
# cannot be supported." (the OVHcloud SEV/SNP configuration guide, 2025,
# Ubuntu 24.04 - public sources OVHcloud KB0044018 and AMD 58207 - whose own
# example command line carries `iommu=pt` and has to remove it). So it is a
# FAIL. `mem_encrypt=on` enables SME, the host's own memory encryption.
# SEV-SNP guests run without it, but SME is required on an oCCAM host by
# design: absent, it is a FAIL. A function of its argument, so the self-test
# can pass a command line read on a host.
audit_amd_cmdline() {
    local cmdline="$1" p
    for p in kvm_amd.sev=1 kvm_amd.sev_es=1; do
        if echo "$cmdline" | grep -qw -- "$p"; then
            check_pass "GRUB: ${p}"
        else
            check_warn "GRUB: ${p} - not on the command line. An SEV-SNP host boots with it (host-snp.sh grub sets it)"
        fi
    done
    if echo "$cmdline" | grep -qw -- "iommu=pt"; then
        check_fail "GRUB: iommu=pt present - IOMMU passthrough turns SEV-SNP off (the kernel prints 'AMD-Vi: SNP: IOMMU disabled or configured in passthrough mode, SNP cannot be supported.'). Remove it from /etc/default/grub, run update-grub, reboot"
    else
        check_pass "GRUB: no iommu=pt (SEV-SNP needs the IOMMU out of passthrough mode)"
    fi
    if echo "$cmdline" | grep -qw -- "mem_encrypt=on"; then
        check_pass "GRUB: mem_encrypt=on (SME, the host's own memory encryption)"
    else
        check_fail "GRUB: mem_encrypt=on - not on the command line. oCCAM requires SME on the host (by design). ${SME_FIX_MSG}"
    fi
}

#################################################################
# 3. Intel TDX Audit
#################################################################

# TDX_ROLE - "guest" (a TD), "host" (kvm_intel.tdx=Y), or empty. Set by
# audit_tdx_role, read by the summary.
TDX_ROLE=""

# audit_tdx_role - which TDX role this machine plays, each judged by its own
# checks. A TD: /dev/tdx_guest (or /dev/tdx-guest), through
# which the agent asks for a quote; kvm_intel is the host's and not looked
# at. A host: kvm_intel.tdx=Y, the TDX module brought up by the kernel
# ("virt/tdx: module initialized"), TME enabled by the BIOS; the absence of
# /dev/tdx_guest is correct there and is said, never failed - the same rule
# as section 4's /dev/sev against /dev/sev-guest. Reads KERNEL_LOG and the
# readers tdx_guest_device and tdx_kvm_param, which the self-test
# redefines.
audit_tdx_role() {
    local guest param module failure tme
    guest=$(tdx_guest_device)
    if [[ -n "$guest" ]]; then
        TDX_ROLE="guest"
        TEE_CAPABLE="TDX"
        check_pass "${guest} present - this machine is a TD (a TDX guest)"
        check_info "kvm_intel.tdx and the TDX module are the host's: not checked in a TD"
        return 0
    fi

    param=$(tdx_kvm_param)
    case "$param" in
        Y)
            TDX_ROLE="host"
            TEE_CAPABLE="TDX"
            check_pass "KVM Intel TDX: enabled (kvm_intel.tdx=Y) - this machine is a TDX host"
            check_info "/dev/tdx_guest is absent, which is correct for a host: it exists inside a TD" ;;
        absent)
            check_fail "KVM Intel TDX parameter not found (/sys/module/kvm_intel/parameters/tdx) - kvm_intel loaded, and a kernel with KVM TDX host support?"
            # Loaded as a module or built in: /sys/module/<name> exists either way
            if [[ -d /sys/module/kvm_intel ]]; then
                check_info "kvm_intel module is loaded"
            else
                check_warn "kvm_intel module NOT loaded. Run: modprobe kvm_intel"
            fi ;;
        *)
            check_fail "KVM Intel TDX: disabled (kvm_intel.tdx=${param}) - TDX in the BIOS, kvm_intel.tdx=1 and nohibernate on the command line, then the kernel log's virt/tdx lines" ;;
    esac

    failure=$(tdx_init_failure_line <<<"$KERNEL_LOG")
    module=$(tdx_module_line <<<"$KERNEL_LOG")
    tme=$(tme_enabled_line <<<"$KERNEL_LOG")
    if [[ -n "$failure" ]]; then
        check_fail "The kernel refused to bring TDX up: '${failure}'"
    fi
    if [[ -n "$module" ]]; then
        check_pass "TDX module initialized by the kernel ('${module}')"
    elif [[ -z "$KERNEL_LOG" ]]; then
        check_warn "Kernel log unavailable - cannot tell whether the kernel initialized the TDX module"
    elif [[ "$param" == "Y" ]]; then
        check_warn "No 'virt/tdx: module initialized' line in the kernel log since boot, though kvm_intel.tdx=Y"
    fi
    if [[ -n "$tme" ]]; then
        check_pass "TME enabled by the BIOS ('${tme}')"
    elif [[ -n "$KERNEL_LOG" ]]; then
        check_warn "No 'x86/tme: enabled by BIOS' line in the kernel log since boot: TDX needs TME and TME-MT (multi-key) enabled in the BIOS"
    fi
    [[ "$TDX_ROLE" != "host" ]] || audit_tdx_quote_path
}

# audit_tdx_quote_path - on a TDX host, what a TD's quote needs beyond TDX
# itself, so that READY means a TD launched here gets a quote: the platform
# registered with Intel (its UEFI registration status complete) and the
# Quote Generation Service running. SGX and its launch control, which the
# TD Quoting Enclave needs, are section 1's CPU flags. Each a FAIL when
# absent. Reads tdx_registration_status and tdx_qgsd_state, which the
# self-test redefines.
audit_tdx_quote_path() {
    local reg qgs
    reg=$(tdx_registration_status)
    case "$reg" in
        complete) check_pass "Intel registration (UEFI SgxRegistrationStatus): complete" ;;
        unjudged) check_fail "Intel registration not judged: no host-tdx.sh beside this file to read SgxRegistrationStatus with. A TD's quote needs the platform registered with Intel" ;;
        *) check_fail "Intel registration (UEFI SgxRegistrationStatus): ${reg}, not complete - no TD on this host gets a quote until it is. With SGX, SGX Auto MP Registration (and, on two or more sockets, SGX Package Info In-Band Access) enabled in the BIOS, ${OCCAM_HOST_CONFIGURE_CMD:-sudo ./host-tee.sh --configure} registers the platform" ;;
    esac
    qgs=$(tdx_qgsd_state)
    if [[ "$qgs" == "active" ]]; then
        check_pass "Quote Generation Service (qgsd): active"
    else
        check_fail "Quote Generation Service (qgsd): ${qgs} - a TD's quote is made by it. ${OCCAM_HOST_CONFIGURE_CMD:-sudo ./host-tee.sh --configure} installs and starts it"
    fi
}

audit_intel_tdx() {
    print_section "Intel TDX" "3a"

    if [[ "$PLATFORM" != "intel" ]]; then
        check_skip "Not an Intel platform - skipping TDX checks"
        return
    fi

    audit_tdx_role

    # dmesg TDX info
    echo ""
    check_info "Kernel log TDX output (since boot):"
    local tdx_dmesg
    tdx_dmesg=$(grep -i tdx <<<"$KERNEL_LOG" || true)
    if [[ -n "$tdx_dmesg" ]]; then
        echo "$tdx_dmesg" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
    else
        check_warn "No TDX messages in the kernel log since boot"
    fi

    # TDX module version
    if [[ -f /sys/firmware/tdx/tdx_module_version ]]; then
        local tdx_mod_ver
        tdx_mod_ver=$(cat /sys/firmware/tdx/tdx_module_version)
        check_info "TDX Module version: ${tdx_mod_ver}"
    fi

    # BIOS requirements summary
    echo ""
    check_info "BIOS requirements for TDX:"
    check_info "  TME .............. Enabled"
    check_info "  TME-MT / MKTME ... Enabled"
    check_info "  TDX .............. Enabled"
    check_info "  SEAM Loader ...... Enabled"
    check_info "  SGX .............. Enabled (the TD Quoting Enclave runs in SGX)"
    check_info "  VT-x ............. Enabled"
    check_info "  VT-d ............. Enabled"
}

#################################################################
# 4. AMD SEV-SNP Audit
#################################################################

audit_amd_sev() {
    print_section "AMD SEV / SEV-ES / SEV-SNP" "4"

    if [[ "$PLATFORM" != "amd" ]]; then
        check_skip "Not an AMD platform - skipping SEV checks"
        return
    fi

    # KVM AMD module. /sys/module/kvm_amd exists whether kvm_amd is a
    # loaded module or built in. This asked `lsmod | grep -q kvm_amd` and
    # would print "[FAIL] kvm_amd module NOT loaded" on a built-in kvm_amd,
    # above three PASS lines read from /sys/module/kvm_amd/parameters/ - a
    # module that is not loaded has no parameters to read. (Under
    # `set -o pipefail`, `lsmod | grep -q` also fails whenever grep exits
    # before lsmod has written everything; which of the two happened there
    # was not established.)
    if [[ -d /sys/module/kvm_amd ]]; then
        check_pass "kvm_amd loaded (/sys/module/kvm_amd present)"
    else
        check_fail "kvm_amd module NOT loaded. Run: modprobe kvm_amd"
    fi

    # SEV
    local sev_param="/sys/module/kvm_amd/parameters/sev"
    if [[ -f "$sev_param" ]]; then
        local sev_val
        sev_val=$(cat "$sev_param")
        if [[ "$sev_val" == "Y" ]]; then
            check_pass "SEV: enabled"
        else
            check_fail "SEV: disabled"
        fi
    else
        check_fail "SEV parameter not found"
    fi

    # SEV-ES
    local sev_es_param="/sys/module/kvm_amd/parameters/sev_es"
    if [[ -f "$sev_es_param" ]]; then
        local sev_es_val
        sev_es_val=$(cat "$sev_es_param")
        if [[ "$sev_es_val" == "Y" ]]; then
            check_pass "SEV-ES: enabled"
        else
            check_fail "SEV-ES: disabled - check BIOS or GRUB params"
        fi
    else
        check_fail "SEV-ES parameter not found"
    fi

    # SEV-SNP
    local sev_snp_param="/sys/module/kvm_amd/parameters/sev_snp"
    if [[ -f "$sev_snp_param" ]]; then
        local sev_snp_val
        sev_snp_val=$(cat "$sev_snp_param")
        if [[ "$sev_snp_val" == "Y" ]]; then
            check_pass "SEV-SNP: enabled"
            TEE_CAPABLE="SEV_SNP"
        else
            check_fail "SEV-SNP: disabled - BIOS firmware update likely required"
        fi
    else
        check_fail "SEV-SNP parameter not found - BIOS may not support SNP"
    fi

    # /dev/sev-guest and /dev/sev are DIFFERENT devices for different roles.
    #
    #   /dev/sev        the HOST device, created by the ccp driver on any EPYC
    #                   with a PSP. This is what a hypervisor uses.
    #   /dev/sev-guest  the GUEST device, created by the sev-guest module
    #                   INSIDE a confidential VM. It is what the agent reads a
    #                   report through.
    #
    # Failing on the guest device's absence would be wrong on a script whose
    # subject is whether a machine can HOST confidential VMs: it would print
    # `[FAIL] /dev/sev-guest - NOT FOUND` under `[PASS] SEV-SNP: enabled`, on a
    # machine the same run declares `oCCAM READY - TEE type: SEV_SNP`. A
    # failing check beside a ready verdict teaches an operator to ignore the
    # checks.
    #
    # The same conflation, thirty lines from the kernel-version one corrected
    # the same day. It is easy to make: the agent probes `/dev/sev-guest` and
    # this script was written beside it. The agent runs in the guest.
    #
    # `/dev/sev` was itself the subject of an earlier bug: it was probed as a
    # guest device until 2026-09, so every EPYC HOST detected itself as an
    # SEV-SNP guest.
    if [[ -e /dev/sev-guest ]]; then
        check_pass "/dev/sev-guest present - this machine is itself a confidential guest"
    elif [[ -e /dev/sev ]]; then
        check_pass "/dev/sev present - the host device. /dev/sev-guest is absent, which is correct for a host: it exists inside the VM"
    else
        check_fail "neither /dev/sev nor /dev/sev-guest - the ccp driver did not bind, so this machine can neither host nor be a confidential guest"
    fi

    # ASIDs, from the kernel log since boot (see the parsers at the top)
    echo ""
    check_info "ASID allocation (kernel log since boot):"
    local asid_info
    asid_info=$(grep -E "kvm_amd: SEV" <<<"$KERNEL_LOG" || true)
    if [[ -n "$asid_info" ]]; then
        echo "$asid_info" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done

        # Zero ES ASIDs: SEV-SNP needs SEV-ES, which has 0 ASIDs until the
        # BIOS allocates some (the SEV-ES ASID Space Limit)
        if [[ "$(asid_count SEV-ES <<<"$KERNEL_LOG")" == "0" ]]; then
            check_warn "SEV-ES has 0 ASIDs - BIOS is not allocating ES ASIDs"
        fi

        # The SEV-SNP ASID count bounds how many SNP guests run at once: a
        # host with 4, the BIOS split's SEV-ES/SNP range, running exactly 4
        # guests is a working host, not a failure.
        local snp_asids needed
        snp_asids=$(asid_count SEV-SNP <<<"$KERNEL_LOG")
        if [[ "$AUDIT_MODE" == customer ]]; then
            case "$(snp_asid_verdict "$snp_asids" 1)" in
                enough)  check_pass "SEV-SNP ASIDs: ${snp_asids} - up to ${snp_asids} SEV-SNP guests can run at once (one ASID each)" ;;
                none)    check_warn "SEV-SNP ASIDs: 0 - no SNP guest can launch. Check SEV-ES and SEV-SNP in the BIOS" ;;
                *)       check_info "SEV-SNP ASIDs: no 'kvm_amd: SEV-SNP' line in the kernel log" ;;
            esac
        else
        needed=$(snp_guests_needed "${SCRIPT_DIR}/../snp/decision-plane-guest.sh")
        case "$(snp_asid_verdict "$snp_asids" "$needed")" in
            enough)  check_pass "SEV-SNP ASIDs: ${snp_asids} - enough for the deployment's ${needed} concurrent guests (lab guest, $((needed - 2)) decision-plane (DP_MAX_GUESTS), disk-bound node)" ;;
            short)   check_warn "SEV-SNP ASIDs: ${snp_asids} - fewer than the deployment's ${needed} concurrent guests (lab guest, $((needed - 2)) decision-plane, disk-bound node). Raise the SEV-ES/SNP ASID split in the BIOS, or lower DP_MAX_GUESTS" ;;
            none)    check_warn "SEV-SNP ASIDs: 0 - no SNP guest can launch. Check SEV-ES and SEV-SNP in the BIOS" ;;
            *)       check_info "SEV-SNP ASIDs: no 'kvm_amd: SEV-SNP' line in the kernel log" ;;
        esac
        fi
    else
        check_warn "No SEV ASID info in the kernel log since boot"
    fi

    # SEV firmware version: /sys/firmware/sev/ when the kernel has it, else
    # the ccp driver's "SEV API:x.y build:n" line
    echo ""
    check_info "SEV firmware:"
    local sev_api snp_api
    sev_api=$(firmware_api SEV <<<"$KERNEL_LOG")
    snp_api=$(firmware_api SEV-SNP <<<"$KERNEL_LOG")

    if [[ -f /sys/firmware/sev/api_major ]]; then
        local api_maj api_min api_build
        api_maj=$(cat /sys/firmware/sev/api_major)
        api_min=$(cat /sys/firmware/sev/api_minor)
        api_build=$(cat /sys/firmware/sev/build)
        check_info "SEV firmware: API ${api_maj}.${api_min} build ${api_build}"
    elif [[ -n "$sev_api" ]]; then
        check_info "SEV firmware: API ${sev_api} (the ccp driver's line in the kernel log; /sys/firmware/sev/ is absent)"
    else
        check_warn "SEV firmware version unavailable - no /sys/firmware/sev/ and no 'SEV API' line in the kernel log since boot"
    fi
    if [[ -n "$snp_api" ]]; then
        check_info "SEV-SNP firmware: API ${snp_api}"
    fi

    # SNP RMP table
    local rmp_info
    rmp_info=$(grep -i rmp <<<"$KERNEL_LOG" || true)
    if [[ -n "$rmp_info" ]]; then
        check_info "RMP table:"
        echo "$rmp_info" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
    fi

    # IOMMU SNP feature, and the kernel's refusal of SNP when the IOMMU is
    # off or in passthrough mode (see iommu_passthrough_line)
    local iommu_snp iommu_pt
    iommu_snp=$(iommu_snp_line <<<"$KERNEL_LOG")
    iommu_pt=$(iommu_passthrough_line <<<"$KERNEL_LOG")
    if [[ -n "$iommu_pt" ]]; then
        check_fail "The kernel refused SEV-SNP: '${iommu_pt}'. Enable the IOMMU in the BIOS and remove iommu=pt from /etc/default/grub, run update-grub, reboot"
    elif [[ -z "$KERNEL_LOG" ]]; then
        check_warn "Kernel log unavailable - cannot tell whether the kernel refused SEV-SNP for the IOMMU (passthrough mode)"
    fi
    if [[ -n "$iommu_snp" ]]; then
        check_pass "IOMMU SNP feature detected (${iommu_snp})"
    else
        check_warn "IOMMU SNP feature not detected in the kernel log since boot"
    fi

    # BIOS requirements
    echo ""
    # The list is the expected BIOS settings, with the item names of the AMI
    # Aptio setup as the OVHcloud SEV/SNP configuration guide gives them
    # (2025; public sources OVHcloud KB0044018, AMD 58207). An ASID Space
    # Limit of 1007 gives 1006 SNP ASIDs.
    check_info "BIOS settings expected for SEV-SNP (AMI Aptio names):"
    check_info "  SVM ............................ Enabled"
    check_info "  SMEE ........................... Enable (SME is required on an oCCAM host)"
    check_info "  SEV Control .................... Enable"
    check_info "  SEV-ES ASID Space Limit ........ > 1 (Chipset > CPU Common Options). ASIDs below it are SEV-ES/SNP;"
    check_info "                                   5 gives 4, 1007 gives 1006, 1 disables SEV-ES and SNP"
    check_info "  SEV-SNP Support ................ Enable"
    check_info "  SNP Memory (RMP Table) Coverage  Enabled (Auto means disabled)"
    check_info "  IOMMU .......................... Enabled"
    check_info "  NX Mode ........................ Enabled"
    echo ""
    check_info "Kernel parameters an oCCAM host needs:"
    check_info "  mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1 - and never iommu=pt, which turns SEV-SNP off"
}

#################################################################
# 4b. Firmware posture against the security bulletins (AMD)
#################################################################

# AMD publishes no TCB status: a bulletin says, per processor generation, the
# TCB level (and the Platform Initialization package, PI) that fixes it.
# oCCAM keeps those values in its bulletin baseline, the file a guest's
# attestation result is judged with (cpu_claims.tcb_posture); this section
# judges the host's own platform TCB with the same function, the SDK's
# tcb_posture module run as a file, and the same baseline (the one the SDK
# ships). Read-only.
#
# The platform TCB is read through virtee's snphost (`snphost show tcb`,
# the SNP_PLATFORM_STATUS command through /dev/sev) when it is installed,
# nothing installed by the audit. Its "Platform TCB" is the level the
# firmware runs now (current); "Reported TCB" the level guests' reports are
# signed for. The platform status carries no committed level: a guest's
# result carries it.

# amd_generation FAMILY MODEL - the generation oCCAM's baseline names, from
# the decimal family and model of /proc/cpuinfo, the verifier's table
# (Milan 0x19 0x00-0x0F; Genoa, Bergamo, Siena 0x19 0x10-0x1F and 0xA0-0xAF;
# Turin 0x1A 0x00-0x1F). Nothing for any other processor.
amd_generation() {
    local fam="${1:-}" mod="${2:-}"
    [[ "$fam" =~ ^[0-9]+$ && "$mod" =~ ^[0-9]+$ ]] || return 0
    if (( fam == 25 )); then
        if (( mod <= 15 )); then echo Milan
        elif (( (mod >= 16 && mod <= 31) || (mod >= 160 && mod <= 175) )); then echo Genoa
        fi
    elif (( fam == 26 && mod <= 31 )); then
        echo Turin
    fi
    return 0
}

# snphost_tcb_text - `snphost show tcb`, or nothing when snphost is not
# installed (OCCAM_SNPHOST names another command). A reader of its own so
# that the self-test feeds the parser composed output.
snphost_tcb_text() {
    local cmd="${OCCAM_SNPHOST:-snphost}"
    command -v "$cmd" >/dev/null 2>&1 || return 0
    "$cmd" show tcb 2>&1
    return 0
}

# snphost_tcb_level SECTION - one TCB level of `snphost show tcb` (standard
# input) as fmc=..,bl=..,tee=..,snp=..,ucode=.. (fmc when it is a number),
# SECTION "Platform" or "Reported". Nothing unless bl, tee, snp and ucode are
# all read. The section starts at a line naming "<SECTION> TCB" and ends at
# the next line naming another "... TCB:"; a value is decimal or 0x hex.
# The format is virtee's sev crate's TcbVersion display, composed from its
# source, not captured from a host: check it against a real run.
snphost_tcb_level() {
    local want="$1"
    awk -v want="$want" '
        function hex(v,  i, n) { n = 0; v = tolower(substr(v, 3)); for (i = 1; i <= length(v); i++) n = n * 16 + index("0123456789abcdef", substr(v, i, 1)) - 1; return n }
        function num(v) { if (v ~ /^0[xX][0-9a-fA-F]+$/) return hex(v); if (v ~ /^[0-9]+$/) return v + 0; return -1 }
        /[A-Za-z]+ TCB/ {
            on = (index(tolower($0), tolower(want) " tcb") > 0)
            if (!on) next
        }
        on {
            line = $0
            sub(/^[ \t]+/, "", line)
            split(line, kv, ":")
            key = tolower(kv[1]); gsub(/[ \t]/, "", key)
            val = kv[2]; gsub(/[ \t]/, "", val)
            if (key == "microcode") ucode = num(val)
            else if (key == "snp") snp = num(val)
            else if (key == "tee") tee = num(val)
            else if (key == "bootloader") bl = num(val)
            else if (key == "fmc") fmc = num(val)
        }
        END {
            if (bl == "" || tee == "" || snp == "" || ucode == "") exit
            if (bl < 0 || tee < 0 || snp < 0 || ucode < 0) exit
            out = ""
            if (fmc != "" && fmc >= 0) out = "fmc=" fmc ","
            print out "bl=" bl ",tee=" tee ",snp=" snp ",ucode=" ucode
        }'
}

# bios_version_text - the BIOS version dmidecode reads, or nothing.
bios_version_text() {
    command -v dmidecode >/dev/null 2>&1 || return 0
    dmidecode -s bios-version 2>/dev/null | head -1
    return 0
}

# tcb_posture_runner - "<python>|<tcb_posture.py>" of the SDK, or nothing.
# occam-host sets OCCAM_TCB_PYTHON and OCCAM_TCB_POSTURE_PY to its own
# interpreter and module; in the source repository the module beside this
# deployment directory; else the SDK an interpreter imports.
tcb_posture_runner() {
    local py="${OCCAM_TCB_PYTHON:-}" mod="${OCCAM_TCB_POSTURE_PY:-}"
    [[ -n "$py" ]] || py=$(command -v python3 2>/dev/null || true)
    [[ -n "$py" ]] && command -v "$py" >/dev/null 2>&1 || return 0
    if [[ -z "$mod" ]]; then
        local beside="${AUDIT_HOME}/../clients/occam-sdk-python/occam/tcb_posture.py"
        if [[ "$AUDIT_MODE" == operator && -f "$beside" ]]; then
            mod="$beside"
        else
            mod=$("$py" -c 'import occam.tcb_posture as m; print(m.__file__)' 2>/dev/null || true)
        fi
    fi
    [[ -n "$mod" && -f "$mod" ]] || return 0
    printf '%s|%s\n' "$py" "$mod"
}

# What to do about a bulletin the platform is behind, said to whoever reads
# the report.
tcb_posture_remedy() {
    if [[ "$AUDIT_MODE" == operator ]]; then
        echo "after the update relaunch every guest (their launch level moves), and raise the region's minSnpTcb only once every guest's committed and launch levels meet it"
    else
        echo "ask the server's vendor for a BIOS carrying it; the reboot stops every guest on this host, relaunch them after it so that their launch level moves"
    fi
}

audit_amd_tcb_posture() {
    print_section "Firmware posture (security bulletins)" "4b"

    local gen
    gen=$(amd_generation "$CPU_FAMILY" "$CPU_MODEL_NUM")
    if [[ -z "$gen" ]]; then
        check_info "TCB posture: not judged - family ${CPU_FAMILY:-?} model ${CPU_MODEL_NUM:-?} is no generation oCCAM's bulletin baseline names (Milan, Genoa, Turin)"
        return 0
    fi
    check_info "Processor generation: ${gen}"

    local text platform="" reported=""
    text=$(snphost_tcb_text)
    if [[ -z "$text" ]]; then
        check_info "Platform TCB: not read - snphost is not installed (it reads the SEV-SNP platform status through /dev/sev: https://github.com/virtee/snphost). A guest's attestation result carries its TCB levels (cpu_claims.snp_tcb) and its posture (cpu_claims.tcb_posture)"
    else
        platform=$(snphost_tcb_level Platform <<<"$text")
        reported=$(snphost_tcb_level Reported <<<"$text")
        if [[ -z "$platform" ]]; then
            check_warn "Platform TCB: snphost answered and no platform TCB could be read from it: '$(head -1 <<<"$text")'"
        else
            check_info "Platform TCB (snphost, the level the firmware runs now): ${platform}"
            [[ -n "$reported" ]] && check_info "Reported TCB (the level guests' reports are signed for): ${reported}"
        fi
    fi
    local bios
    bios=$(bios_version_text)
    check_info "BIOS: ${bios:-not read (no dmidecode)} - AMD names a fix by its Platform Initialization package (PI); the board vendor's BIOS notes say which PI a BIOS carries"

    local runner py mod
    runner=$(tcb_posture_runner)
    if [[ -z "$runner" ]]; then
        check_info "TCB posture: not judged - no Python with the oCCAM SDK's tcb_posture module (pip install occam-sdk, then occam-host audit)"
        return 0
    fi
    py="${runner%%|*}"
    mod="${runner#*|}"
    local report
    if [[ -n "$platform" ]]; then
        report=$("$py" "$mod" host-report --generation "$gen" --tcb "$platform" 2>&1)
    else
        report=$("$py" "$mod" host-report --generation "$gen" 2>&1)
    fi
    report="${report//$'\r'/}"   # a Windows interpreter's line ends
    if ! grep -q '^baseline|' <<<"$report"; then
        check_warn "TCB posture: the SDK's tcb_posture module failed: $(tail -1 <<<"$report")"
        return 0
    fi
    local kind a b c d e f g revision=""
    while IFS='|' read -r kind a b c d e f g; do
        case "$kind" in
            baseline)
                revision="$a"
                check_info "oCCAM's bulletin baseline: revision ${a}, issued ${c} (sha256 ${b})" ;;
            advisory)
                # a id, b status, c missing, d firmware (PI), e SEV firmware, f source, g CVEs
                local fw="" sev="" cves=""
                [[ "$d" != "-" ]] && fw="$d"
                [[ "$e" != "-" ]] && sev="$e"
                [[ "$g" != "-" ]] && cves=" (${g})"
                case "$b" in
                    met)
                        check_pass "TCB posture ${a}: met - the platform TCB meets the bulletin${cves}" ;;
                    behind)
                        check_warn "TCB posture ${a}: behind (${c}) - install ${fw:-the firmware the bulletin names} or later${sev:+ (SEV firmware ${sev})}, ${f}${cves}; $(tcb_posture_remedy)" ;;
                    not_affected)
                        check_pass "TCB posture ${a}: not affected - the bulletin leaves ${gen} out of the products it names, which AMD believes not affected${cves}" ;;
                    no_value)
                        check_info "TCB posture ${a}: no_value - the bulletin gives no TCB value for ${gen}${sev:+; its CVE record names SEV firmware ${sev}}, ${f}${cves}" ;;
                    unread)
                        check_info "TCB posture ${a}: unread - ${gen} needs ${c}${fw:+ (${fw} or later)}${sev:+, SEV firmware ${sev}}; the platform TCB was not read, ${f}${cves}" ;;
                esac ;;
            verdict)
                check_info "TCB posture verdict: ${a} (baseline revision ${revision:-?}; the committed level a guest's result carries is judged by the service)" ;;
        esac
    done <<<"$report"
    return 0
}

#################################################################
# 5. GPU Detection & CC Audit
#################################################################

# For a host prepared the way NVIDIA's Confidential Computing Deployment
# Guide prepares one (DU-12302-001 v7.1): see the GPU host parsers above.
# Every line this section prints on a host with an NVIDIA GPU is documented
# (the guide's page, or a gpu-admin-tools file and line). On a host without
# one its output is held byte for byte by the self-test: every NVIDIA check
# sits under "at least one NVIDIA GPU function".

# The readers of the host, one each, so that the self-test can redefine
# them; the parsers above decide.
gpu_proc_modules_text() { [[ -r /proc/modules ]] && cat /proc/modules; return 0; }
gpu_modprobe_conf_text() { cat /etc/modprobe.d/*.conf 2>/dev/null; return 0; }
gpu_modules_load_text() { cat /etc/modules-load.d/*.conf 2>/dev/null; return 0; }
gpu_fm_cfg_text() { cat /usr/share/nvidia/nvswitch/fabricmanager.cfg 2>/dev/null; return 0; }
gpu_fm_active() { systemctl is-active nvidia-fabricmanager 2>/dev/null; return 0; }
gpu_fm_version() { dpkg-query -W -f='${Version}' nvidia-fabricmanager 2>/dev/null; return 0; }
gpu_sb_state_text() { mokutil --sb-state 2>&1; return 0; }
gpu_lspci_vvv_text() { lspci -vvv 2>/dev/null; return 0; }
gpu_host_env_file() { echo "${OCCAM_AUDIT_GPU_HOST_ENV:-${AUDIT_HOME}/gpu-host.env}"; }
# Where the keys of gpu-host.env are described, for the reader of the report.
gpu_host_env_hint() {
    if [[ "$AUDIT_MODE" == operator ]]; then
        echo "template deployment/config/gpu-host.env.example"
    else
        echo "one KEY=value per line, keys ${GPU_HOST_ENV_KEYS[*]}"
    fi
}
# gpu_confidential_guest_device - the guest device of a confidential VM when
# this machine is one (section 4's /dev/sev-guest, the summary's
# /dev/tdx_guest, the older /dev/tdx-guest), nothing on a host. The
# directory is OCCAM_AUDIT_DEV_ROOT (default /dev), so that
# tools/test-audit-platform.sh runs this reader itself on a directory of its
# own: a GPU cVM's verdict rests on it.
gpu_confidential_guest_device() {
    local root="${OCCAM_AUDIT_DEV_ROOT:-/dev}" d
    for d in sev-guest tdx_guest tdx-guest; do
        [[ -e "${root}/${d}" ]] && { echo "${root}/${d}"; return 0; }
    done
    return 0
}
# gpu_admin_query_text TOOL - gpu-admin-tools' CC mode query, through VFIO
# (its README, "MMIO through vfio-pci"). Run only with --gpu-cc-query.
gpu_admin_query_text() {
    python3 "$1" --mmio-access-type vfio --devices gpus --query-cc-mode 2>&1
    return 0
}

# --gpu-cc-query (main) sets this to yes.
GPU_CC_QUERY="no"
# not-read, on, off, devtools, mixed, unread or guest, for the summary.
GPU_CC_STATE=""

audit_gpu() {
    print_section "GPU Confidential Computing" "5"

    GPU_VENDOR="none"
    GPU_CC_CAPABLE="no"

    local inventory gpus
    inventory=$(gpu_inventory_lines)
    gpus=$(nvidia_gpu_functions <<<"$inventory")

    if [[ -n "$gpus" ]]; then
        GPU_VENDOR="nvidia"
        # This script also audits a machine that is itself a confidential
        # guest (section 4: /dev/sev-guest). In a GPU cVM the NVIDIA driver
        # is required, the GPUs are bound to nvidia and Fabric Manager runs
        # on the host: the host checks below would FAIL three times and turn
        # the verdict to NOT READY. They apply to the host.
        local guest
        guest=$(gpu_confidential_guest_device)
        if [[ -n "$guest" ]]; then
            audit_nvidia_gpu_guest "$gpus" "$guest"
        else
            audit_nvidia_gpu_host "$inventory" "$gpus"
        fi

    # AMD GPU detection
    elif command -v rocm-smi &>/dev/null; then
        GPU_VENDOR="amd"
        check_pass "AMD GPU detected (via rocm-smi)"
        rocm-smi --showproductname 2>/dev/null | head -5 | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
        check_info "AMD MI300X: no native CC mode - isolation via SEV-SNP VM"

    elif lspci 2>/dev/null | grep -qi "AMD.*MI3\|AMD.*Instinct"; then
        GPU_VENDOR="amd"
        check_warn "AMD GPU detected via lspci but rocm-smi not available"
        check_info "Install ROCm: apt install rocm-dkms"

    else
        check_info "No GPU detected"
    fi
}

# audit_nvidia_gpu_guest GPUS DEVICE - a confidential guest with NVIDIA GPU
# functions: listed, and nothing judged. Whether the guest's GPUs are in CC
# mode and attested is the composite result's to say, not this audit's.
audit_nvidia_gpu_guest() {
    local gpus="$1" guest="$2"
    local bdf dev drv listing="" count=0 lsep=$' \t\n'
    while IFS="$lsep" read -r bdf dev drv _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" ]] || continue
        count=$((count + 1))
        listing+=" ${bdf} (10de:${dev})"
    done <<<"$gpus"
    GPU_CC_STATE="guest"
    check_info "${count} NVIDIA GPU function(s) in this confidential guest:${listing}"
    check_info "Confidential guest (${guest}): the GPU host checks (no NVIDIA driver, vfio-pci, Fabric Manager, the CC mode) apply to the host that passes these GPUs through, not here"
    if [[ "$GPU_CC_QUERY" == "yes" ]]; then
        check_info "--gpu-cc-query not run in a confidential guest: run it on the host"
    fi
    return 0
}

# GPU_HOST_DECLARED - yes when deployment/gpu-host.env exists: the host
# declares itself a confidential GPU host. Set
# by audit_nvidia_gpu_host.
GPU_HOST_DECLARED="no"

# gpu_host_fail MESSAGE - a host check that failed: a FAIL on a declared
# confidential GPU host, a WARN on a host that carries an NVIDIA GPU without
# declaring itself one (a CPU TEE host with a GPU outside CC), whose verdict
# a GPU it does not use for confidential computing must not turn.
gpu_host_fail() {
    if [[ "$GPU_HOST_DECLARED" == "yes" ]]; then
        check_fail "$1"
    else
        check_warn "$1"
    fi
}

# audit_nvidia_gpu_host INVENTORY GPUS - the checks of a host with at least
# one NVIDIA GPU function, in the guide's order.
audit_nvidia_gpu_host() {
    local inventory="$1" gpus="$2"
    local -a bdfs=() devs=()
    local bdf dev drv listing="" count lsep=$' \t\n'

    while IFS="$lsep" read -r bdf dev drv _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" ]] || continue
        bdfs+=("$bdf")
        listing+=" ${bdf} (10de:${dev})"
        devs+=("${dev,,}")
    done <<<"$gpus"
    count=${#bdfs[@]}
    check_pass "${count} NVIDIA GPU function(s):${listing}"

    local switches nswitch=0 sw_listing=""
    switches=$(nvidia_nvswitch_functions <<<"$inventory")
    while IFS="$lsep" read -r bdf dev drv _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" ]] || continue
        nswitch=$((nswitch + 1))
        sw_listing+=" ${bdf} (10de:${dev})"
    done <<<"$switches"
    check_info "NVSwitch function(s): ${nswitch}${sw_listing}"
    check_info "Every GPU line below is documented (NVIDIA DU-12302-001 v7.1, gpu-admin-tools), not measured on a GPU host"

    # The pins of deployment/gpu-host.env, parsed, never sourced.
    local env_file env_text="" have_env=no
    env_file=$(gpu_host_env_file)
    if [[ -r "$env_file" ]]; then
        env_text=$(<"$env_file")
        have_env=yes
    fi
    GPU_HOST_DECLARED="$have_env"
    if [[ "$have_env" == no ]]; then
        check_info "No ${env_file}: this host is not declared a confidential GPU host, so the host checks below WARN instead of FAIL (declare it: $(gpu_host_env_hint))"
    fi
    local want_count want_dev want_vbios want_driver want_fm admin_tool want_cc
    want_count=$(gpu_host_env_value GPU_EXPECTED_COUNT <<<"$env_text")
    want_dev=$(gpu_host_env_value GPU_EXPECTED_DEVICE_ID <<<"$env_text")
    want_vbios=$(gpu_host_env_value GPU_EXPECTED_VBIOS <<<"$env_text")
    want_driver=$(gpu_host_env_value GPU_EXPECTED_DRIVER <<<"$env_text")
    want_fm=$(gpu_host_env_value GPU_FABRIC_MANAGER_VERSION <<<"$env_text")
    admin_tool=$(gpu_host_env_value GPU_ADMIN_TOOL <<<"$env_text")
    want_cc=$(gpu_host_env_value GPU_CC_MODE <<<"$env_text")

    # No NVIDIA driver on the host (p.13-14): the GPUs belong to the cVM.
    local modules_text loaded
    modules_text=$(gpu_proc_modules_text)
    if [[ -z "$modules_text" ]]; then
        gpu_host_fail "Cannot read /proc/modules: whether an NVIDIA driver is loaded on the host is unknown"
    else
        loaded=$(host_nvidia_modules <<<"$modules_text")
        if [[ -n "$loaded" ]]; then
            gpu_host_fail "NVIDIA driver module(s) loaded on the host: ${loaded} - the GPUs are passed to the cVM and never driven by the host (NVIDIA DU-12302-001 v7.1 p.13-14: blacklist them, reboot)"
        else
            check_pass "No NVIDIA driver loaded on the host"
        fi
    fi

    # The blacklist that keeps it so (p.13-14).
    local -a blacklisted=() autoload=()
    local m missing="" x hit
    mapfile -t blacklisted < <(blacklist_modules <<<"$(gpu_modprobe_conf_text)")
    for m in "${GPU_HOST_MODULES[@]}"; do
        hit=no
        for x in "${blacklisted[@]}"; do [[ "$x" == "$m" ]] && hit=yes; done
        [[ "$hit" == yes ]] || missing+=" ${m}"
    done
    if [[ -n "$missing" ]]; then
        check_warn "Not blacklisted in /etc/modprobe.d:${missing} (NVIDIA DU-12302-001 v7.1 p.13-14, blacklist-nvidia.conf)"
    else
        check_pass "NVIDIA driver modules blacklisted in /etc/modprobe.d (${GPU_HOST_MODULES[*]})"
    fi

    # The modules loaded at boot for the passthrough (p.13). Names are
    # compared exactly: the guide's own vfio.conf writes "Vfio_pci".
    local absent="" note=""
    mapfile -t autoload < <(autoload_modules <<<"$(gpu_modules_load_text)")
    for m in "${GPU_AUTOLOAD_MODULES[@]}"; do
        hit=no
        for x in "${autoload[@]}"; do [[ "$x" == "$m" ]] && hit=yes; done
        [[ "$hit" == yes ]] && continue
        absent+=" ${m}"
        for x in "${autoload[@]}"; do
            [[ "${x,,}" == "$m" ]] && note+=" ('${x}' is listed and loads nothing: module names are case-sensitive, write ${m})"
        done
    done
    if [[ -n "$absent" ]]; then
        check_info "Not loaded at boot by /etc/modules-load.d:${absent}${note} (NVIDIA DU-12302-001 v7.1 p.13, vfio.conf)"
    else
        check_info "Loaded at boot by /etc/modules-load.d: ${GPU_AUTOLOAD_MODULES[*]}"
    fi

    # Every GPU function bound to vfio-pci (p.15).
    local vfio
    vfio=$(vfio_binding_verdict <<<"$gpus")
    if [[ "$vfio" == "all-bound" ]]; then
        check_pass "${count} of ${count} GPU function(s) bound to vfio-pci"
    else
        gpu_host_fail "GPU function(s) not bound to vfio-pci: ${vfio#unbound: } (NVIDIA DU-12302-001 v7.1 p.15: echo 10de <device> > /sys/bus/pci/drivers/vfio-pci/new_id)"
    fi

    # Fabric Manager on the host, PARTITION_RAIL_POLICY=symmetric, for
    # multi-GPU Blackwell (p.14).
    local fm fm_active=""
    (( count > 1 )) && fm_active=$(gpu_fm_active)
    fm=$(fabric_manager_verdict "$count" "$fm_active" <<<"$(gpu_fm_cfg_text)")
    case "$fm" in
        not-required) check_info "Fabric Manager not required for ${count} GPU" ;;
        ok) check_pass "Fabric Manager active, PARTITION_RAIL_POLICY=symmetric" ;;
        inactive) gpu_host_fail "Fabric Manager (nvidia-fabricmanager) not active: multi-GPU Blackwell CC requires it on the host (NVIDIA DU-12302-001 v7.1 p.14)" ;;
        policy=missing) gpu_host_fail "No PARTITION_RAIL_POLICY in /usr/share/nvidia/nvswitch/fabricmanager.cfg: CC mode requires symmetric (NVIDIA DU-12302-001 v7.1 p.14)" ;;
        *) gpu_host_fail "Fabric Manager PARTITION_RAIL_POLICY=${fm#policy=}: CC mode requires symmetric (NVIDIA DU-12302-001 v7.1 p.14)" ;;
    esac
    if (( count > 1 )); then
        local fm_ver
        fm_ver=$(gpu_fm_version)
        if [[ -z "$fm_ver" ]]; then
            check_info "Fabric Manager package: not installed"
        elif [[ -n "$want_fm" && "$fm_ver" != "$want_fm" ]]; then
            check_fail "Fabric Manager ${fm_ver}, gpu-host.env pins ${want_fm}"
        else
            check_info "Fabric Manager package: ${fm_ver}"
        fi
    fi

    # Secure Boot on the host (p.17): the CC mode cannot be set from it.
    local sb
    sb=$(secure_boot_state <<<"$(gpu_sb_state_text)")
    # mokutil absent or silent: the EFI variable.
    [[ "$sb" == "unknown" ]] && sb=$(efi_secure_boot_state)
    if [[ "$sb" == "enabled" ]]; then
        check_warn "Secure Boot is enabled: the CC mode cannot be set from this host (NVIDIA DU-12302-001 v7.1 p.17): set it from the guest, or disable Secure Boot for the setting"
    else
        check_info "Secure Boot: ${sb}"
    fi

    # The pins of gpu-host.env.
    if [[ "$have_env" == no ]]; then
        check_info "No ${env_file}: nothing pinned ($(gpu_host_env_hint))"
    else
        local k
        while IFS= read -r k; do
            [[ -n "$k" ]] && check_warn "${env_file}: unknown key '${k}' ignored"
        done <<<"$(gpu_host_env_unknown_keys <<<"$env_text")"
        if [[ -z "$want_count" ]]; then
            check_info "GPU_EXPECTED_COUNT not pinned"
        elif [[ "$want_count" == "$count" ]]; then
            check_pass "GPU count ${count}, as gpu-host.env pins"
        else
            check_fail "GPU count ${count}, gpu-host.env pins ${want_count}"
        fi
        if [[ -z "$want_dev" ]]; then
            check_info "GPU_EXPECTED_DEVICE_ID not pinned"
        else
            local d other=""
            for d in "${devs[@]}"; do
                [[ "$d" == "${want_dev,,}" || " ${other} " == *" ${d} "* ]] || other+="${other:+ }${d}"
            done
            if [[ -z "$other" ]]; then
                check_pass "Every GPU function is 10de:${want_dev,,}, as gpu-host.env pins"
            else
                check_fail "GPU device id(s) ${other} on this host, gpu-host.env pins ${want_dev,,}"
            fi
        fi
        [[ -n "$want_driver" ]] && check_info "Driver pinned for the cVM: ${want_driver}; not readable from a host without a driver; compared against the composite result's claims (x-nvidia-gpu-driver-version)"
        [[ -n "$want_vbios" ]] && check_info "VBIOS pinned for the cVM: ${want_vbios}; not readable from a host without a driver; compared against the composite result's claims (x-nvidia-gpu-vbios-version)"
        if [[ -n "$want_cc" && "$want_cc" != "on" ]]; then
            check_fail "GPU_CC_MODE=${want_cc}: oCCAM attests a GPU in CC mode on only (devtools: attestation fails, NVIDIA RN R595)"
        fi
    fi

    # The CC mode, read only on request (--gpu-cc-query).
    audit_gpu_cc_mode "$admin_tool" "$vfio" "${bdfs[@]}"

    # PCIe ACS: printed, not judged (NVIDIA's guide does not name it).
    local acs
    acs=$(pcie_acs_count <<<"$(gpu_lspci_vvv_text)")
    check_info "PCIe ACS SrcValid+ on ${acs} device(s); not named by NVIDIA DU-12302-001 v7.1"
}

# gpu_cc_bdfs_in MODE - from cc_mode_lines output, " BDF" for each line in
# MODE, or " BDF(mode)" for every line when MODE is empty.
gpu_cc_bdfs_in() {
    local want="$1" IFS=$' \t\n' bdf mode out=""
    while read -r bdf mode _ || [[ -n "${bdf:-}" ]]; do
        [[ -n "$bdf" ]] || continue
        if [[ -z "$want" ]]; then
            out+=" ${bdf}(${mode})"
        elif [[ "$mode" == "$want" ]]; then
            out+=" ${bdf}"
        fi
    done
    echo "$out"
    return 0
}

# audit_gpu_cc_mode TOOL VFIO_VERDICT BDF... - the CC mode of every GPU
# function, read by gpu-admin-tools through VFIO when --gpu-cc-query was
# given. Not by default: the audit is read-only, and gpu-admin-tools reads a
# GPU's registers through VFIO, where "opening or closing a VFIO device can
# reset it" (its README) and a GPU a running cVM holds cannot be opened.
audit_gpu_cc_mode() {
    local tool="$1" vfio="$2"
    shift 2
    if [[ "$GPU_CC_QUERY" != "yes" ]]; then
        GPU_CC_STATE="not-read"
        check_info "CC mode not read: gpu-admin-tools reads it through VFIO, which can reset an idle GPU and fails on one held by a running cVM; run with --gpu-cc-query while no cVM holds the GPUs"
        return 0
    fi
    if [[ -z "$tool" || ! -r "$tool" ]]; then
        GPU_CC_STATE="unread"
        check_fail "CC mode not read: GPU_ADMIN_TOOL in gpu-host.env must name a readable nvidia_gpu_tools.py (NVIDIA/gpu-admin-tools)"
        return 0
    fi
    if [[ "$vfio" != "all-bound" ]]; then
        GPU_CC_STATE="unread"
        check_skip "CC mode not read: gpu-admin-tools binds an unbound GPU to vfio-pci itself, which this audit does not do; bind every GPU first"
        return 0
    fi
    local raw lines verdict line
    raw=$(gpu_admin_query_text "$tool")
    lines=$(cc_mode_lines <<<"$raw")
    while IFS= read -r line; do
        [[ -n "$line" ]] && echo -e "  ${DIM}${line}${NC}"
    done <<<"$lines"
    verdict=$(cc_mode_verdict "$@" <<<"$lines")
    case "$verdict" in
        on)
            GPU_CC_STATE="on"
            GPU_CC_CAPABLE="yes"
            check_pass "CC mode on for every GPU function ($#)" ;;
        devtools)
            GPU_CC_STATE="devtools"
            check_fail "CC mode devtools on$(gpu_cc_bdfs_in devtools <<<"$lines"): attestation fails in devtools (NVIDIA RN R595) and oCCAM refuses it; set on (NVIDIA DU-12302-001 v7.1 p.16)" ;;
        off)
            GPU_CC_STATE="off"
            check_warn "CC mode off on every GPU: python3 nvidia_gpu_tools.py --mmio-access-type vfio --devices gpus --set-cc-mode=on --reset-after-cc-mode-switch (NVIDIA DU-12302-001 v7.1 p.16)" ;;
        unread:*)
            GPU_CC_STATE="unread"
            check_fail "CC mode not read for:${verdict#unread:}" ;;
        *)
            GPU_CC_STATE="mixed"
            check_fail "CC modes differ across the GPUs:$(gpu_cc_bdfs_in '' <<<"$lines") (every GPU of a CC host is set on, NVIDIA RN R595)" ;;
    esac
}

#################################################################
# 6. Memory & Swap
#################################################################

audit_memory() {
    print_section "Memory & Swap" "6"

    # Total RAM
    local total_mem
    total_mem=$(free -h | awk '/Mem:/ {print $2}')
    check_info "Total RAM: ${total_mem}"

    # Memory encryption
    local mem_enc
    mem_enc=$(grep -E "Memory Encryption Features active|x86/tme" <<<"$KERNEL_LOG" | head -3 || true)
    if [[ -n "$mem_enc" ]]; then
        check_info "Memory encryption info:"
        echo "$mem_enc" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
    fi

    # Swap check
    echo ""
    local swap_info
    swap_info=$(swapon --show 2>/dev/null)
    if [[ -z "$swap_info" ]]; then
        check_pass "Swap: disabled (required for oCCAM)"
    else
        check_fail "Swap: ENABLED - must be disabled for oCCAM"
        echo "$swap_info" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
        echo ""
        check_info "To disable swap:"
        check_info "  swapoff -a && sed -i '/swap/d' /etc/fstab"
    fi
}

#################################################################
# 7. IOMMU
#################################################################

audit_iommu() {
    print_section "IOMMU" "7"

    local iommu_info
    iommu_info=$(iommu_lines <<<"$KERNEL_LOG")

    if [[ -n "$iommu_info" ]]; then
        check_pass "IOMMU detected in the kernel log since boot"
        echo "$iommu_info" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
    else
        check_fail "No IOMMU line in the kernel log since boot - enable IOMMU in BIOS"
    fi

    # Check IOMMU groups exist
    local iommu_groups
    iommu_groups=$(find /sys/kernel/iommu_groups/ -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l)
    if [[ "$iommu_groups" -gt 0 ]]; then
        check_pass "IOMMU groups: ${iommu_groups} groups found"
    else
        check_fail "No IOMMU groups found - IOMMU not active"
    fi
}

#################################################################
# 8. Motherboard & BIOS Info
#################################################################

audit_firmware() {
    print_section "Motherboard & BIOS" "8"

    # DMI info
    if command -v dmidecode &>/dev/null; then
        local board_vendor board_name bios_ver bios_date
        board_vendor=$(dmidecode -t baseboard 2>/dev/null | grep "Manufacturer" | head -1 | sed 's/.*: //' || echo "unknown")
        board_name=$(dmidecode -t baseboard 2>/dev/null | grep "Product Name" | head -1 | sed 's/.*: //' || echo "unknown")
        bios_ver=$(dmidecode -t bios 2>/dev/null | grep "Version" | head -1 | sed 's/.*: //' || echo "unknown")
        bios_date=$(dmidecode -t bios 2>/dev/null | grep "Release Date" | head -1 | sed 's/.*: //' || echo "unknown")

        check_info "Board: ${board_vendor} ${board_name}"
        check_info "BIOS Version: ${bios_ver}"
        check_info "BIOS Date: ${bios_date}"

        # BIOS age warning
        if [[ -n "$bios_date" && "$bios_date" != "unknown" ]]; then
            local bios_year
            bios_year=$(echo "$bios_date" | grep -oE '[0-9]{4}' | tail -1)
            local current_year
            current_year=$(date +%Y)
            if [[ -n "$bios_year" ]] && [[ $((current_year - bios_year)) -ge 2 ]]; then
                check_warn "BIOS is ${bios_year} - may need update for full TEE support"
            fi
        fi
    else
        check_warn "dmidecode not available - install: apt install dmidecode"
    fi

    # Secure Boot
    if [[ -d /sys/firmware/efi ]]; then
        check_pass "Boot mode: UEFI"
        if command -v mokutil &>/dev/null; then
            local sb_state
            sb_state=$(mokutil --sb-state 2>/dev/null || echo "unknown")
            if echo "$sb_state" | grep -qi "enabled"; then
                check_pass "Secure Boot: enabled"
            else
                check_warn "Secure Boot: ${sb_state}"
            fi
        else
            audit_secure_boot_efivar
        fi
    else
        check_warn "Boot mode: Legacy BIOS (UEFI recommended)"
    fi
}

# audit_secure_boot_efivar - section 8's Secure Boot line when mokutil is not
# installed: the UEFI variable SecureBoot, judged
# as the mokutil line is (enabled PASS, disabled WARN); unknown is INFO.
audit_secure_boot_efivar() {
    case "$(efi_secure_boot_state)" in
        enabled)  check_pass "Secure Boot: enabled (UEFI variable SecureBoot; mokutil not installed)" ;;
        disabled) check_warn "Secure Boot: disabled (UEFI variable SecureBoot; mokutil not installed)" ;;
        *)        check_info "Secure Boot: unknown (mokutil not installed, the UEFI variable SecureBoot unreadable)" ;;
    esac
}

#################################################################
# 9. Network & Connectivity
#################################################################

audit_network() {
    print_section "Network (oCCAM connectivity)" "9"

    # Basic connectivity
    check_info "Network interfaces:"
    ip -br addr 2>/dev/null | grep -v '^veth' | while IFS= read -r line; do
        echo -e "  ${DIM}${line}${NC}"
    done

    echo ""

    # The manufacturers' services, at the URLs the product itself calls
    #: each probe prints the HTTP status, and any status means
    # reachable (`curl -sf` on a service's root would turn any HTTP error
    # into "NOT reachable").
    if [[ "$PLATFORM" == "intel" ]]; then
        probe_reachable "Intel PCS (api.trustedservices.intel.com), TDX QE identity" "$AUDIT_URL_INTEL_PCS_QE"
        probe_reachable "Intel PCS (api.trustedservices.intel.com), PCK CRL" "$AUDIT_URL_INTEL_PCK_CRL"
    fi

    # AMD KDS (for SEV-SNP VCEK certs)
    if [[ "$PLATFORM" == "amd" ]]; then
        probe_reachable "AMD KDS (kdsintf.amd.com)" "$AUDIT_URL_AMD_KDS"
    fi

    # NVIDIA OCSP, NRAS (route A's verdict and its keys) and the RIM service
    # (route B's reference measurements), only with an NVIDIA GPU. OCSP
    # answers POST: a GET may answer 405, which is reachable.
    if [[ "$GPU_VENDOR" == "nvidia" ]]; then
        probe_reachable "NVIDIA OCSP (ocsp.ndis.nvidia.com)" "$AUDIT_URL_NVIDIA_OCSP"
        probe_reachable "NVIDIA NRAS (nras.attestation.nvidia.com)" "$AUDIT_URL_NVIDIA_NRAS"
        probe_reachable "NVIDIA RIM service (rim.attestation.nvidia.com)" "$AUDIT_URL_NVIDIA_RIM"
    fi
}

# The URLs probed, each the string the product calls, held to the Rust
# source by tools/test-audit-platform.sh: Intel's from verifier-svc's
# collateral_client.rs (INTEL_PCS_HOST and its documents), AMD KDS's
# AMD_KDS_BASE/{model}/crl for the reference's Turin, NVIDIA's from
# occam_shared::gpu_appraisal (NVIDIA_OCSP_URL, NVIDIA_RIM_SERVICE_URL) and
# verifier-svc's nras.rs (NRAS_JWKS_URL).
AUDIT_URL_INTEL_PCS_QE="https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
AUDIT_URL_INTEL_PCK_CRL="https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der"
AUDIT_URL_AMD_KDS="https://kdsintf.amd.com/vcek/v1/Turin/crl"
AUDIT_URL_NVIDIA_OCSP="https://ocsp.ndis.nvidia.com"
AUDIT_URL_NVIDIA_NRAS="https://nras.attestation.nvidia.com/.well-known/jwks.json"
AUDIT_URL_NVIDIA_RIM="https://rim.attestation.nvidia.com/v1/rim/"

# https_status URL - the HTTP status URL answers within 5 s (three digits,
# whatever it is), or 000 when nothing answered: no connection, a TLS
# failure, a timeout.
https_status() {
    local code
    code=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)
    [[ "$code" =~ ^[1-5][0-9][0-9]$ ]] || code="000"
    echo "$code"
}

# probe_reachable LABEL URL - PASS when URL gives an HTTP answer of any
# status, WARN when none; the status printed either way.
probe_reachable() {
    local code
    code=$(https_status "$2")
    if [[ "$code" != "000" ]]; then
        check_pass "$1: reachable (HTTP ${code}, $2)"
    else
        check_warn "$1: NOT reachable (HTTP 000: no connection, TLS failure or no answer within 5 s, $2)"
    fi
}

#################################################################
# 10. Summary & Recommendations
#################################################################

print_summary() {
    print_section "AUDIT SUMMARY" "10"

    local total=$((PASS + FAIL + WARN + SKIP))

    echo -e "  ${BOLD}Host:${NC}      $(hostname -f)"
    echo -e "  ${BOLD}Platform:${NC}  ${PLATFORM^^}"
    echo -e "  ${BOLD}CPU:${NC}       ${CPU_MODEL}"
    echo -e "  ${BOLD}Kernel:${NC}    $(uname -r)"
    echo ""

    # TEE Status
    echo -e "  ${BOLD}TEE Capability:${NC}"
    if [[ "$PLATFORM" == "intel" ]]; then
        # The role section 3a found: a host and a TD are both READY roles.
        case "$TDX_ROLE" in
            guest) echo -e "    TDX ......... ${GREEN}READY (TD guest)${NC}" ;;
            host)  echo -e "    TDX ......... ${GREEN}READY (TDX host: kvm_intel.tdx=Y)${NC}" ;;
            *)     echo -e "    TDX ......... ${RED}NOT AVAILABLE${NC}" ;;
        esac

    elif [[ "$PLATFORM" == "amd" ]]; then
        local sev_s="NOT AVAILABLE" es_s="NOT AVAILABLE" snp_s="NOT AVAILABLE"
        [[ -f /sys/module/kvm_amd/parameters/sev ]] && [[ "$(cat /sys/module/kvm_amd/parameters/sev)" == "Y" ]] && sev_s="READY"
        [[ -f /sys/module/kvm_amd/parameters/sev_es ]] && [[ "$(cat /sys/module/kvm_amd/parameters/sev_es)" == "Y" ]] && es_s="READY"
        [[ -f /sys/module/kvm_amd/parameters/sev_snp ]] && [[ "$(cat /sys/module/kvm_amd/parameters/sev_snp)" == "Y" ]] && snp_s="READY"

        local sev_c="${GREEN}" es_c="${GREEN}" snp_c="${GREEN}"
        [[ "$sev_s" != "READY" ]] && sev_c="${RED}"
        [[ "$es_s" != "READY" ]] && es_c="${RED}"
        [[ "$snp_s" != "READY" ]] && snp_c="${RED}"

        echo -e "    SEV ......... ${sev_c}${sev_s}${NC}"
        echo -e "    SEV-ES ...... ${es_c}${es_s}${NC}"
        echo -e "    SEV-SNP ..... ${snp_c}${snp_s}${NC}"
        print_amd_host_summary
    fi

    # GPU Status
    echo ""
    echo -e "  ${BOLD}GPU:${NC}"
    if [[ "$GPU_VENDOR" == "nvidia" ]]; then
        if [[ "$GPU_CC_CAPABLE" == "yes" ]]; then
            echo -e "    NVIDIA CC ... ${GREEN}READY${NC}"
        elif [[ "$GPU_CC_STATE" == "guest" ]]; then
            echo -e "    NVIDIA CC ... ${YELLOW}DETECTED (confidential guest: the GPU host checks run on the host)${NC}"
        elif [[ "$GPU_CC_STATE" == "not-read" || -z "$GPU_CC_STATE" ]]; then
            echo -e "    NVIDIA CC ... ${YELLOW}DETECTED (CC mode not read: --gpu-cc-query)${NC}"
        else
            echo -e "    NVIDIA CC ... ${YELLOW}DETECTED (CC mode ${GPU_CC_STATE})${NC}"
        fi
    elif [[ "$GPU_VENDOR" == "amd" ]]; then
        echo -e "    AMD GPU ..... ${YELLOW}DETECTED (CC via SEV-SNP VM)${NC}"
    else
        echo -e "    GPU ......... ${DIM}None detected${NC}"
    fi

    # Swap
    echo ""
    local swap_info
    swap_info=$(swapon --show 2>/dev/null)
    if [[ -z "$swap_info" ]]; then
        echo -e "  ${BOLD}Swap:${NC}      ${GREEN}Disabled${NC}"
    else
        echo -e "  ${BOLD}Swap:${NC}      ${RED}ENABLED (must disable)${NC}"
    fi

    # Counters
    echo ""
    echo -e "  ${BOLD}Results:${NC}"
    echo -e "    ${GREEN}PASS: ${PASS}${NC}  ${RED}FAIL: ${FAIL}${NC}  ${YELLOW}WARN: ${WARN}${NC}  ${DIM}SKIP: ${SKIP}${NC}  Total: ${total}"

    # oCCAM readiness
    echo ""
    echo -e "  ${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    # READY needs a TEE AND no failed check.
    if [[ "$TEE_CAPABLE" == "TDX" || "$TEE_CAPABLE" == "SEV_SNP" ]] && [[ "$FAIL" -eq 0 ]]; then
        echo -e "  ${GREEN}${BOLD}  oCCAM READY - TEE type: ${TEE_CAPABLE}${NC}"
        echo -e "  ${BOLD}  OCCAM_TEE_TYPE=${TEE_CAPABLE}${NC}"
    elif [[ "$TEE_CAPABLE" == "TDX" || "$TEE_CAPABLE" == "SEV_SNP" ]]; then
        echo -e "  ${RED}${BOLD}  oCCAM NOT READY - ${TEE_CAPABLE} available, ${FAIL} check(s) failed${NC}"
        echo -e "  ${RED}  Review FAIL items above${NC}"
    elif [[ "$FAIL" -eq 0 ]]; then
        echo -e "  ${YELLOW}${BOLD}  oCCAM PARTIAL - TEE device not yet available${NC}"
        echo -e "  ${YELLOW}  Check BIOS settings and kernel parameters above${NC}"
    else
        echo -e "  ${RED}${BOLD}  oCCAM NOT READY - ${FAIL} check(s) failed${NC}"
        echo -e "  ${RED}  Review FAIL items above${NC}"
    fi
    echo -e "  ${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    echo ""
    echo -e "  ${BLUE}Full report: ${LOG_FILE}${NC}"
    echo ""
}

#################################################################
# 9b. The versions this machine runs, read from it
#################################################################

# This section prints what makes this machine a working oCCAM SEV-SNP host, as
# measured - OS, kernel and command line, BIOS and board, CPU and microcode,
# the kvm_amd parameters, the kernel's SEV/SNP/ASID/PSP/IOMMU lines since boot,
# QEMU, OVMF and edk2, sev-snp-measure, k3s and the cluster's images, the Rust
# toolchain. Read-only. A value it cannot read is printed as
# "unavailable: <why>", never guessed. The audit above says whether a
# machine CAN host oCCAM; this says what one that does runs.
#
# Kernel lines come from `journalctl -k -b` (the kernel's messages since boot),
# with `dmesg` only as a fallback: on a machine up for days the dmesg ring has
# already overwritten the SEV lines printed at boot.
facts_section() { printf '\n== %s ==\n' "$1"; }
facts_run() {
    local label="$1"; shift
    local out
    if out=$("$@" 2>&1); then
        printf '%s:\n%s\n' "$label" "${out:-(empty)}"
    else
        printf '%s: unavailable: %s\n' "$label" "$(printf '%s' "$out" | head -1)"
    fi
}
kernel_log() {
    journalctl -k -b 0 --no-pager -o cat 2>/dev/null || dmesg 2>/dev/null
}

audit_versions() {
    if [[ "$AUDIT_MODE" == operator ]]; then
        print_section "Versions (measured, for the reference platform)" "9b"
    else
        print_section "Versions" "9b"
    fi
    local amdsev="${AMDSEV_DIR:-/opt/AMDSEV}"
    local root_dir
    root_dir="$(cd "${SCRIPT_DIR}/.." && pwd)"
    local qemu_bin="${QEMU:-${amdsev}/usr/local/bin/qemu-system-x86_64}"

    facts_section "Operating system"
    facts_run "os-release" cat /etc/os-release
    facts_run "kernel" uname -r
    facts_run "kernel build" uname -v
    facts_run "kernel package" sh -c 'dpkg -S "/boot/vmlinuz-$(uname -r)" 2>/dev/null || rpm -qf "/boot/vmlinuz-$(uname -r)"'
    facts_run "kernel command line" cat /proc/cmdline
    facts_run "booted since" uptime -s

    facts_section "Machine and firmware"
    if command -v dmidecode >/dev/null 2>&1; then
        facts_run "BIOS vendor" dmidecode -s bios-vendor
        facts_run "BIOS version" dmidecode -s bios-version
        facts_run "BIOS release date" dmidecode -s bios-release-date
        facts_run "baseboard" sh -c 'echo "$(dmidecode -s baseboard-manufacturer) $(dmidecode -s baseboard-product-name)"'
    else
        echo "dmidecode: unavailable: not installed"
    fi
    facts_run "CPU" sh -c "lscpu | grep -E '^(Model name|Socket|Core|Thread|CPU family|Model:|Stepping)'"
    facts_run "microcode" sh -c "grep -m1 microcode /proc/cpuinfo"

    # On an Intel machine the Intel stack (the AMD block would print five
    # "unavailable" lines there). On AMD, and on an unknown
    # vendor, the AMD block as before, byte for byte.
    if [[ "$PLATFORM" == "intel" ]]; then
        audit_versions_intel
    else
        facts_section "SEV / SEV-SNP as the kernel sees it"
        facts_run "kvm_amd parameters" sh -c 'for f in /sys/module/kvm_amd/parameters/sev*; do printf "%s=%s\n" "$(basename "$f")" "$(cat "$f")"; done'
        facts_run "kernel log since boot: SEV, SNP, ASIDs, PSP firmware, RMP" \
            sh -c "$(declare -f kernel_log); kernel_log | grep -iE 'sev|snp|asid|ccp|psp|rmp|mem_encrypt|sme' | grep -viE 'br-snp|tap-' | grep -vE '^audit:|[Cc]ommand line' | sort -u"
        facts_run "kernel log since boot: IOMMU" \
            sh -c "$(declare -f kernel_log); kernel_log | grep -iE 'AMD-Vi' | sort -u"
        facts_run "ccp module version" cat /sys/module/ccp/version

        facts_section "Guest stack"
        if [[ "$AUDIT_MODE" == customer && ! -x "$qemu_bin" ]]; then
            echo "QEMU (${qemu_bin}): not installed (occam-host configure builds it)"
        else
        facts_run "QEMU (${qemu_bin})" "$qemu_bin" --version
        fi
        local fd
        for fd in "$amdsev"/ovmf/Build/AmdSev/*/FV/OVMF.fd; do
            [[ -f "$fd" ]] || continue
            facts_run "OVMF ${fd} sha256" sha256sum "$fd"
        done
        if [[ "$AUDIT_MODE" == operator || -d "${amdsev}/.git" ]]; then
        facts_run "edk2 revision" git -C "${amdsev}/ovmf" rev-parse --short HEAD
        facts_run "AMDSEV tree revision" git -C "$amdsev" rev-parse --short HEAD
        fi
        if [[ "$AUDIT_MODE" == operator ]]; then
        facts_run "sev-snp-measure" sh -c '/opt/snp-measure/bin/pip show sev-snp-measure | grep -E "^Version"'
        facts_run "cryptography (snp-measure venv)" sh -c '/opt/snp-measure/bin/pip show cryptography | grep -E "^Version"'
        fi
    fi

    [[ "$AUDIT_MODE" == operator ]] || return 0

    facts_section "Control plane"
    facts_run "k3s" k3s --version
    facts_run "helm" helm version --short
    facts_run "images" sh -c "kubectl get deploy,statefulset -A -o jsonpath='{range .items[*]}{.metadata.name} {.spec.template.spec.containers[0].image}{\"\\n\"}{end}' | grep -iE 'cnpg|cloudnative|ingress|cert-manager|keycloak'"
    facts_run "PostgreSQL image" sh -c "kubectl get cluster -A -o jsonpath='{range .items[*]}{.metadata.name} {.spec.imageName}{\"\\n\"}{end}'"

    facts_section "Build toolchain"
    facts_run "rustc" rustc --version
    facts_run "node" node --version
    facts_run "python3" python3 --version
    facts_run "repository" git -C "$root_dir" log --oneline -1

}

# audit_versions_intel - section 9b's Intel lines: kvm_intel's tdx, the
# kernel's TDX, TME, SGX and DMAR lines since boot, and the distribution's
# packages a TDX host runs (QEMU, the OVMF firmwares, Intel's QGS and DCAP
# packages that host-tdx.sh installs). Read-only.
audit_versions_intel() {
    facts_section "TDX as the kernel sees it"
    facts_run "kvm_intel tdx" cat /sys/module/kvm_intel/parameters/tdx
    facts_run "kernel log since boot: TDX, TME, SGX"         sh -c "$(declare -f kernel_log); kernel_log | grep -iE 'virt/tdx|tdx|x86/tme|mktme|sgx' | sort -u"
    facts_run "kernel log since boot: IOMMU"         sh -c "$(declare -f kernel_log); kernel_log | grep -E 'DMAR' | sort -u | head -20"

    facts_section "Guest stack (distribution packages)"
    local pkg
    for pkg in qemu-system-x86 ovmf ovmf-inteltdx tdx-qgs libsgx-dcap-default-qpl sgx-ra-service; do
        facts_run "package ${pkg}" dpkg-query -W -f='${Version}
' "$pkg"
    done
    facts_run "QEMU (qemu-system-x86_64)" qemu-system-x86_64 --version
}

# print_amd_host_summary - the SEV-SNP host checklist, one line each, at the
# end of the audit: the checks an operator otherwise runs by hand
# after a reboot - the command line, SME, the SNP ASIDs against the guests the
# deployment runs, the RMP table, the IOMMU, the SEV firmware. It restates
# what the sections above measured; the verdict below still counts their FAILs.
print_amd_host_summary() {
    local cmdline flags ok="${GREEN}" bad="${RED}"
    cmdline=$(cat /proc/cmdline 2>/dev/null)
    flags=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null)

    local p st
    echo -e "    ${BOLD}Kernel command line:${NC}"
    for p in mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1; do
        if [[ " ${cmdline} " == *" ${p} "* ]]; then st="${ok}present${NC}"; else st="${bad}MISSING${NC}"; fi
        printf '      %-18s %b\n' "$p" "$st"
    done
    if [[ " ${cmdline} " == *" iommu=pt "* ]]; then st="${bad}PRESENT (switches SNP off)${NC}"; else st="${ok}absent${NC}"; fi
    printf '      %-18s %b\n' "iommu=pt" "$st"

    local sme_line
    sme_line=$(sme_active_line <<<"$KERNEL_LOG")
    if [[ -n "$sme_line" ]] || echo "$flags" | grep -qw sme; then
        echo -e "    SME ......... ${ok}ON${NC} (host memory encrypted)"
    else
        echo -e "    SME ......... ${bad}OFF${NC} - BIOS SMEE + mem_encrypt=on required"
    fi

    local snp_n need
    snp_n=$(asid_count "SEV-SNP" <<<"$KERNEL_LOG")
    need=$(snp_guests_needed)
    if [[ -z "$snp_n" ]]; then
        echo -e "    SNP ASIDs ... ${YELLOW}unknown${NC} (no kvm_amd line in the kernel log)"
    elif [[ "$AUDIT_MODE" == customer ]]; then
        if (( snp_n > 0 )); then
            echo -e "    SNP ASIDs ... ${ok}${snp_n}${NC} (up to ${snp_n} SEV-SNP guests at once)"
        else
            echo -e "    SNP ASIDs ... ${bad}0${NC} (no SEV-SNP guest can launch; raise SEV-ES ASID Space Limit)"
        fi
    elif (( snp_n >= need )); then
        echo -e "    SNP ASIDs ... ${ok}${snp_n}${NC} (this deployment runs ${need} SNP guests)"
    else
        echo -e "    SNP ASIDs ... ${bad}${snp_n}${NC} (this deployment runs ${need}; raise SEV-ES ASID Space Limit)"
    fi

    if grep -q 'SEV-SNP: RMP table physical range' <<<"$KERNEL_LOG"; then
        echo -e "    RMP table ... ${ok}allocated${NC}"
    else
        echo -e "    RMP table ... ${bad}not allocated${NC} - BIOS SNP Memory (RMP Table) Coverage: Enabled"
    fi

    if [[ -n "$(iommu_snp_line <<<"$KERNEL_LOG")" ]]; then
        echo -e "    IOMMU SNP ... ${ok}enabled${NC}"
    else
        echo -e "    IOMMU SNP ... ${bad}not enabled${NC} - IOMMU on in the BIOS, no iommu=pt"
    fi

    local fw
    fw=$(firmware_api "SEV-SNP" <<<"$KERNEL_LOG")
    if [[ -n "$fw" ]]; then
        echo -e "    SEV firmware  ${ok}SNP API ${fw}${NC}"
    else
        echo -e "    SEV firmware  ${bad}no SEV-SNP API line${NC}"
    fi
}

#################################################################
# Main
#################################################################

# >>> cert-expiry
# A certificate's end date and what it means: one rule, which the deploy and
# the decision-plane guests' launch read out of this file, so that the
# certificate the audit calls expiring is the one the deploy warns of.
# cert_not_after_epoch FILE: the end date (notAfter) of the first certificate
# in FILE, in seconds since the epoch; exit 1 when it cannot be read.
cert_not_after_epoch() {
    local line
    line=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null) || return 1
    line=${line#notAfter=}
    [ -n "$line" ] || return 1
    date -u -d "$line" +%s 2>/dev/null
}
# cert_expiry_verdict NOT_AFTER NOW: one line, "WORD DAYS": `expired` at or
# after NOT_AFTER, `warn` under CERT_WARN_DAYS whole days left, else `ok`;
# DAYS the whole days left, negative once expired. "unread -" when either
# argument is not a number of seconds.
CERT_WARN_DAYS=30
cert_expiry_verdict() {
    local na="$1" now="$2" left
    if ! [[ "$na" =~ ^[0-9]+$ && "$now" =~ ^[0-9]+$ ]]; then
        echo "unread -"
        return 0
    fi
    if [ "$na" -le "$now" ]; then
        echo "expired -$(( (now - na) / 86400 ))"
        return 0
    fi
    left=$(( (na - now) / 86400 ))
    if [ "$left" -lt "$CERT_WARN_DAYS" ]; then echo "warn ${left}"; else echo "ok ${left}"; fi
}
# <<< cert-expiry

# audit_usage - the options main accepts.
# >>> host-unit-list
# The systemd timers oCCAM's scripts install on a host, and what each puts
# beside its two units: "NAME|INSTALLER|FILES". deployment/control-plane/99-uninstall.sh
# removes them, host-audit.sh reports them; the two copies of this
# block are byte for byte the same, and every
# deployment/control-plane/systemd/occam-*.timer is listed. Every unit is in
# ${OCCAM_HOST_ROOT}/etc/systemd/system (OCCAM_HOST_ROOT empty on a host).
OCCAM_HOST_UNITS=(
    "occam-availability-probe|deployment/control-plane/06-deploy.sh --deploy|/usr/local/lib/occam/availability-probe.py /etc/occam/availability-probe.env /etc/occam/availability-probe.secret"
    "occam-bulletin-watch|deployment/control-plane/06-deploy.sh --deploy|/usr/local/lib/occam/bulletin-watch.py /usr/local/bin/occam-bulletin-watch /usr/local/lib/occam/tcb-baseline.json /etc/occam/bulletin-watch.conf /etc/occam/bulletin-watch-cp.secret /etc/occam/bulletin-watch-smtp.secret"
    "occam-credentials-renew|deployment/snp/occam-snp.sh after-deploy|"
    "occam-db-backup|deployment/control-plane/07-database.sh install-timer|"
    "occam-dp-guard|deployment/snp/occam-snp.sh after-deploy|"
    "occam-dp-repro|/opt/snp-measure/bin/python tools/check-dp-reproducible.py install|"
    "occam-k8s-repro|/opt/snp-measure/bin/python tools/k8s-repro-gate.py install|"
    "occam-qgs-watchdog|deployment/host/host-tdx.sh qgs-watchdog install|/usr/local/lib/occam/host-tdx.sh /usr/local/lib/occam/6_HOST_TEE_TDX.sh"
)
# The retention rule of /var/log/occam.
OCCAM_LOG_RETENTION_RULE="/etc/tmpfiles.d/occam-logs.conf"
host_unit_dir() { printf '%s/etc/systemd/system' "${OCCAM_HOST_ROOT:-}"; }
# <<< host-unit-list

# >>> needrestart-occam
# needrestart, run after each unattended upgrade, restarts a service whose
# processes still use a replaced library. It must never restart an occam-*
# unit: a guest that a oneshot unit launched can stay in that unit's control
# group (needrestart then starts the unit again, once per upgrade), and a
# releaser or a tunnel of the demo is a transient unit that does not come
# back once stopped. This file has needrestart list them and leave them.
# host-snp.sh writes it from this block; the audit checks it (section 9e).
NEEDRESTART_OCCAM_FILE=etc/needrestart/conf.d/occam.conf
needrestart_occam_text() {
    printf '%s\n' \
        '# oCCAM: needrestart lists occam-* units and never restarts them (host-snp.sh).' \
        '$nrconf{override_rc}{qr(^occam-)} = 0;'
}
# needrestart_occam_rules: its input without comment and blank lines, the
# rules needrestart reads.
needrestart_occam_rules() {
    grep -v -E '^[[:space:]]*(#|$)' || true
}
# needrestart_occam_verdict ROOT: "absent" (needrestart not installed under
# ROOT), "ok" (the file holds this text's rules, and no other: the line the
# Intel WARN gives, written alone by hand, is ok), "missing" or "differs".
needrestart_occam_verdict() {
    local f="${1}/${NEEDRESTART_OCCAM_FILE}"
    [ -d "${1}/etc/needrestart" ] || { echo absent; return 0; }
    [ -f "$f" ] || { echo missing; return 0; }
    if [ "$(needrestart_occam_rules < "$f")" = "$(needrestart_occam_text | needrestart_occam_rules)" ]; then
        echo ok
    else
        echo differs
    fi
}
# <<< needrestart-occam

# audit_needrestart: section 9e, read-only, in both modes (a customer's
# host runs occam-* units too: a releaser, a VM's launcher). needrestart
# installed and the oCCAM file missing or changed is a WARN naming what
# writes it: the configure command on AMD (OCCAM_HOST_CONFIGURE_CMD, the one
# the customer runs), the file's line itself on Intel, where configure does
# not write it; the operator's host-snp.sh in operator mode. needrestart
# absent is an INFO. Never a FAIL: it decides nothing about TEE.
audit_needrestart() {
    local v how
    print_section "Unattended upgrades (needrestart)" "9e"
    v=$(needrestart_occam_verdict "${OCCAM_HOST_ROOT:-}")
    if [[ "$AUDIT_MODE" == operator ]]; then
        how="deployment/host/host-snp.sh host writes it"
    elif [[ "${PLATFORM:-}" == amd ]]; then
        how="${OCCAM_HOST_CONFIGURE_CMD:-sudo ./host-tee.sh --configure} writes it"
    else
        how="write it, as root, holding the line: $(needrestart_occam_text | needrestart_occam_rules)"
    fi
    case "$v" in
        ok)      check_pass "needrestart leaves occam-* units (/${NEEDRESTART_OCCAM_FILE})" ;;
        absent)  check_info "needrestart not installed: no unit restarted after an upgrade" ;;
        *)       check_warn "needrestart may restart occam-* units after an upgrade: /${NEEDRESTART_OCCAM_FILE} ${v} (${how})" ;;
    esac
}

# audit_host_units: section 9c, read-only: each host unit of
# OCCAM_HOST_UNITS installed or not, and when it is, its timer's enabled and
# active states and its service's last result. An installed timer that is
# not enabled and active, or whose last run failed, is a WARN naming the
# command that installs it again; one not installed is an INFO (each belongs
# to a role: the probe and the backup to the control-plane host, the gates
# to the SEV-SNP host, the watchdog to a TDX host). Never a FAIL: no unit
# decides whether the platform can run a TEE.
audit_host_units() {
    # A customer's host runs none of the oCCAM host's own timers: only the
    # QGS watchdog, which host-tdx.sh installs on an Intel TDX host.
    if [[ "$AUDIT_MODE" == customer && "$PLATFORM" != intel ]]; then
        return 0
    fi
    print_section "oCCAM host units" "9c"
    local e name installer dir enabled active result last
    dir=$(host_unit_dir)
    for e in "${OCCAM_HOST_UNITS[@]}"; do
        IFS='|' read -r name installer _ <<< "$e"
        if [[ "$AUDIT_MODE" == customer ]]; then
            [[ "$name" == occam-qgs-watchdog ]] || continue
            installer="./host-tdx.sh qgs-watchdog install (occam-host scripts --out DIR writes host-tdx.sh)"
        fi
        if [[ ! -e "${dir}/${name}.timer" ]]; then
            check_info "${name}: not installed (${installer})"
            continue
        fi
        enabled=$(systemctl is-enabled "${name}.timer" 2>/dev/null || true)
        active=$(systemctl is-active "${name}.timer" 2>/dev/null || true)
        result=$(systemctl show -p Result --value "${name}.service" 2>/dev/null || true)
        last=$(systemctl show -p ExecMainExitTimestamp --value "${name}.service" 2>/dev/null || true)
        local state="timer ${enabled:-unknown}, ${active:-unknown}; last run: ${result:-none}${last:+ at ${last}}"
        if [[ "$enabled" != enabled || "$active" != active ]]; then
            check_warn "${name}: ${state} - install it again: sudo ${installer}"
        elif [[ -n "$result" && "$result" != success ]]; then
            check_warn "${name}: ${state} - read why: journalctl -u ${name}.service -n 50"
        elif [[ "$name" == occam-bulletin-watch \
                && "$(systemctl show -p ExecMainStatus --value "${name}.service" 2>/dev/null || true)" == 1 ]]; then
            # Exit 1 is a success for its unit (SuccessExitStatus=1):
            # proposals wait for a person, which the cockpit and the mail
            # say; not a failure of the timer.
            check_info "${name}: ${state}; proposals wait for review (exit 1): sudo occam-bulletin-watch status"
        else
            check_info "${name}: ${state}"
        fi
    done
    [[ "$AUDIT_MODE" == operator ]] || return 0
    if [[ -e "${OCCAM_HOST_ROOT:-}${OCCAM_LOG_RETENTION_RULE}" ]]; then
        check_info "Log retention: ${OCCAM_LOG_RETENTION_RULE} ($(grep -m1 '^e ' "${OCCAM_HOST_ROOT:-}${OCCAM_LOG_RETENTION_RULE}" 2>/dev/null || echo 'no e line'))"
    else
        check_info "Log retention: ${OCCAM_LOG_RETENTION_RULE} absent (written on the control-plane host by deployment/control-plane/03-setup.sh and deployment/control-plane/06-deploy.sh)"
    fi
}

# audit_control_plane_health: section 9d, the control-plane host's own
# checks (operator mode only, read-only), printed when the host runs the
# control plane (kubectl) or decision-plane guests:
#   - the OKMS client certificate, the Secret occam-okms-mtls's tls.crt: its
#     end date, a WARN under CERT_WARN_DAYS days left, a FAIL once expired
#     (every OKMS call then fails: no enrolment, no renewal, no audit entry,
#     so nothing audited happens);
#   - each running decision-plane guest's copy, the digest its launch
#     recorded (DP_KMS_CERT_SHA256 in its .instance file), against the
#     Secret's: another certificate is a WARN, the guests keep theirs until
#     relaunched; an expired copy a FAIL;
#   - the decision-plane guard's state (/var/lib/occam-dp-guard/state):
#     `fallback` (no guest answered, the pods serve) and `degraded` (guests
#     dropped from the route) are a WARN naming the relaunch.
# OCCAM_HOST_ROOT prefixes the files read; OCCAM_NAMESPACE (occam-system)
# and OCCAM_AMDSEV_DIR (/opt/AMDSEV) name where they are.
audit_control_plane_health() {
    [[ "$AUDIT_MODE" == operator ]] || return 0
    local root="${OCCAM_HOST_ROOT:-}" ns="${OCCAM_NAMESPACE:-occam-system}"
    local amdsev="${OCCAM_HOST_ROOT:-}${OCCAM_AMDSEV_DIR:-/opt/AMDSEV}"
    local guard="${root}/var/lib/occam-dp-guard/state" st instances=()
    for st in "${amdsev}"/decision-plane.instance "${amdsev}"/decision-plane-[0-9].instance; do
        [[ -f "$st" ]] && instances+=("$st")
    done
    if ! command -v kubectl >/dev/null 2>&1 && [[ ! -f "$guard" && ${#instances[@]} -eq 0 ]]; then
        return 0
    fi
    print_section "Control-plane credentials and decision-plane route" "9d"

    local tmp b64 secret_sha="" na verdict word days end
    tmp=$(mktemp)
    if command -v kubectl >/dev/null 2>&1 \
            && b64=$(kubectl get secret -n "$ns" occam-okms-mtls -o 'jsonpath={.data.tls\.crt}' 2>/dev/null) \
            && [[ -n "$b64" ]] && printf '%s' "$b64" | base64 -d > "$tmp" 2>/dev/null; then
        secret_sha=$(sha256sum "$tmp" | cut -d' ' -f1)
        na=$(cert_not_after_epoch "$tmp" || true)
        IFS=' ' read -r word days <<< "$(cert_expiry_verdict "$na" "$(date +%s)")"
        end=$(date -u -d "@${na:-0}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
        case "$word" in
            ok)      check_pass "OKMS client certificate (Secret ${ns}/occam-okms-mtls): ends ${end}, ${days} days left" ;;
            warn)    check_warn "OKMS client certificate (Secret ${ns}/occam-okms-mtls): ends ${end}, ${days} days left - replace it before then (the incident runbooks, Runbook 18)" ;;
            expired) check_fail "OKMS client certificate (Secret ${ns}/occam-okms-mtls): EXPIRED on ${end} - every OKMS call fails; replace it (the incident runbooks, Runbook 18)" ;;
            *)       check_warn "OKMS client certificate (Secret ${ns}/occam-okms-mtls): its end date could not be read" ;;
        esac
    else
        check_info "OKMS client certificate: not read (no kubectl, no cluster, or no Secret ${ns}/occam-okms-mtls)"
    fi
    rm -f "$tmp"

    local name pidfile pid gsha gna
    for st in ${instances[@]+"${instances[@]}"}; do
        name=$(basename "$st" .instance)
        pidfile=$(sed -n 's/^DP_PIDFILE=//p' "$st" | head -n 1)
        pid=$(head -n 1 "${root}${pidfile}" 2>/dev/null | tr -d '[:space:]')
        if ! [[ "$pid" =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null; then
            check_info "${name}: not running (its OKMS certificate not compared)"
            continue
        fi
        gsha=$(sed -n 's/^DP_KMS_CERT_SHA256=//p' "$st" | head -n 1)
        gna=$(sed -n 's/^DP_KMS_CERT_NOT_AFTER=//p' "$st" | head -n 1)
        IFS=' ' read -r word days <<< "$(cert_expiry_verdict "$gna" "$(date +%s)")"
        if [[ -z "$gsha" ]]; then
            check_info "${name}: launched before its OKMS certificate was recorded (relaunch to compare it)"
        elif [[ "$word" == expired ]]; then
            check_fail "${name}: its OKMS client certificate EXPIRED - relaunch the guests on the replaced one (occam-snp.sh after-deploy; Runbook 18)"
        elif [[ -n "$secret_sha" && "$gsha" != "$secret_sha" ]]; then
            check_warn "${name}: carries another OKMS client certificate than the Secret (${days} days left on its own) - relaunch the guests (occam-snp.sh after-deploy; Runbook 18)"
        elif [[ -n "$secret_sha" ]]; then
            check_pass "${name}: carries the Secret's OKMS client certificate"
        else
            check_info "${name}: OKMS client certificate ${word}, ${days} days left (the Secret not read)"
        fi
    done

    local gstate gsince gdetail
    if [[ -f "$guard" ]]; then
        gstate=$(sed -n 's/^GUARD_STATE=//p' "$guard" | head -n 1)
        gsince=$(sed -n 's/^GUARD_SINCE=//p' "$guard" | head -n 1)
        gdetail=$(sed -n 's/^GUARD_DETAIL=//p' "$guard" | head -n 1)
        case "$gstate" in
            fallback) check_warn "Decision-plane route: FALLBACK to the api-gw pods since ${gsince}: ${gdetail}" ;;
            degraded) check_warn "Decision-plane route: degraded since ${gsince}: ${gdetail}" ;;
            routed|pods) check_info "Decision-plane route: ${gstate} since ${gsince} (${gdetail})" ;;
            *) check_warn "Decision-plane route: unreadable guard state in ${guard}" ;;
        esac
    else
        check_info "Decision-plane route: no guard state (occam-dp-guard has not acted on this host)"
    fi
}

audit_usage() {
    echo "Usage: sudo ./host-audit.sh [--gpu-cc-query]"
    echo "  --gpu-cc-query  read each NVIDIA GPU's CC mode with gpu-admin-tools (GPU_ADMIN_TOOL in"
    echo "                  deployment/gpu-host.env) through VFIO; only while no cVM holds the GPUs"
}

main() {
    local arg
    for arg in "$@"; do
        case "$arg" in
            --gpu-cc-query) GPU_CC_QUERY="yes" ;;
            -h|--help) audit_usage; return 0 ;;
            *) echo "Unknown argument: ${arg}" >&2; audit_usage >&2; return 2 ;;
        esac
    done

    print_banner

    echo -e "  ${BOLD}oCCAM Platform Audit v${VERSION}${NC}"
    echo -e "  Log: ${LOG_FILE}"
    echo ""

    # Read once: every section below parses this text, not dmesg
    KERNEL_LOG="$(kernel_log)"
    [[ -n "$KERNEL_LOG" ]] || KERNEL_LOG="$(dmesg 2>/dev/null || true)"

    audit_preflight
    audit_cpu
    audit_kernel

    if [[ "$PLATFORM" == "intel" ]]; then
        audit_intel_tdx
    elif [[ "$PLATFORM" == "amd" ]]; then
        audit_amd_sev
        audit_amd_tcb_posture
    fi

    audit_gpu
    audit_memory
    audit_iommu
    audit_firmware
    audit_network
    audit_versions
    audit_host_units
    audit_control_plane_health
    audit_needrestart
    print_summary
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
