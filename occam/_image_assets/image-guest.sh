#!/usr/bin/env bash
#
# image-guest.sh - boot an occam-image `out/` directory on this host, as the
# confidential VM its launch profile describes, and watch its /init reach
# switch_root, or stop.
#
#   sudo ./image-guest.sh OUT --ovmf <firmware> --measure
#       SEV-SNP: the launch measurement these artefacts give (sev-snp-measure),
#       compared with the manifest's expected_measurement; nothing booted.
#       TDX: the manifest's expected_measurement, printed, not recomputed
#       (occam-image verify recomputes it with the builder's tdx_launch); the
#       artefacts, the firmware and the profile's device list are still
#       checked
#   sudo ./image-guest.sh OUT --ovmf <firmware>
#       boot it; wait for "occam-init: switch_root" or an "occam-init: FATAL"
#   sudo ./image-guest.sh OUT --stop
#   sudo ./image-guest.sh OUT --ovmf <firmware> --enrolment-credential FILE
#       attach the tenant's enrolment credential as the third,
#       read-only disk, a tar of the one file, which the /init installs where
#       the agent reads it. Outside the measurement on both TEEs:
#       SEV-SNP measures no device, and without the option it attaches no
#       third disk. A TD measures its device list, through the ACPI tables in
#       RTMR0, and not the disks' contents: so on TDX the third disk is
#       attached at EVERY launch, 64 KiB, the credential's
#       tar or zeros (an empty archive: the VM enrols without a credential,
#       which a tenant that requires one refuses), and the profile's ACPI
#       digests must have been generated for that device list (the profile's
#       tdx.devices)
#   sudo ./image-guest.sh OUT --ovmf <firmware> --id-block FILE
#       SEV-SNP only (off by default, so no launch without it
#       changes): the ID block and its authentication structure in FILE,
#       what sev-snp-measure's snp-create-id-block prints, handed to the
#       sev-snp-guest object (id-block=, id-auth=), checked first against this
#       launch's measurement and policy (snp_id_block_args). The report then
#       carries the ID key's digest, ID_KEY_DIGEST, which a policy's
#       mrsigner_whitelist matches; MEASUREMENT does not move
#   sudo ./image-guest.sh OUT --ovmf <firmware> --gpu
#       a GPU image (manifest version 2, a launch profile with `gpu`): hand
#       QEMU the profile's VFIO functions, each on
#       its own PCIe root port through iommufd - the shape of NVIDIA's
#       deployment guide (DU-12302-001 v7.1). Refused for an image without
#       GPUs, and when this QEMU has no iommufd object. Without --gpu a GPU
#       image is still launched on SEV-SNP, without its GPUs, and says so: its
#       initramfs attests the CPU alone under its composite type (a CPU-only
#       result, which releases the root and /data keys and
#       never the weights key); the running system's
#       agent reads its GPUs through NVML, finds none, and fails
#       every attestation with nothing sent, so the weights stay locked. On TDX
#       the GPUs are in the profile's device list (RTMR0), so a TD launched
#       without them is refused like any other device list
#
# What it refuses before launching: an artefact that is not the one the
# manifest names (kernel, initrd, cmdline), a firmware whose SHA-256 is not the
# profile's, a profile whose shape this script does not launch (SEV features
# other than 1; a TDX profile whose ACPI digests were not generated with this
# script's device list, tdx.devices; a QEMU other than the profile's). Each of
# those is a launch whose measurement is not the registered one: the keys
# would not be released, and the console would only say "not released".
#
# Network:
#   SEV-SNP  the host bridge br-snp and a tap. The launcher sets up no DHCP
#            server on it: an image built with the default --net dhcp gets no
#            lease on a bridge without one and powers off ("no DHCP lease on
#            eth0"). Build it with a static NET of that bridge's network,
#            e.g.
#              --net static:192.0.2.6/24,192.0.2.1,192.0.2.53
#            (its address, the gateway, the resolver), or run a DHCP server
#            on the bridge.
#   TDX      QEMU user networking: its built-in DHCP server
#            answers NET=dhcp. No port is forwarded: the image carries no SSH
#            key of the host's, and the console log is the evidence.
#            Or, opt-in (a confidential Kubernetes node
#            on Intel TDX, which its cluster must reach): GUEST_NET=tap with
#            GUEST_TAP, GUEST_MAC and GUEST_BRIDGE, a tap of its own on that
#            host bridge and a MAC of its own, so that several TDs of one
#            image share the bridge. Only QEMU's netdev backend changes (-netdev
#            tap in place of -netdev user, the MAC given by -global): the
#            -device list, and so the profile's tdx.devices, do not. The
#            bridge's DHCP or routing is the host's: nothing here sets
#            it up. Without GUEST_NET (or with GUEST_NET=user) nothing moves.
#            Or, opt-in (a TD whose port 8080 a tunnel of the host must
#            reach): GUEST_HOSTFWD=<host port> on QEMU user
#            networking, the host's 127.0.0.1:<port> forwarded to the TD's
#            port 8080. Only the NIC's backend
#            changes (-netdev user,id=nic0,hostfwd=tcp:127.0.0.1:<port>-:8080):
#            the -device list, and so the profile's tdx.devices, do not. A port of
#            1024 to 65535 only; refused with GUEST_NET=tap and for a SEV-SNP
#            guest. Without GUEST_HOSTFWD nothing moves.
#
# Drives, in this order and no other: vda = root.img (read-only), vdb =
# data.img, and vdc = the credential's tar (read-only): on SEV-SNP
# with --enrolment-credential only, on TDX always (zeros without
# one). No ESP, so OVMF has nowhere to persist NvVars: TDX's RTMR0 assumes
# an empty variable store. Neither a tar nor zeros is a filesystem the
# firmware could read NvVars from.
#
# A GPU image (manifest version 2) has a fourth drive, weights.img,
# which the running system finds by its serial (occam-weights, so
# /dev/disk/by-id/virtio-occam-weights), never by its name. The credential's
# drive is then attached at EVERY launch on SEV-SNP too, zeros without a
# credential, as on TDX: the /init reads its credential on /dev/vdc, and
# without that drive weights.img would be vdc - an empty archive at the first
# boot, "not a tar archive" once formatted, so a halt. Another launcher of a
# GPU image must keep that order: root, data, the credential's drive, weights.
#
# Exit 0 when the guest reached switch_root; 1 when it stopped (the console
# line says why) or a measurement disagrees; 78 when something needed is
# missing or refused.

set -euo pipefail

# The quote-generation service's Unix socket as Intel's QGS package ships it.
QGS_SOCKET=/var/run/tdx-qgs/qgs.socket
AMDSEV_DIR="${AMDSEV_DIR:-/opt/AMDSEV}"
OVMF=""
MODE=boot
OUT=""
TIMEOUT="${TIMEOUT:-900}"
CREDENTIAL=""
ID_BLOCK_FILE=""
GPU_PASS=0

EX_CONFIG=78
say() { printf '\033[1;36m[image]\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
bad() { printf '\033[1;31m[!!]\033[0m %s\n' "$*"; }
die() { bad "$1"; exit "${2:-$EX_CONFIG}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --measure) MODE=measure; shift ;;
        --stop)    MODE=stop; shift ;;
        --ovmf)    OVMF="${2:?--ovmf needs a path}"; shift 2 ;;
        --enrolment-credential) CREDENTIAL="${2:?--enrolment-credential needs a file}"; shift 2 ;;
        --id-block) ID_BLOCK_FILE="${2:?--id-block needs a file}"; shift 2 ;;
        --gpu)     GPU_PASS=1; shift ;;
        -h|--help) sed -n '2,108p' "$0"; exit 0 ;;
        -*)        die "unknown option: $1 - see --help" ;;
        *)         [ -z "$OUT" ] || die "one out/ directory, not two ($OUT, $1)"; OUT="$1"; shift ;;
    esac
done
[ -n "$OUT" ] || die "usage: $0 OUT [--ovmf FIRMWARE] [--measure|--stop]"
# Resolved physically (pwd -P): the pidfile QEMU is launched with, the slot
# account keyed on it (qemu_run_user_for) and every comparison name the
# real directory, whether OUT was given through a symlink or not.
OUT="$(cd "$OUT" && pwd -P)" || die "no directory ${OUT}"
[ "$(id -u)" -eq 0 ] || die "run as root"

PIDFILE="${OUT}/guest.pid"
CONSOLE_LOG="${OUT}/console.log"
CREDS_IMG="${OUT}/creds.img"
# running: a guest of OUT is up - a live QEMU launched with this very
# pidfile (`-pidfile PIDFILE` in its argv, compared resolved), the one
# PIDFILE names or, PIDFILE missing or naming a dead process, one found in
# /proc (qemu_guest_pid, the qemu-confine block below). kill -0 alone would
# not do: a pidfile left behind by a host reboot can name a PID another
# occupant's process holds now, which --stop would kill on a shared host.
running() {
    qemu_guest_pid "$PIDFILE" >/dev/null
}

# >>> wait-gone
# wait_gone PID: 0 once PID is gone, waited up to STOP_WAIT_SECS (60), then
# SIGKILL and 10 s more; 1 when it still runs (a fixed sleep 2,
# after which the pidfile was removed while QEMU could still run).
wait_gone() {
    local i=0
    while [ "$i" -lt "${STOP_WAIT_SECS:-60}" ]; do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 1; i=$((i + 1))
    done
    kill -9 "$1" 2>/dev/null || return 0
    for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 1
    done
    return 1
}
# <<< wait-gone

# >>> qemu-confine
# Every QEMU this launcher starts is confined: a seccomp filter and an
# unprivileged run user, so that a device-emulation escape from a guest is
# not host root. The one definition: the service's other launchers read
# this block out of this file (between its markers), as they read
# tdx_machine_args.
#
# What QEMU 10.0.0 does, read in its sources (system/vl.c, os-posix.c,
# system/qemu-seccomp.c at v10.0.0), which fixes the shape below:
#   - the seccomp filter of -sandbox is installed by
#     qemu_process_early_options (vl.c:3733), BEFORE -daemonize forks
#     (qemu_maybe_daemonize, vl.c:3736) and before the run user is taken
#     (os_setup_post, vl.c:3847);
#   - spawn=deny answers fork, vfork, execve and a clone without CLONE_THREAD
#     EPERM (qemu-seccomp.c:216-248): -daemonize's fork would fail, so no
#     launch daemonizes any more; qemu_start below puts QEMU in its own
#     session, in the background, as -daemonize did;
#   - elevateprivileges=deny traps setuid, setgid and setsid
#     (qemu-seccomp.c:195-213, SCMP_ACT_TRAP: SIGSYS): QEMU would kill itself
#     at the very setgid/setuid that drops root (os-posix.c:146-170). It is
#     NOT in the filter, on purpose: once the run user is taken, real,
#     effective and saved uids are all the run user's, and QEMU itself checks that
#     setuid(0) fails (os-posix.c:167); no set*uid call regains root then, so
#     the filter would add nothing but the impossibility of the drop;
#   - every file, the tap, /dev/kvm, /dev/sev, /dev/iommu and the VFIO
#     devices are opened as root, at machine creation (qmp_x_exit_preconfig,
#     vl.c:3843), and the pidfile written then (qemu_maybe_daemonize), all
#     before the drop: no file or device of a launch needs to be readable by
#     the run user, and the decision plane's credentials disk stays 0600
#     root. Two things happen after the drop, as the run user: a TD's quote
#     (QEMU connects to the QGS's Unix socket at each request:
#     qemu_socket_access), and a GPU's DMA pinning (iommufd charges it to
#     RLIMIT_MEMLOCK once CAP_IPC_LOCK is gone: qemu_start's
#     QEMU_MEMLOCK=unlimited). The pidfile is left behind when QEMU exits
#     (it may no longer unlink it from a root directory): every reader here
#     checks the process's argv, never the file alone.
# `-run-with user=` came with QEMU 9.1, which deprecated `-runas`; the
# SEV-SNP host's AMDSEV QEMU is 10.0.0, Ubuntu 25.10's is 10.1, 26.04's
# later: they take `-run-with user=`. Ubuntu 24.04's (8.2.2) has -run-with
# without `user=`, and `-runas`: qemu_confine_args reads QEMU's -help and
# says which it chose.
#
# No measurement moves: SEV-SNP's launch digest covers the firmware, the
# VMSAs and the kernel, initrd and command line hashes (sev-snp-measure's
# inputs), TDX's MRTD the firmware and RTMR0 the ACPI tables, built from the
# machine and its device list; -sandbox, the run user, -daemonize and
# -pidfile are host-side process options that none of them sees.
#
# One account per running guest: every QEMU drops to an account of its own launch slot,
# never shared by two live QEMUs. The kernel lets an unprivileged process
# kill(2) another only when their uids match (kernel/signal.c
# kill_ok_by_cred), and ptrace(2) it, open its /proc/<pid>/fd or read its
# /proc/<pid>/mem only when its uids and gids all match (ptrace_may_access,
# no CAP_SYS_PTRACE: QEMU keeps no capability after the drop). -sandbox does
# not deny any of these: QEMU 10.0.0's system/qemu-seccomp.c lists neither
# kill, tkill, tgkill, pidfd_send_signal, pidfd_getfd, ptrace nor
# process_vm_readv/writev in any set. With one account
# for every guest a device-emulation escape from one tenant's QEMU could
# kill, trace or read the memory of another tenant's QEMU (a cVM's private
# memory is encrypted, but its emulated devices' state and the host-side
# buffers are not); with an account per guest it holds none of theirs.
#
# The slot: qemu_run_user_for LABEL [KEY] sets QEMU_RUN_USER. Without KEY,
# occam-qemu-LABEL (the decision-plane instance N: dp<N>); with KEY (a
# launch's pidfile, which one guest at a time can hold: the launchers refuse
# a second launch while it is alive), occam-qemu-LABEL-<the first 12 hex of
# SHA-256(KEY)>, so that a stop finds the same account and two directories
# never share one. LABEL is 1 to 8 of [a-z0-9], starting with a letter: the
# longest name is 32 characters, useradd's limit. A collision of two keys'
# 48 bits is refused by qemu_run_user_ensure (a live process already owns
# the account), never shared.
#
# Accounts PERSIST between launches, on purpose: the next launch of the slot
# takes the same uid, and a uid is never handed back to the system for
# another account to receive while a file or a process of the old one could
# remain (removal at stop would need every stop path - --stop, a SIGKILL,
# an operator's clean-up, a host reboot - to run userdel, and one
# missed would leave the same state as persisting). An account with no live
# process owns nothing: no home, no shell, no file (QEMU opens everything as
# root before the drop). `userdel` one whose slot is gone, when no process
# of it runs.
#
# The shared accounts of before, occam-qemu and occam-qemu-dp
#, are refused as run users; a guest launched before keeps its
# account until it is relaunched. Nothing measured sees the account.
#
# A reserved range of ids: every slot account's
# uid AND its primary group's gid are taken from QEMU_ID_MIN..QEMU_ID_MAX,
# 60600 to 60999, never from the system range useradd --system draws from.
# On a shared host a container that shares the host's user namespace (a
# privileged one) allocates its own system users from the same 100-999 range
# against its own /etc/passwd, which the host's useradd never sees: on the
# TDX host a container's systemd-resolved ran as uid 991, the host's old
# occam-qemu. Such a process on one of our uids could signal or trace our
# QEMU (above), and ours its. The range is outside every range a Linux
# system hands out by itself: Ubuntu's /etc/login.defs SYS_UID_MIN..
# SYS_UID_MAX 100..999 (useradd --system) and UID_MIN..UID_MAX 1000..60000
# (regular users), and systemd's documented ranges (its UIDS-GIDS.md:
# 60001..60513 systemd-homed, 60514..60577 host users mapped into
# containers, 61184..65519 DynamicUser=, 65534 nobody, 524288 and above
# systemd-nspawn's user namespaces); 60578..61183 is the one gap systemd
# documents as unused, and 60600..60999 lies inside it. A value is taken
# when it is free as a uid AND as a gid in passwd and group (getent: NSS
# included) and no live process carries it in any of its four uids or four
# gids (a container's process has no line in the host's passwd). An
# account created before the range existed (useradd --system, in 100..999) is
# moved into the range at its slot's next launch, only when no process runs
# as it: userdel, then created again. The shared occam-qemu and
# occam-qemu-dp are never touched (on the TDX host occam-qemu's uid is now
# a container's), nor any account not a slot's. useradd prints a warning
# for a --system uid above SYS_UID_MAX; it is expected.
QEMU_RUN_USER=""
QEMU_RUN_USERS_RETIRED="occam-qemu occam-qemu-dp"
QEMU_ID_MIN=60600
QEMU_ID_MAX=60999
QEMU_SANDBOX=on,obsolete=deny,spawn=deny,resourcecontrol=deny

# qemu_run_user_for LABEL [KEY]: QEMU_RUN_USER, the launch slot's account
# (above). Status 1 with the reason on stderr, QEMU_RUN_USER left empty.
qemu_run_user_for() {
    local label=${1:-} key=${2-} name IFS=$' \t\n'
    QEMU_RUN_USER=""
    [[ "$label" =~ ^[a-z][a-z0-9]{0,7}$ ]] || { echo "qemu_run_user_for: '${label}' is not a slot label (1 to 8 of a-z0-9, a letter first)" >&2; return 1; }
    name="occam-qemu-${label}"
    if [ $# -ge 2 ]; then
        [ -n "$key" ] || { echo "qemu_run_user_for: an empty key for ${label}" >&2; return 1; }
        name="${name}-$(printf '%s' "$key" | sha256sum | cut -c1-12)"
    fi
    case " ${QEMU_RUN_USERS_RETIRED} " in
        *" ${name} "*) echo "qemu_run_user_for: ${name} is a shared account, retired: refused" >&2; return 1 ;;
    esac
    QEMU_RUN_USER=$name
}

# qemu_uid_pids UID: the pids of every process one of whose uids (real,
# effective, saved, filesystem) is UID, one line; read from
# ${QEMU_PROC_ROOT:-/proc}/<pid>/status.
qemu_uid_pids() {
    local want=$1 d tag r e s f pids="" IFS=$' \t\n'
    for d in "${QEMU_PROC_ROOT:-/proc}"/[0-9]*; do
        read -r tag r e s f < <(grep -m1 '^Uid:' "${d}/status" 2>/dev/null) || continue
        [ "$tag" = "Uid:" ] || continue
        if [ "$r" = "$want" ] || [ "$e" = "$want" ] || [ "$s" = "$want" ] || [ "$f" = "$want" ]; then
            pids="${pids:+${pids} }${d##*/}"
        fi
    done
    printf '%s' "$pids"
}

# qemu_in_range ID: ID is a decimal in QEMU_ID_MIN..QEMU_ID_MAX.
qemu_in_range() {
    [[ "${1:-}" =~ ^[0-9]{1,9}$ ]] && [ "$1" -ge "$QEMU_ID_MIN" ] && [ "$1" -le "$QEMU_ID_MAX" ]
}

# qemu_proc_ids: every uid and gid (the four of each) of every live process,
# one per line, read from ${QEMU_PROC_ROOT:-/proc}/<pid>/status.
qemu_proc_ids() {
    local d
    for d in "${QEMU_PROC_ROOT:-/proc}"/[0-9]*; do
        grep -E '^(Uid|Gid):' "${d}/status" 2>/dev/null
    done | awk '{ for (i = 2; i <= 5; i++) if ($i ~ /^[0-9]+$/) print $i }'
}

# qemu_free_id: the lowest value of the range free as a uid and as a gid in
# passwd and group (and as any account's primary gid) and carried by no live
# process (qemu_proc_ids). Status 1 with the reason on stderr when the range
# is full.
qemu_free_id() {
    { getent passwd | awk -F: '{ print $3; print $4 }'
      getent group | awk -F: '{ print $3 }'
      qemu_proc_ids; } | awk -v lo="$QEMU_ID_MIN" -v hi="$QEMU_ID_MAX" '
        { used[$1] = 1 }
        END { for (v = lo; v <= hi; v++) if (!((v "") in used)) { print v; exit 0 }; exit 1 }' && return 0
    echo "no free id in ${QEMU_ID_MIN}..${QEMU_ID_MAX} for a QEMU slot account: userdel the accounts of slots that are gone" >&2
    return 1
}

# qemu_accounts_outside_range: one line "NAME uid U gid G" for every
# occam-qemu-* account of passwd whose uid or gid is outside the range (an
# account created before the range existed, moved at its slot's next
# launch, or the retired occam-qemu-dp, never used again). The shared
# occam-qemu, retired too, is not one of them: left alone.
qemu_accounts_outside_range() {
    local name x uid gid rest
    while IFS=: read -r name x uid gid rest; do
        case "$name" in occam-qemu-*) ;; *) continue ;; esac
        qemu_in_range "$uid" && qemu_in_range "$gid" && continue
        echo "${name} uid ${uid} gid ${gid}"
    done < <(getent passwd)
}

# qemu_range_intruders: one line "pid P uid U: COMMAND" for every live
# process that is not a QEMU (argv[0] qemu-system-*) and carries a uid of the
# range in any of its four uids: a collision with the slot accounts (a
# container's process, or anything given such a uid by hand).
qemu_range_intruders() {
    local d a0 cmd tag r e s f v hit
    for d in "${QEMU_PROC_ROOT:-/proc}"/[0-9]*; do
        IFS=$' \t\n' read -r tag r e s f < <(grep -m1 '^Uid:' "${d}/status" 2>/dev/null) || continue
        hit=""
        for v in "$r" "$e" "$s" "$f"; do qemu_in_range "$v" && { hit=$v; break; }; done
        [ -n "$hit" ] || continue
        a0=""; IFS= read -r -d '' a0 2>/dev/null < "${d}/cmdline" || true
        case "${a0##*/}" in qemu-system-*) continue ;; esac
        cmd=$(tr '\0' ' ' < "${d}/cmdline" 2>/dev/null | cut -c1-120) || cmd=""
        cmd=${cmd% }
        [ -n "$cmd" ] || cmd="[$(cat "${d}/comm" 2>/dev/null)]"
        echo "pid ${d##*/} uid ${hit}: ${cmd}"
    done | sort -n -k2,2
}

# qemu_confine_args QEMU: QEMU_CONFINE_ARGS, the -sandbox and run-user
# arguments for that binary, appended to a launch's list. A QEMU built
# without seccomp (`-sandbox support is not enabled`) is refused, naming the
# remedy, unless OCCAM_QEMU_UNSANDBOXED=1 (said as a WARNING; the run user is
# kept); a QEMU that takes neither `-run-with user=` nor `-runas` is refused,
# and so is a call before qemu_run_user_for chose the slot's account.
# Status 1 with the reason on stderr.
qemu_confine_args() {
    local qemu=$1 help
    QEMU_CONFINE_ARGS=()
    [ -n "$QEMU_RUN_USER" ] || { echo "qemu_confine_args: no QEMU run user chosen (qemu_run_user_for not run): refused" >&2; return 1; }
    if "$qemu" -sandbox on -version >/dev/null 2>&1; then
        QEMU_CONFINE_ARGS+=(-sandbox "$QEMU_SANDBOX")
    elif [ "${OCCAM_QEMU_UNSANDBOXED:-}" = 1 ]; then
        echo "WARNING ${qemu} was built without seccomp: launched WITHOUT -sandbox (OCCAM_QEMU_UNSANDBOXED=1); the run user ${QEMU_RUN_USER} is kept" >&2
    else
        echo "${qemu} refuses -sandbox (built without seccomp): rebuild it with libseccomp-dev installed (AMDSEV: apt-get install libseccomp-dev, then its build again), or launch unconfined on purpose with OCCAM_QEMU_UNSANDBOXED=1" >&2
        return 1
    fi
    help=$("$qemu" -help 2>/dev/null) || help=""
    if grep -q 'user=username' <<< "$help"; then
        QEMU_CONFINE_ARGS+=(-run-with "user=${QEMU_RUN_USER}")
    elif grep -qE '^-runas ' <<< "$help"; then
        QEMU_CONFINE_ARGS+=(-runas "$QEMU_RUN_USER")
    else
        echo "${qemu} takes neither -run-with user= (QEMU 9.1 and later) nor -runas: refused, it would run the guest as root" >&2
        return 1
    fi
}

# qemu_run_user_ensure: the account QEMU drops to (QEMU_RUN_USER, chosen by
# qemu_run_user_for), created when absent: a system user with its own group,
# no home, no shell, its uid and gid one value of the reserved range
# (qemu_free_id). An account of the slot outside the range
# is moved into it (userdel, its group too, then created again) when no
# process runs as it. Refused: no account chosen, a name that is not a
# slot's or is a retired shared one, a group of the account's name without
# the account, uid or gid 0 or outside the range, a uid another account
# has, a gid another group or another account's primary group has, a
# primary group not named after the account, and an account a live process
# already runs as (another guest of this slot, a 48-bit collision, or a
# process that took the uid). A supplementary group left by an earlier
# launch (qemu_socket_access's QGS group) is taken away, so the account
# starts every launch in its own group alone. Status 1 with the reason on
# stderr.
qemu_run_user_ensure() {
    local u=$QEMU_RUN_USER uid gid n busy grp v IFS=$' \t\n'
    [ -n "$u" ] || { echo "no QEMU run user chosen (qemu_run_user_for not run): refused" >&2; return 1; }
    [[ "$u" =~ ^occam-qemu-[a-z][a-z0-9]{0,7}(-[0-9a-f]{12})?$ ]] \
        || { echo "'${u}' is not a guest slot's account (occam-qemu-<label>[-<12 hex>]): refused" >&2; return 1; }
    case " ${QEMU_RUN_USERS_RETIRED} " in
        *" ${u} "*) echo "${u} is a shared account, retired: refused" >&2; return 1 ;;
    esac
    if id -u "$u" >/dev/null 2>&1; then
        uid=$(id -u "$u" 2>/dev/null) || uid=""
        gid=$(id -g "$u" 2>/dev/null) || gid=""
        case "${uid}:${gid}" in
            0:*|*:0|:*|*:) echo "the account ${u} has uid '${uid}', gid '${gid}': refused (QEMU would keep root; never deleted here)" >&2; return 1 ;;
        esac
        if ! qemu_in_range "$uid" || ! qemu_in_range "$gid"; then
            busy=$(qemu_uid_pids "$uid")
            [ -z "$busy" ] || { echo "the account ${u} (uid ${uid}, outside ${QEMU_ID_MIN}..${QEMU_ID_MAX}) still runs process(es) ${busy}: not moved, refused (stop that guest first)" >&2; return 1; }
            echo "the account ${u} (uid ${uid}, gid ${gid}) is outside ${QEMU_ID_MIN}..${QEMU_ID_MAX}: moved into the range" >&2
            userdel "$u" || { echo "userdel ${u} failed: not moved, refused" >&2; return 1; }
            if getent group "$u" >/dev/null 2>&1; then
                groupdel "$u" || { echo "groupdel ${u} failed: not moved, refused" >&2; return 1; }
            fi
        fi
    fi
    if ! id -u "$u" >/dev/null 2>&1; then
        ! getent group "$u" >/dev/null 2>&1 \
            || { echo "a group ${u} exists without its account: refused (groupdel ${u} once nothing uses it)" >&2; return 1; }
        v=$(qemu_free_id) || return 1
        groupadd --system --gid "$v" "$u" || { echo "groupadd --gid ${v} ${u} failed" >&2; return 1; }
        useradd --system --uid "$v" --gid "$v" --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin --comment "oCCAM QEMU guest slot (unprivileged)" "$u" \
            || { echo "useradd --uid ${v} ${u} failed" >&2; groupdel "$u" 2>/dev/null; return 1; }
    fi
    uid=$(id -u "$u" 2>/dev/null) || uid=""
    gid=$(id -g "$u" 2>/dev/null) || gid=""
    case "${uid}:${gid}" in
        0:*|*:0|:*|*:) echo "the account ${u} has uid '${uid}', gid '${gid}': refused (QEMU would keep root)" >&2; return 1 ;;
    esac
    { qemu_in_range "$uid" && qemu_in_range "$gid"; } \
        || { echo "the account ${u} has uid ${uid}, gid ${gid}, outside ${QEMU_ID_MIN}..${QEMU_ID_MAX}: refused" >&2; return 1; }
    n=$(getent passwd | awk -F: -v v="$uid" '$3 == v' | wc -l | tr -d ' ')
    [ "$n" = 1 ] || { echo "the uid ${uid} of ${u} is held by ${n} accounts: refused (a QEMU of one could signal or trace the other's)" >&2; return 1; }
    n=$(getent passwd | awk -F: -v v="$gid" '$4 == v' | wc -l | tr -d ' ')
    [ "$n" = 1 ] || { echo "the gid ${gid} of ${u} is the primary group of ${n} accounts: refused" >&2; return 1; }
    grp=$(getent group | awk -F: -v v="$gid" '$3 == v { print $1 }')
    [ "$grp" = "$u" ] || { echo "the gid ${gid} of ${u} is the group(s) '$(printf '%s' "$grp" | tr '\n' ' ')', not ${u} alone: refused" >&2; return 1; }
    if [ "$(id -G "$u" 2>/dev/null | wc -w | tr -d ' ')" != 1 ]; then
        usermod -G '' "$u" || { echo "usermod -G '' ${u} failed (a supplementary group of an earlier launch kept)" >&2; return 1; }
    fi
    busy=$(qemu_uid_pids "$uid")
    [ -z "$busy" ] || { echo "the account ${u} (uid ${uid}) already runs process(es) ${busy}: another guest holds this slot, refused" >&2; return 1; }
}

# qemu_shared_uids: the live QEMUs (argv[0] qemu-system-*) of this host
# grouped by uid, one line "uid N: pid ... (K)" for every uid more than one
# runs as, and "uid 0: pid ..." for one still running as root. Empty when
# every QEMU runs as a uid of its own. Read from ${QEMU_PROC_ROOT:-/proc}.
qemu_shared_uids() {
    local d a0 tag r e s f IFS=$' \t\n'
    for d in "${QEMU_PROC_ROOT:-/proc}"/[0-9]*; do
        a0=""; IFS= read -r -d '' a0 2>/dev/null < "${d}/cmdline" || [ -n "$a0" ] || continue
        case "${a0##*/}" in qemu-system-*) ;; *) continue ;; esac
        IFS=$' \t\n' read -r tag r e s f < <(grep -m1 '^Uid:' "${d}/status" 2>/dev/null) || continue
        printf '%s %s\n' "$e" "${d##*/}"
    done | sort -n -k1,1 -k2,2 | awk '
        { pids[$1] = pids[$1] " " $2; n[$1]++ }
        END { for (u in n) if (n[u] > 1 || u == 0) printf "uid %s:%s (%d)\n", u, pids[u], n[u] }' | sort
}

# qemu_user_can_write PATH: the run user may write PATH (a socket: connect
# needs write on it and search on every directory above), asked as that user.
qemu_user_can_write() {
    setpriv --reuid="$QEMU_RUN_USER" --regid="$QEMU_RUN_USER" --init-groups -- test -w "$1"
}

# qemu_socket_access QGS_JSON: a TD's quote socket reachable by the run user,
# which connects to it at each quote, after the drop. Nothing for a vsock
# QGS. A Unix socket the user cannot write: the user added to the socket's
# group (never root's), then asked again. Status 1 with the reason on stderr.
qemu_socket_access() {
    local path grp
    path=$(printf '%s' "$1" | sed -n 's/.*"type":"unix","path":"\([^"]*\)".*/\1/p')
    [ -n "$path" ] || return 0
    qemu_user_can_write "$path" && return 0
    grp=$(stat -c %G "$path" 2>/dev/null) || grp=""
    if [ -n "$grp" ] && [ "$grp" != root ]; then
        usermod -aG "$grp" "$QEMU_RUN_USER" || { echo "usermod -aG ${grp} ${QEMU_RUN_USER} failed" >&2; return 1; }
        qemu_user_can_write "$path" && return 0
    fi
    echo "the QGS socket ${path} (group ${grp:-unknown}) is not writable by ${QEMU_RUN_USER}: the TD's quotes would fail; make it group-writable for a group other than root, then launch again" >&2
    return 1
}

# qemu_start ERRLOG QEMU ARG...: QEMU started as -daemonize did, which the
# filter forbids (above): in its own session (setsid: no terminal, no SIGHUP
# when the operator's session ends), stdin closed, its messages to ERRLOG
# (0600), in the background; with QEMU_MEMLOCK=unlimited (a GPU launch) its
# RLIMIT_MEMLOCK raised first. Succeeds when QEMU still runs QEMU_START_SECS
# (5) seconds later, QEMU_STARTED_PID its pid; else ERRLOG printed on stderr,
# status 1. -daemonize returned once the machine was created; QEMU fails
# early (an ASID, a device, an option) well within those seconds, and every
# launcher still watches the guest after this.
qemu_start() {
    local errlog=$1 pid i rc=0
    shift
    ( umask 077; : > "$errlog" ) || return 1
    (
        if [ "${QEMU_MEMLOCK:-}" = unlimited ]; then ulimit -l unlimited || exit 1; fi
        exec setsid "$@"
    ) < /dev/null >> "$errlog" 2>&1 &
    pid=$!
    for ((i = 0; i < ${QEMU_START_SECS:-5}; i++)); do
        sleep 1
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" || rc=$?
            echo "QEMU exited (status ${rc}) while starting; its messages (${errlog}):" >&2
            sed 's/^/    /' "$errlog" >&2
            return 1
        fi
    done
    QEMU_STARTED_PID=$pid
}

# qemu_path_resolved PATH: PATH with every symbolic link resolved (readlink
# -f: its directories must exist, its last component need not), or PATH
# itself when it cannot be resolved. A pidfile is always compared resolved:
# a guest launched with OUT given through a symlinked directory carries that
# spelling in its -pidfile, and a stop through the real directory (or the
# reverse) names the same file another way. Compared literally, the guest was
# "not running", its pidfile was removed and its QEMU kept running with
# nothing left to stop it.
qemu_path_resolved() {
    readlink -f -- "$1" 2>/dev/null || printf '%s\n' "$1"
}

# qemu_argv_pidfile PID: the value of the last -pidfile in PID's argv (read
# from /proc), a relative one put under the process's own working directory
# (/proc/PID/cwd, which qemu_path_resolved follows). Status 1 when the argv
# carries none or cannot be read.
qemu_argv_pidfile() {
    local arg prev="" got=""
    while IFS= read -r -d '' arg; do
        [ "$prev" = -pidfile ] && got=$arg
        prev=$arg
    done 2>/dev/null < "/proc/$1/cmdline"
    [ -n "$got" ] || return 1
    case "$got" in /*) ;; *) got="/proc/$1/cwd/${got}" ;; esac
    printf '%s\n' "$got"
}

# qemu_pid_has_pidfile PID PIDFILE: PID's argv carries -pidfile naming
# PIDFILE, both resolved (qemu_path_resolved).
qemu_pid_has_pidfile() {
    local got
    got=$(qemu_argv_pidfile "$1") || return 1
    [ "$(qemu_path_resolved "$got")" = "$(qemu_path_resolved "$2")" ]
}

# qemu_pid_alive PIDFILE: PIDFILE names a live process AND that process is
# the QEMU launched with this very pidfile (`-pidfile PIDFILE` in its argv,
# compared resolved: qemu_pid_has_pidfile). Since the run user cannot unlink
# a pidfile from a root directory, a QEMU that exited leaves its pidfile
# behind: kill -0 alone would take a PID the kernel gave another process
# since for the guest. Reads /proc.
qemu_pid_alive() {
    local pid
    pid=$(cat "$1" 2>/dev/null) || return 1
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$pid" 2>/dev/null || return 1
    qemu_pid_has_pidfile "$pid" "$1"
}

# qemu_pids_of_pidfile PIDFILE: every live QEMU (argv[0] qemu-system-*) whose
# -pidfile resolves to PIDFILE, one pid a line, whatever PIDFILE holds: the
# guest of a pidfile that was removed, or that names a dead process, while
# its QEMU still runs. Reads /proc.
qemu_pids_of_pidfile() {
    local d a0 got want
    want=$(qemu_path_resolved "$1")
    for d in /proc/[0-9]*; do
        a0=""; IFS= read -r -d '' a0 2>/dev/null < "${d}/cmdline" || [ -n "$a0" ] || continue
        case "${a0##*/}" in qemu-system-*) ;; *) continue ;; esac
        got=$(qemu_argv_pidfile "${d##*/}") || continue
        [ "$(qemu_path_resolved "$got")" = "$want" ] && printf '%s\n' "${d##*/}"
    done
    return 0
}

# qemu_guest_pid PIDFILE: the pid of the live QEMU of PIDFILE, on stdout: the
# one PIDFILE names (qemu_pid_alive), else the first qemu_pids_of_pidfile
# finds. Status 1 when no QEMU of PIDFILE runs. A launcher that stops a guest
# or refuses a second launch asks this, never the pidfile alone.
qemu_guest_pid() {
    local pid
    if qemu_pid_alive "$1"; then
        pid=$(cat "$1" 2>/dev/null) || pid=""
        pid=${pid//[!0-9]/}
        [ -z "$pid" ] || { printf '%s\n' "$pid"; return 0; }
    fi
    pid=$(qemu_pids_of_pidfile "$1" | head -n 1)
    [ -n "$pid" ] || return 1
    printf '%s\n' "$pid"
}
# <<< qemu-confine

# >>> stop-guest
# stop_guest: every live QEMU of OUT stopped (qemu_guest_pid: the one PIDFILE
# names, else one whose -pidfile resolves to PIDFILE), each waited for
# (wait_gone), and only once none is left the credential's disk shredded and
# PIDFILE removed. A QEMU still running after SIGKILL keeps both, status 1:
# removing the pidfile of a live guest leaves nothing that could stop it.
stop_guest() {
    local gpid named n=0
    while gpid=$(qemu_guest_pid "$PIDFILE"); do
        n=$((n + 1))
        [ "$n" -le 8 ] || { bad "a QEMU of ${OUT} (pid ${gpid}) is still found after ${n} stops: ${PIDFILE} and ${CREDS_IMG} kept"; return 1; }
        named=$(cat "$PIDFILE" 2>/dev/null) || named=""
        if [ "${named//[!0-9]/}" != "$gpid" ]; then
            say "the guest of ${OUT} runs as pid ${gpid}, found by its -pidfile (${PIDFILE} missing or naming another process)"
        fi
        kill "$gpid" 2>/dev/null || true
        wait_gone "$gpid" || { bad "guest of ${OUT} (pid ${gpid}) still runs after SIGKILL: ${PIDFILE} and ${CREDS_IMG} kept"; return 1; }
        ok "guest of ${OUT} (pid ${gpid}) stopped"
    done
    [ "$n" -gt 0 ] || say "no guest of ${OUT} running"
    [ ! -f "$CREDS_IMG" ] || shred -u "$CREDS_IMG" 2>/dev/null || rm -f "$CREDS_IMG"
    rm -f "$PIDFILE"
}
# <<< stop-guest

if [ "$MODE" = stop ]; then
    stop_guest || exit "$EX_CONFIG"
    exit 0
fi

# ------------------------------------------------------------------ manifest
MANIFEST="${OUT}/manifest.json"
[ -f "$MANIFEST" ] || die "no ${MANIFEST}: not an occam-image out/ directory"
command -v python3 >/dev/null || die "python3 is needed to read ${MANIFEST}"
# One line per field, read with sed - the manifest's values are data, never
# shell. A field missing from a version-1 manifest is an error here. Version 2
# is a GPU image's: its profile names its GPUs and its secrets the
# weights key; either without the other is refused. Version 3
# (--weights-cpu-dev, development only) is a SEV-SNP CPU image
# with its model owner's weights volume: the weights drive, no GPU.
FIELDS=$(python3 - "$MANIFEST" <<'PY'
import json, re, sys
m = json.load(open(sys.argv[1]))
if m.get("version") not in (1, 2, 3):
    sys.exit(f"manifest version {m.get('version')!r}, not 1, 2 or 3")
p = m["profile"]
devs = (p.get("tdx") or {}).get("devices") or []
# A -device argument of a shape this script launches, never one character
# more: the plain shape, or a VFIO function on its root port through iommufd.
DEVICE = re.compile(r"[A-Za-z0-9_.,=-]+"
                    r"|vfio-pci,host=[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7],bus=pci\.[0-9]+,iommufd=iommufd0")
if not isinstance(devs, list) or not all(isinstance(d, str) and DEVICE.fullmatch(d) for d in devs):
    sys.exit("profile tdx.devices is not a list of QEMU -device arguments")
gpu = p.get("gpu")
gpu_secret = "weights" in (m.get("secrets") or {})
if m["version"] == 2:
    if not isinstance(gpu, dict) or not gpu_secret or not isinstance(m.get("weights"), dict):
        sys.exit("a version-2 manifest is a GPU image's: profile.gpu, secrets.weights and weights are required")
    vfio = gpu.get("vfio")
    address = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
    if (not isinstance(vfio, list) or not vfio or len(set(vfio)) != len(vfio) or gpu.get("count") != len(vfio)
            or not all(isinstance(a, str) and address.fullmatch(a) for a in vfio)):
        sys.exit("profile gpu: a count and one distinct VFIO function DDDD:BB:DD.F per GPU")
elif m["version"] == 3:
    w = m.get("weights")
    if (gpu is not None or not gpu_secret or not isinstance(w, dict) or w.get("source") != "owner"
            or w.get("cpu_dev") is not True or p["tee"] != "SEV_SNP"):
        sys.exit("a version-3 manifest is a SEV-SNP CPU image with its owner's weights volume (--weights-cpu-dev)")
elif gpu is not None or gpu_secret:
    sys.exit("a version-1 manifest names no GPU and no weights key")
# The plain volumes of a version-1 SEV-SNP image,
# disks that are NOT encrypted. Each name becomes a file name, a QEMU id and
# a serial here: letters and digits only, held to the builder's own shape.
plain = m.get("plain_volumes", [])
if "plain_volumes" in m:
    pv_name = re.compile(r"[a-z][a-z0-9]{0,10}")
    if (not isinstance(plain, list) or not 1 <= len(plain) <= 4 or m["version"] != 1 or p["tee"] != "SEV_SNP"
            or not all(isinstance(v, dict) and isinstance(v.get("name"), str) and pv_name.fullmatch(v["name"])
                       and v.get("file") == "plain-" + v["name"] + ".img"
                       and v.get("serial") == "occam-pv-" + v["name"] for v in plain)
            or len({v["name"] for v in plain}) != len(plain)):
        sys.exit("plain_volumes: 1 to 4 volumes {name, file plain-<name>.img, serial occam-pv-<name>} of a "
                 "version-1 SEV-SNP image")
# The memory is <N>G or <N>M, a decimal number
# without a leading zero, between 128 MiB and 4 TiB, and nothing else.
# launch_snp computes with it, and bash evaluates a string in an arithmetic
# expansion as an expression: "a[$(cmd)]G" ran cmd, as root.
memory = p["memory"]
if not isinstance(memory, str) or not re.fullmatch(r"[1-9][0-9]{0,6}[GgMm]", memory):
    sys.exit("profile memory is not <N>G or <N>M (a decimal number, no leading zero)")
memory_mb = int(memory[:-1]) * (1024 if memory[-1] in "Gg" else 1)
if not 128 <= memory_mb <= 4194304:
    sys.exit("profile memory is not between 128M and 4096G")
out = {
    "IMAGE_ID": m["image_id"], "ROOT_HASH": m["root_hash"], "CMDLINE": m["cmdline"],
    "KERNEL_SHA256": m["kernel"]["sha256"], "INITRD_SHA256": m["initrd_sha256"],
    "EXPECTED": m["expected_measurement"], "TEE": p["tee"], "PROFILE": p["name"],
    "VCPUS": str(int(p["vcpus"])), "MEMORY": memory, "OVMF_SHA256": p["ovmf"]["sha256"],
    "VCPU_TYPE": (p.get("snp") or {}).get("vcpu_type", ""),
    "SEV_FEATURES": str((p.get("snp") or {}).get("sev_features", "")),
    "TDX_QEMU": (p.get("tdx") or {}).get("qemu", ""),
    "TDX_DEVICES": " ".join(devs),
    "MANIFEST_VERSION": str(m["version"]),
    "GPU_COUNT": str(len(gpu["vfio"])) if m["version"] == 2 else "",
    "GPU_VFIO": " ".join(gpu["vfio"]) if m["version"] == 2 else "",
    "PLAIN_VOLUMES": " ".join(v["name"] for v in plain),
}
for k, v in out.items():
    v = str(v)
    if "\n" in v or "\r" in v:
        sys.exit(f"{k} contains a line break")
    print(f"{k}={v}")
PY
) || die "${MANIFEST} is not a readable manifest (version 1, 2 for a GPU image, 3 under --weights-cpu-dev)"
mf() { printf '%s\n' "$FIELDS" | sed -n "s/^$1=//p" | head -n 1; }
IMAGE_ID=$(mf IMAGE_ID); ROOT_HASH=$(mf ROOT_HASH); CMDLINE=$(mf CMDLINE)
KERNEL_SHA256=$(mf KERNEL_SHA256); INITRD_SHA256=$(mf INITRD_SHA256); EXPECTED=$(mf EXPECTED)
TEE=$(mf TEE); PROFILE=$(mf PROFILE); VCPUS=$(mf VCPUS); MEMORY=$(mf MEMORY)
OVMF_SHA256=$(mf OVMF_SHA256); VCPU_TYPE=$(mf VCPU_TYPE); SEV_FEATURES=$(mf SEV_FEATURES)
TDX_QEMU=$(mf TDX_QEMU); TDX_DEVICES=$(mf TDX_DEVICES)
MANIFEST_VERSION=$(mf MANIFEST_VERSION); GPU_COUNT=$(mf GPU_COUNT); GPU_VFIO=$(mf GPU_VFIO)
PLAIN_VOLUMES=$(mf PLAIN_VOLUMES)

KERNEL="${OUT}/vmlinuz"; INITRD="${OUT}/initrd.img"; ROOT_IMG="${OUT}/root.img"; DATA_IMG="${OUT}/data.img"
for f in "$KERNEL" "$INITRD" "${OUT}/cmdline" "$ROOT_IMG"; do
    [ -s "$f" ] || die "missing or empty: ${f}"
done
[ -e "$DATA_IMG" ] || die "missing: ${DATA_IMG} (the builder writes it empty and sparse; the guest formats it)"
WEIGHTS_IMG=""
if [ "$MANIFEST_VERSION" = 2 ] || [ "$MANIFEST_VERSION" = 3 ]; then
    WEIGHTS_IMG="${OUT}/weights.img"
    [ -e "$WEIGHTS_IMG" ] || die "missing: ${WEIGHTS_IMG} (a GPU image's weights volume; the guest formats it)"
fi
if [ "$GPU_PASS" = 1 ] && [ "$MANIFEST_VERSION" != 2 ]; then
    die "--gpu: the profile of image ${IMAGE_ID} lists no GPU (manifest version ${MANIFEST_VERSION})"
fi
# Each plain volume's file, beside data.img.
# plain_volume_missing DIR NAME...: the first volume whose file DIR lacks, on
# stdout; nothing when every file is there.
plain_volume_missing() {
    local d=$1 pv
    shift
    for pv in "$@"; do
        [ -e "${d}/plain-${pv}.img" ] || { printf '%s\n' "$pv"; return 0; }
    done
}
# shellcheck disable=SC2086
pv=$(plain_volume_missing "$OUT" $PLAIN_VOLUMES)
[ -z "$pv" ] || die "missing: ${OUT}/plain-${pv}.img (the plain volume ${pv}; the builder writes it empty and sparse)"
# The command line as the file holds it, byte for byte (no trailing newline by
# the contract), must be the manifest's and carry this image's two tokens.
APPEND="$(cat "${OUT}/cmdline")"
[ "$APPEND" = "$CMDLINE" ] || die "${OUT}/cmdline is not the manifest's cmdline"
case " ${APPEND} " in *" roothash=${ROOT_HASH} "*) ;; *) die "the cmdline does not carry roothash=${ROOT_HASH}" ;; esac
case " ${APPEND} " in *" occam.image=${IMAGE_ID} "*) ;; *) die "the cmdline does not carry occam.image=${IMAGE_ID}" ;; esac
[ "$(sha256sum "$KERNEL" | cut -d' ' -f1)" = "$KERNEL_SHA256" ] || die "${KERNEL} is not the kernel the manifest names"
[ "$(sha256sum "$INITRD" | cut -d' ' -f1)" = "$INITRD_SHA256" ] || die "${INITRD} is not the initrd the manifest names"

case "$TEE" in
    SEV_SNP) OVMF="${OVMF:-${AMDSEV_DIR}/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd}" ;;
    TDX)     OVMF="${OVMF:-/usr/share/ovmf/OVMF.fd}" ;;
    *)       die "profile ${PROFILE}: TEE '${TEE}' is neither SEV_SNP nor TDX" ;;
esac
[ -f "$OVMF" ] || die "no firmware at ${OVMF} (--ovmf)"
[ "$(sha256sum "$OVMF" | cut -d' ' -f1)" = "$OVMF_SHA256" ] \
    || die "${OVMF} is not the firmware of profile ${PROFILE} (sha256 ${OVMF_SHA256:0:16}…): another firmware is another measurement"
say "image ${IMAGE_ID}, profile ${PROFILE} (${TEE}), ${VCPUS} vCPU, ${MEMORY}, root hash ${ROOT_HASH:0:16}…"

# ------------------------------------------------------------------ the credential's disk
# creds_tar FILE: CREDS_IMG = a tar of the one file enrolment.credential,
# root's - the format the /init's credential-disk block reads
# (image-init.sh). The one writer of it, SEV-SNP and TDX alike.
creds_tar() {
    [ -s "$1" ] || die "no enrolment credential at $1"
    # A file left by an earlier run keeps its mode under any umask: gone first.
    rm -f "$CREDS_IMG"
    local cstage; cstage=$(mktemp -d)
    install -m 0600 "$1" "${cstage}/enrolment.credential"
    ( umask 077; tar -C "$cstage" -cf - --owner=0 --group=0 enrolment.credential > "$CREDS_IMG" )
    shred -u "${cstage}/enrolment.credential" 2>/dev/null || rm -f "${cstage}/enrolment.credential"
    rmdir "$cstage"
    chmod 0600 "$CREDS_IMG"
}

# shred_creds: the credential's disk image goes when this script exits,
# whatever the outcome. The /init reads the disk once, at boot. Armed as an
# EXIT trap BEFORE the file is written: armed after the launch,
# as it was, a QEMU that failed to start left the credential's tar behind.
shred_creds() {
    [ ! -f "$CREDS_IMG" ] || shred -u "$CREDS_IMG" 2>/dev/null || rm -f "$CREDS_IMG"
}

# ------------------------------------------------------------------ SEV-SNP
# snp_tap_name: the tap of a SEV-SNP launch, GUEST_TAP or tap-image
#. A second cVM on this host needs a tap of its own, as it needs
# a MAC of its own (GUEST_MAC); until then the name was fixed and a second
# QEMU could not open its NIC. Refused unless it is an interface name: 1 to
# 15 of A-Z a-z 0-9 . _ - (it reaches `ip tuntap` and QEMU's -netdev).
snp_tap_name() {
    local tap="${GUEST_TAP:-tap-image}"
    if [[ ! "$tap" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then
        echo "GUEST_TAP '${tap}' is not an interface name (1 to 15 of A-Z a-z 0-9 . _ -)" >&2
        return 1
    fi
    printf '%s\n' "$tap"
}

# snp_id_block_args FILE POLICY: an SEV-SNP ID block for this launch
#, off unless asked. FILE holds what sev-snp-measure's
# snp-create-id-block prints (`snp-create-id-block --measurement <base64>
# --idkey ID.pem --authorkey AUTHOR.pem > FILE`, two P-384 keys), whose first
# line is `id-block=<base64>,id-auth=<base64>`: the two properties QEMU's
# sev-snp-guest object hands to SNP_LAUNCH_FINISH (QEMU 10.0, qapi/qom.json,
# SevSnpGuestProperties: id-block "96-byte, base64-encoded", id-auth
# "4096-byte, base64-encoded"; target/i386/sev.c refuses an ID block of any
# other length, and an id-auth longer than 4096 bytes).
# Sets SNP_ID_BLOCK_OBJECT (",id-block=…,id-auth=…", for the object) and
# SNP_ID_BLOCK_DIGEST (the launch digest the block names, 96 hex). Refuses,
# the reason on stderr and status 1, before anything is launched: a file
# without that line; a block that is not 96 bytes, an id-auth that is not
# 4096 (KVM copies 4096 bytes from what QEMU decoded); a block whose VERSION
# is not 1 or whose POLICY is not this launch's, which the firmware would
# refuse at SNP_LAUNCH_FINISH; an id-auth whose ID_KEY_ALGO is not 1, ECDSA
# P-384 with SHA-384. Offsets: sev-snp-measure 0.0.13's id_block.py, IdBlock
# (LD at 0, VERSION at 80, POLICY at 88) and IdAuth (ID_KEY_ALGO at 0).
# author-key-enabled stays off, QEMU's default: the report's
# AUTHOR_KEY_DIGEST stays zero, and its ID_KEY_DIGEST (what a policy's
# mrsigner_whitelist is matched on) is the SHA-384 of the ID key, which
# snp-create-id-block prints (base64) as id_key_hash.
snp_id_block_args() {
    local file=$1 policy=$2 line block auth tmp le be i
    local re='^id-block=([A-Za-z0-9+/]+=*),id-auth=([A-Za-z0-9+/]+=*)$'
    SNP_ID_BLOCK_OBJECT=""; SNP_ID_BLOCK_DIGEST=""
    if [ ! -r "$file" ]; then echo "no ID block file at ${file}" >&2; return 1; fi
    line=$(head -n 1 "$file" | tr -d '\r')
    if [[ ! "$line" =~ $re ]]; then
        echo "${file}: its first line is not id-block=<base64>,id-auth=<base64>, what snp-create-id-block prints" >&2
        return 1
    fi
    block=${BASH_REMATCH[1]}; auth=${BASH_REMATCH[2]}
    tmp=$(mktemp -d)
    if ! printf '%s' "$block" | base64 -d > "${tmp}/block" 2>/dev/null \
        || ! printf '%s' "$auth" | base64 -d > "${tmp}/auth" 2>/dev/null; then
        rm -rf "$tmp"; echo "${file}: id-block or id-auth is not base64" >&2; return 1
    fi
    if [ "$(( $(wc -c < "${tmp}/block") ))" -ne 96 ] || [ "$(( $(wc -c < "${tmp}/auth") ))" -ne 4096 ]; then
        echo "${file}: an ID block is 96 bytes and its id-auth 4096; these are $(( $(wc -c < "${tmp}/block") )) and $(( $(wc -c < "${tmp}/auth") ))" >&2
        rm -rf "$tmp"; return 1
    fi
    if [ "$(od -v -A n -t x1 -j 80 -N 4 "${tmp}/block" | tr -d ' \n')" != 01000000 ]; then
        rm -rf "$tmp"; echo "${file}: the ID block's VERSION is not 1" >&2; return 1
    fi
    le=$(od -v -A n -t x1 -j 88 -N 8 "${tmp}/block" | tr -d ' \n'); be=""
    for i in 7 6 5 4 3 2 1 0; do be="${be}${le:$((i * 2)):2}"; done
    if [ "$((16#${be}))" -ne "$((policy))" ]; then
        echo "${file}: the ID block's POLICY is 0x${be}, this launch's ${policy}: the firmware would refuse it" >&2
        rm -rf "$tmp"; return 1
    fi
    if [ "$(od -v -A n -t x1 -j 0 -N 4 "${tmp}/auth" | tr -d ' \n')" != 01000000 ]; then
        rm -rf "$tmp"; echo "${file}: the id-auth's ID_KEY_ALGO is not 1 (ECDSA P-384 with SHA-384)" >&2; return 1
    fi
    SNP_ID_BLOCK_DIGEST=$(od -v -A n -t x1 -j 0 -N 48 "${tmp}/block" | tr -d ' \n')
    SNP_ID_BLOCK_OBJECT=",id-block=${block},id-auth=${auth}"
    rm -rf "$tmp"
}

# gpu_passthrough_args ADDR...: GPU_DEVICE_ARGS, the QEMU arguments of a GPU
# image's VFIO functions: one iommufd object, then for the i-th
# function a PCIe root port pci.<10+i> and the function on it - the shape of
# NVIDIA's deployment guide (DU-12302-001 v7.1). One definition for SEV-SNP
# and TDX; the builder's tdx_launch.gpu_device_args writes the same -device
# list.
gpu_passthrough_args() {
    local i=0 a
    GPU_DEVICE_ARGS=(-object iommufd,id=iommufd0)
    for a in "$@"; do
        GPU_DEVICE_ARGS+=(-device "pcie-root-port,id=pci.$((10 + i)),bus=pcie.0,chassis=$((10 + i))"
                          -device "vfio-pci,host=${a},bus=pci.$((10 + i)),iommufd=iommufd0")
        i=$((i + 1))
    done
}

# gpu_vfio_problem ADDR...: nothing and status 0 when QEMU can be handed
# every PCI function through iommufd on this host, as gpu_passthrough_args
# hands them: each one exists, is bound to vfio-pci and has its VFIO
# character device (vfio-dev/vfioN, which iommufd opens as
# /dev/vfio/devices/vfioN); else one line saying why and status 1. Read in
# SYSFS (default /sys). One definition: launch_tdx
# checks a TD's GPUs with it before anything starts, and the tool that
# generates a TDX profile's ACPI tables reads it out of this file to hand
# its QEMU the same functions.
gpu_vfio_problem() {
    local sys=${SYSFS:-/sys} a drv d cdev
    [ $# -gt 0 ] || { echo "no PCI function given"; return 1; }
    for a in "$@"; do
        [ -d "${sys}/bus/pci/devices/${a}" ] \
            || { echo "PCI function ${a} does not exist on this host"; return 1; }
        drv=$(readlink "${sys}/bus/pci/devices/${a}/driver" 2>/dev/null) || drv=""
        drv=${drv##*/}
        [ "$drv" = vfio-pci ] \
            || { echo "PCI function ${a} is bound to '${drv:-no driver}', not vfio-pci: bind it to vfio-pci on this host first (a step of preparing a GPU host)"; return 1; }
        cdev=""
        for d in "${sys}/bus/pci/devices/${a}"/vfio-dev/vfio*; do
            [ -e "$d" ] && cdev=${d##*/}
        done
        [ -n "$cdev" ] \
            || { echo "PCI function ${a} has no VFIO character device (vfio-dev/vfioN): iommufd cannot open it (a kernel without VFIO_DEVICE_CDEV?)"; return 1; }
    done
}

# snp_image_launch_args: SNP_LAUNCH_ARGS, the whole QEMU argument list of a
# SEV-SNP cVM launched from this image, from VCPU_TYPE, VCPUS, OVMF, KERNEL,
# INITRD, APPEND, ROOT_IMG, DATA_IMG, CONSOLE_LOG and PIDFILE, and from
# launch_snp's locals mem_mb, tap, mac, policy, id_block, creds_drive,
# weights_drive, plain_drives and gpu_devices (bash scopes a function's locals
# dynamically: it is called by launch_snp only). weights_drive and
# gpu_devices are empty but for a GPU image, plain_drives but for
# an image with plain volumes, so no other launch
# moves.
# Apart from launch_snp so that the list can be held, byte for byte, by a
# test, as tdx_image_launch_args is for a TD. The shape the profile's
# qemu_args_hint describes: vda = root.img read-only, vdb =
# data.img, in that order.
# The list ends with QEMU_CONFINE_ARGS (qemu_confine_args: -sandbox and
# the run user) and has no -daemonize, which the filter forbids: qemu_start
# backgrounds QEMU. Host-side process options: the launch digest does not
# move.
snp_image_launch_args() {
    SNP_LAUNCH_ARGS=(
        -enable-kvm -cpu "${VCPU_TYPE},+la57,phys-bits=52" -machine q35
        -smp "${VCPUS},maxcpus=255" -m "${mem_mb}M,slots=5,maxmem=$((mem_mb * 2))M" -no-reboot
        -bios "$OVMF"
        -kernel "$KERNEL" -initrd "$INITRD" -append "$APPEND"
        -netdev "tap,id=vmnic,ifname=${tap},script=no,downscript=no"
        -device "virtio-net-pci,disable-legacy=on,iommu_platform=true,netdev=vmnic,romfile=,mac=${mac}"
        -drive "file=${ROOT_IMG},if=none,id=root,format=raw,readonly=on" -device virtio-blk-pci,drive=root,disable-legacy=on,iommu_platform=true
        -drive "file=${DATA_IMG},if=none,id=data,format=raw" -device virtio-blk-pci,drive=data,disable-legacy=on,iommu_platform=true
        "${creds_drive[@]}" "${weights_drive[@]}" ${plain_drives[@]+"${plain_drives[@]}"} "${gpu_devices[@]}"
        -machine confidential-guest-support=sev0,vmport=off
        -object "memory-backend-memfd,id=ram1,size=${mem_mb}M,share=true,prealloc=false"
        -machine memory-backend=ram1
        -object "sev-snp-guest,id=sev0,policy=${policy},cbitpos=51,reduced-phys-bits=1,kernel-hashes=on${id_block}"
        -display none -serial "file:${CONSOLE_LOG}" -pidfile "$PIDFILE"
        "${QEMU_CONFINE_ARGS[@]}"
    )
    [ "${#QEMU_CONFINE_ARGS[@]}" -gt 0 ] || { echo "snp_image_launch_args: QEMU_CONFINE_ARGS empty (qemu_confine_args not run)" >&2; return 1; }
}

launch_snp() {
    # --gpu on an image without GPUs: said here too, before
    # anything is measured or launched, as at the top of this script.
    if [ "${GPU_PASS:-0}" = 1 ] && [ "${MANIFEST_VERSION:-1}" != 2 ]; then
        die "--gpu: the profile of image ${IMAGE_ID:-?} lists no GPU (manifest version ${MANIFEST_VERSION:-1})"
    fi
    local qemu="${QEMU:-${AMDSEV_DIR}/usr/local/bin/qemu-system-x86_64}"
    local br=br-snp tap mac="${GUEST_MAC:-52:54:00:0d:1a:9e}" policy="${SNP_POLICY:-0x30000}"
    tap=$(snp_tap_name) || die "GUEST_TAP: not an interface name"
    # The number is checked as a number BEFORE any
    # arithmetic. bash evaluates a string in $(( )) as an expression, so a
    # manifest's "a[$(cmd)]G" ran cmd as root here; the manifest reader
    # refuses it too, and this function does not rest on that.
    local mem_mb mem_n="${MEMORY%?}"
    case "$mem_n" in
        ''|0*|*[!0-9]*|????????*) die "profile memory is not <N>G or <N>M (a decimal number of at most 7 digits, no leading zero)" ;;
    esac
    case "$MEMORY" in
        *[Gg]) mem_mb=$(( mem_n * 1024 )) ;;
        *[Mm]) mem_mb=$mem_n ;;
        *)     die "profile memory is neither <N>G nor <N>M" ;;
    esac
    # sev-snp-measure's default guest features, and QEMU's for this launch,
    # are 0x1 (SNPActive): measurements match with
    # them. Another value needs --guest-features and a QEMU that sets it.
    [ "$SEV_FEATURES" = 1 ] || die "profile ${PROFILE}: sev_features ${SEV_FEATURES}; this script launches 1 only"
    [ -n "$VCPU_TYPE" ] || die "profile ${PROFILE} has no snp.vcpu_type"

    if [ -z "${PYTHON:-}" ] && [ -x /opt/snp-measure/bin/python ]; then PATH="/opt/snp-measure/bin:${PATH}"; fi
    command -v sev-snp-measure >/dev/null || die "sev-snp-measure is not installed (pip install sev-snp-measure==0.0.13, or the SDK's image extra)"
    local measurement
    measurement=$(sev-snp-measure --mode snp --vcpus="$VCPUS" --vcpu-type="$VCPU_TYPE" --ovmf="$OVMF" \
        --kernel="$KERNEL" --initrd="$INITRD" --append="$APPEND" --output-format=hex) \
        || die "sev-snp-measure could not compute the measurement"
    say "measurement ${measurement}"
    if [ "$measurement" = "$EXPECTED" ]; then
        ok "equal to the manifest's expected_measurement"
    else
        bad "the manifest expects ${EXPECTED}"
        die "this launch is not the measurement the image was built and registered for" 1
    fi
    # An ID block, only when one is given: checked against this
    # launch's measurement and policy before anything is launched, in
    # --measure too, so a block can be checked without booting.
    local id_block=""
    if [ -n "$ID_BLOCK_FILE" ]; then
        snp_id_block_args "$ID_BLOCK_FILE" "$policy" || die "--id-block ${ID_BLOCK_FILE}: refused (the reason is above)"
        [ "$SNP_ID_BLOCK_DIGEST" = "$measurement" ] \
            || die "--id-block ${ID_BLOCK_FILE} is for the launch digest ${SNP_ID_BLOCK_DIGEST:0:16}…, and this launch measures ${measurement:0:16}…: the firmware would refuse it at SNP_LAUNCH_FINISH"
        id_block=$SNP_ID_BLOCK_OBJECT
        ok "ID block for this measurement and policy ${policy}: the report will carry its ID key's digest"
    fi
    [ "$MODE" = measure ] && exit 0

    ! RUNNING_PID=$(qemu_guest_pid "$PIDFILE") || die "a guest of ${OUT} is already running (pid ${RUNNING_PID}, launched with -pidfile ${PIDFILE}); stop it first: $0 ${OUT} --stop"
    [ -x "$qemu" ] || die "no QEMU at ${qemu} (QEMU=)"
    "$qemu" -object sev-snp-guest,help 2>&1 | grep -q kernel-hashes || die "this QEMU has no kernel-hashes"
    [ -z "$id_block" ] || "$qemu" -object sev-snp-guest,help 2>&1 | grep -q id-block \
        || die "this QEMU's sev-snp-guest object has no id-block property (QEMU 9.1 and later have it)"
    if [ "${GPU_PASS:-0}" = 1 ] && ! "$qemu" -object iommufd,help >/dev/null 2>&1; then
        die "--gpu: this QEMU has no iommufd object, through which the GPUs are passed"
    fi
    ip link show "$br" >/dev/null 2>&1 || die "no ${br}: create this host bridge first (a SEV-SNP guest is put on it; the SNP host's network setup makes it)"
    # The enrolment credential's disk: a tar of the one file,
    # read-only, third and last. Only when one is given: SEV-SNP measures no
    # device, so its absence changes nothing the report covers.
    local creds_drive=() weights_drive=() gpu_devices=() plain_drives=() pv
    if [ "${MANIFEST_VERSION:-1}" = 2 ] || [ "${MANIFEST_VERSION:-1}" = 3 ]; then
        # A GPU image, or a version-3 one: the credential's
        # drive at every launch, its tar or zeros, so that weights.img is
        # never /dev/vdc, where the /init reads the credential.
        trap shred_creds EXIT
        tdx_creds_image "$CREDENTIAL"
        creds_drive=(-drive "file=${CREDS_IMG},if=none,id=creds,format=raw,readonly=on"
                     -device virtio-blk-pci,drive=creds,disable-legacy=on,iommu_platform=true)
        weights_drive=(-drive "file=${WEIGHTS_IMG},if=none,id=weights,format=raw"
                       -device virtio-blk-pci,drive=weights,disable-legacy=on,iommu_platform=true,serial=occam-weights)
        if [ -n "$CREDENTIAL" ]; then
            say "enrolment credential attached as the third, read-only disk; the weights volume fourth"
        else
            say "no --enrolment-credential: the third disk holds zeros, and the VM enrols without one, which a tenant that requires one refuses; the weights volume fourth"
        fi
        if [ "${MANIFEST_VERSION:-1}" = 3 ]; then
            say "WARNING --weights-cpu-dev image: its weights key is released on a CPU result (development only); no GPU"
        elif [ "${GPU_PASS:-0}" = 1 ]; then
            # shellcheck disable=SC2086
            gpu_passthrough_args $GPU_VFIO
            gpu_devices=("${GPU_DEVICE_ARGS[@]}")
            say "GPUs: ${GPU_COUNT} VFIO function(s) ${GPU_VFIO}, through iommufd"
        else
            say "launched without its ${GPU_COUNT} VFIO functions (no --gpu): its initramfs attests the CPU alone under its composite type (a CPU-only result, which opens the root and /data); the running system's agent finds no GPU through NVML and attests nothing, so the weights stay locked"
        fi
    elif [ -n "${PLAIN_VOLUMES:-}" ]; then
        # Plain volumes: the credential's drive at every launch, its
        # tar or zeros, as for a GPU image: without it the first plain volume
        # would be /dev/vdc, where the /init reads the credential. Then one
        # disk per volume, found in the guest by its serial, never by its
        # position. NOT encrypted: this host reads and writes them.
        trap shred_creds EXIT
        tdx_creds_image "$CREDENTIAL"
        creds_drive=(-drive "file=${CREDS_IMG},if=none,id=creds,format=raw,readonly=on"
                     -device virtio-blk-pci,drive=creds,disable-legacy=on,iommu_platform=true)
        for pv in $PLAIN_VOLUMES; do
            case "$pv" in ''|[!a-z]*|*[!a-z0-9]*|????????????*) die "plain volume '${pv}': not a volume's name" ;; esac
            plain_drives+=(-drive "file=${OUT}/plain-${pv}.img,if=none,id=pv-${pv},format=raw"
                           -device "virtio-blk-pci,drive=pv-${pv},disable-legacy=on,iommu_platform=true,serial=occam-pv-${pv}")
        done
        if [ -n "$CREDENTIAL" ]; then
            say "enrolment credential attached as the third, read-only disk"
        else
            say "no --enrolment-credential: the third disk holds zeros, and the VM enrols without one, which a tenant that requires one refuses"
        fi
        say "plain volumes (NOT encrypted, no integrity: this host reads and writes them): ${PLAIN_VOLUMES}"
    elif [ -n "$CREDENTIAL" ]; then
        trap shred_creds EXIT
        creds_tar "$CREDENTIAL"
        truncate -s "%512" "$CREDS_IMG"
        creds_drive=(-drive "file=${CREDS_IMG},if=none,id=creds,format=raw,readonly=on"
                     -device virtio-blk-pci,drive=creds,disable-legacy=on,iommu_platform=true)
        say "enrolment credential attached as a third, read-only disk"
    else
        say "no --enrolment-credential: the VM enrols without one, which a tenant that requires one refuses"
    fi
    say "network: nothing here serves DHCP on ${br}: an image built with --net dhcp needs a DHCP server there, or gets no lease (see --help)"
    ip link show "$tap" >/dev/null 2>&1 || { ip tuntap add dev "$tap" mode tap; ip link set "$tap" master "$br"; }
    ip link set "$tap" up

    : > "$CONSOLE_LOG"
    qemu_run_user_for img "$PIDFILE" || die "the QEMU run user: no slot (above)"
    qemu_run_user_ensure || die "the QEMU run user: refused (above)"
    qemu_confine_args "$qemu" || die "QEMU's confinement: refused (above)"
    snp_image_launch_args || die "the cVM's QEMU arguments could not be built"
    [ "${GPU_PASS:-0}" != 1 ] || QEMU_MEMLOCK=unlimited
    qemu_start "${OUT}/qemu.log" "$qemu" "${SNP_LAUNCH_ARGS[@]}" || die "QEMU did not start (its messages above)" 1
}

# ------------------------------------------------------------------ TDX
# RTMR0 measures the ACPI tables QEMU builds once the firmware has enumerated
# PCI: they depend on every device and its PCI slot, not on what the disks
# hold. So a TD launched from an image has ONE device list, below, and a
# profile's three ACPI digests are those of a launch with that list or of no
# launch of an image at all.
#
# The backing files are not in the tables: raw or qcow2, read-only or
# writable, a drive measures the same.
#
# The enrolment credential's drive follows data.img at EVERY
# launch - the credential's tar, or zeros, an empty archive - so a TD's
# measurement depends neither on whether a credential was given nor on which:
# a disk's content is not measured. That is another device list, so other
# tables: the profile records the list its digests were generated with
# (tdx.devices, written by the tool that generates a profile's ACPI tables,
# from tdx_image_devices and tdx_device_list below, which it reads out of this
# file with tdx_machine_args), and a profile generated for another list is
# refused before anything is launched.

# The credential's drive, one size with a credential and without.
TDX_CREDS_SIZE=65536

# tdx_machine_args FOR MEMORY VCPUS FIRMWARE SERIAL QGS_JSON [BOOT_ARG…]: the
# machine a TD runs on, as QEMU arguments, in two arrays: TDX_HEAD_ARGS
# (-accel, -m, -smp) and TDX_MACHINE_ARGS (from -cpu to -serial, the boot
# arguments given in their place after -bios). Two arrays so that another
# launcher can keep its -name between them.
#
# The one definition of what RTMR0 measures besides the devices:
# the vCPUs, the memory, the CPU model, the machine options, the firmware,
# and -nodefaults -vga none, which decide what QEMU adds by itself. Written
# in several places, a change to one would move a TD's RTMR0 away
# from the ACPI blobs of the others with nothing to say so. launch_tdx
# (tdx_image_launch_args below) launches with it, and the tool that
# generates a profile's ACPI tables reads it out of this file. Tests hold
# the argument lists byte for byte: a change here moves every TD's
# RTMR0 and every profile's ACPI digests, and is made in those tests too.
#   FOR td      a TD: the tdx-guest object, whose quote-generation-socket is
#               QGS_JSON, and confidential-guest-support=tdx
#   FOR tables  tdx-acpi-tables.sh's QEMU, which runs without TDX: the same
#               machine minus TDX, with what a TD implies made explicit: a TD
#               turns SMM and the legacy PIC off when they are `auto`
#               (target/i386/kvm/tdx.c). Measured: without
#               smm=off,pic=off the FADT kept its SMI command port (0xb2), the
#               MADT its PCAT_COMPAT flag, and the tables blob missed RTMR0's
#               event. QGS_JSON is not used.
tdx_machine_args() {
    local for=$1 mem=$2 vcpus=$3 fw=$4 serial=$5 qgs=$6 tdx_guest=() tdx_machine="" implied=""
    shift 6
    case "$for" in
        td)     tdx_guest=(-object "{\"qom-type\":\"tdx-guest\",\"id\":\"tdx\",\"quote-generation-socket\":${qgs}}")
                tdx_machine=",confidential-guest-support=tdx" ;;
        tables) implied=",smm=off,pic=off" ;;
        *)      echo "tdx_machine_args: td or tables, not '${for}'" >&2; return 1 ;;
    esac
    TDX_HEAD_ARGS=(-accel kvm -m "$mem" -smp "$vcpus")
    TDX_MACHINE_ARGS=(-cpu host,-avx10 "${tdx_guest[@]}" -object "memory-backend-ram,id=mem0,size=${mem}"
                      -machine "q35,kernel_irqchip=split${tdx_machine},memory-backend=mem0,hpet=off${implied}"
                      -bios "$fw" "$@" -nographic -nodefaults -vga none -serial "$serial")
}

# tdx_image_devices ROOT DATA CREDS [WEIGHTS [ADDR...]]: TDX_DEVICE_ARGS, the
# NIC and the three drives of a TD launched from an image, as QEMU arguments,
# in order. The one definition of that list: launch_tdx launches with it, and
# the tool that generates a profile's ACPI digests generates them with it. A GPU image adds its weights volume and, when
# given, its VFIO functions (gpu_passthrough_args, which the caller defines
# too): with three arguments the list is the one of every image before.
tdx_image_devices() {
    TDX_DEVICE_ARGS=(
        -device virtio-net-pci,netdev=nic0 -netdev user,id=nic0
        -drive "file=${1},if=none,id=root,format=raw,readonly=on" -device virtio-blk-pci,drive=root
        -drive "file=${2},if=none,id=data,format=raw" -device virtio-blk-pci,drive=data
        -drive "file=${3},if=none,id=creds,format=raw,readonly=on" -device virtio-blk-pci,drive=creds
    )
    if [ -n "${4:-}" ]; then
        TDX_DEVICE_ARGS+=(-drive "file=${4},if=none,id=weights,format=raw"
                          -device virtio-blk-pci,drive=weights,serial=occam-weights)
        if [ $# -gt 4 ]; then
            gpu_passthrough_args "${@:5}"
            TDX_DEVICE_ARGS+=("${GPU_DEVICE_ARGS[@]}")
        fi
    fi
}

# tdx_device_list ARG…: the argument of each -device of a QEMU argument
# list, in order, space-separated - what a profile's tdx.devices records:
# each device with its options, since an option can move a PCI slot or add
# AML (an addr=, an acpi-index=) as surely as one more device can.
tdx_device_list() {
    local out="" next=0 a
    for a in "$@"; do
        if [ "$next" = 1 ]; then out="${out:+${out} }${a}"; fi
        next=0
        [ "$a" = -device ] && next=1
    done
    printf '%s\n' "$out"
}

# tdx_devices_problem RECORDED LAUNCHED: why a profile whose ACPI digests were
# generated with the devices RECORDED (its tdx.devices, space-separated) does
# not describe a launch with the devices LAUNCHED; nothing when they are the
# same list. Profile name in PROFILE.
tdx_devices_problem() {
    [ "$1" != "$2" ] || return 0
    printf '%s\n' "profile ${PROFILE}: its ACPI digests were generated with the devices '${1:-none recorded}', and this script launches '${2}', the enrolment credential's drive attached at every launch: RTMR0 would not be the registered value. The profile's ACPI digests must be generated again on this host for that device list (the TDX host's operator generates a launch profile), then the image built and registered again under the profile it writes"
}

# tdx_creds_image [FILE]: CREDS_IMG, TDX_CREDS_SIZE bytes either way - the
# tar of FILE (creds_tar), or zeros when no credential is given, which the
# /init reads as an empty archive.
tdx_creds_image() {
    if [ -n "${1:-}" ]; then
        creds_tar "$1"
        [ "$(stat -c %s "$CREDS_IMG")" -le "$TDX_CREDS_SIZE" ] \
            || die "the credential's tar is larger than ${TDX_CREDS_SIZE} bytes: not an enrolment credential"
    else
        rm -f "$CREDS_IMG"
        ( umask 077; : > "$CREDS_IMG" )
    fi
    truncate -s "$TDX_CREDS_SIZE" "$CREDS_IMG"
}

# tdx_net_mode: a TD's network. GUEST_NET unset or
# "user": QEMU user networking, every TD's launch before that day
# (TDX_NET_TAP empty: nothing moves). "tap": a tap of its own (GUEST_TAP) on
# the host bridge GUEST_BRIDGE, with a MAC of its own (GUEST_MAC), the three
# required, each an interface name or a unicast MAC of lower-case hex; sets
# TDX_NET_TAP, TDX_NET_MAC and TDX_NET_BRIDGE. Anything else is refused, the
# reason on stderr, status 1. GUEST_TAP and GUEST_MAC alone (a SEV-SNP
# launch's) change nothing for a TD.
tdx_net_mode() {
    TDX_NET_TAP=""; TDX_NET_MAC=""; TDX_NET_BRIDGE=""
    case "${GUEST_NET:-user}" in
        user) return 0 ;;
        tap)  ;;
        *)    echo "GUEST_NET '${GUEST_NET}': user (the default, QEMU user networking) or tap" >&2; return 1 ;;
    esac
    local tap=${GUEST_TAP:-} br=${GUEST_BRIDGE:-} mac=${GUEST_MAC:-} name='^[A-Za-z0-9_.-]{1,15}$'
    if [[ ! "$tap" =~ $name ]]; then
        echo "GUEST_NET=tap: GUEST_TAP '${tap}' is not an interface name (1 to 15 of A-Z a-z 0-9 . _ -)" >&2; return 1
    fi
    if [[ ! "$br" =~ $name ]]; then
        echo "GUEST_NET=tap: GUEST_BRIDGE '${br}' is not an interface name: the host bridge the TD's tap joins" >&2; return 1
    fi
    if [ "$tap" = "$br" ]; then
        echo "GUEST_NET=tap: GUEST_TAP and GUEST_BRIDGE are one name, '${tap}'" >&2; return 1
    fi
    if [[ ! "$mac" =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){5}$ ]] || (( 16#${mac:0:2} & 1 )); then
        echo "GUEST_NET=tap: GUEST_MAC '${mac}' is not a unicast MAC of six lower-case hex octets: two TDs on one bridge need two MACs" >&2; return 1
    fi
    TDX_NET_TAP=$tap; TDX_NET_MAC=$mac; TDX_NET_BRIDGE=$br
}

# tdx_tap_netdev: TDX_DEVICE_ARGS with the NIC's backend, `-netdev
# user,id=nic0`, replaced by the tap TDX_NET_TAP, and the NIC given
# TDX_NET_MAC through -global: the -device list, the one a
# profile's tdx.devices records, stays the list tdx_image_devices wrote.
# Refused (status 1) when the list has no `-netdev user,id=nic0`.
tdx_tap_netdev() {
    local out=() i=0 n=${#TDX_DEVICE_ARGS[@]} swapped=0
    while [ "$i" -lt "$n" ]; do
        if [ "${TDX_DEVICE_ARGS[$i]}" = -netdev ] && [ $((i + 1)) -lt "$n" ] \
            && [ "${TDX_DEVICE_ARGS[$((i + 1))]}" = user,id=nic0 ]; then
            out+=(-netdev "tap,id=nic0,ifname=${TDX_NET_TAP},script=no,downscript=no"
                  -global "virtio-net-pci.mac=${TDX_NET_MAC}")
            i=$((i + 2)); swapped=1; continue
        fi
        out+=("${TDX_DEVICE_ARGS[$i]}"); i=$((i + 1))
    done
    [ "$swapped" = 1 ] || { echo "tdx_tap_netdev: no -netdev user,id=nic0 in the device list" >&2; return 1; }
    TDX_DEVICE_ARGS=("${out[@]}")
}

# tdx_hostfwd_mode: a TD's forwarded port (the public demo's TD
# relay). GUEST_HOSTFWD unset or empty: nothing forwarded (TDX_NET_HOSTFWD
# empty: nothing moves). Else a decimal port of 1024 to 65535 without a
# leading zero, on QEMU user networking only (refused after tdx_net_mode chose
# a tap); sets TDX_NET_HOSTFWD. Anything else is refused, the reason on
# stderr, status 1.
TDX_HOSTFWD_GUEST_PORT=8080
tdx_hostfwd_mode() {
    TDX_NET_HOSTFWD=""
    local port=${GUEST_HOSTFWD:-}
    [ -n "$port" ] || return 0
    if [ -n "${TDX_NET_TAP:-}" ]; then
        echo "GUEST_HOSTFWD: QEMU user networking's, not GUEST_NET=tap's (a tap's TD is reached on its bridge)" >&2; return 1
    fi
    if [[ ! "$port" =~ ^[1-9][0-9]{3,4}$ ]] || [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then
        echo "GUEST_HOSTFWD '${port}': a host port of 1024 to 65535, forwarded from 127.0.0.1 to the TD's ${TDX_HOSTFWD_GUEST_PORT}" >&2; return 1
    fi
    TDX_NET_HOSTFWD=$port
}

# tdx_hostfwd_netdev: TDX_DEVICE_ARGS with the NIC's backend, `-netdev
# user,id=nic0`, given the forward of the host's 127.0.0.1:TDX_NET_HOSTFWD to
# the TD's TDX_HOSTFWD_GUEST_PORT: the -device list, the one a
# profile's tdx.devices records, stays the list tdx_image_devices wrote.
# Refused (status 1) when the list has no `-netdev user,id=nic0`.
tdx_hostfwd_netdev() {
    local out=() i=0 n=${#TDX_DEVICE_ARGS[@]} swapped=0
    while [ "$i" -lt "$n" ]; do
        if [ "${TDX_DEVICE_ARGS[$i]}" = -netdev ] && [ $((i + 1)) -lt "$n" ] \
            && [ "${TDX_DEVICE_ARGS[$((i + 1))]}" = user,id=nic0 ]; then
            out+=(-netdev "user,id=nic0,hostfwd=tcp:127.0.0.1:${TDX_NET_HOSTFWD}-:${TDX_HOSTFWD_GUEST_PORT}")
            i=$((i + 2)); swapped=1; continue
        fi
        out+=("${TDX_DEVICE_ARGS[$i]}"); i=$((i + 1))
    done
    [ "$swapped" = 1 ] || { echo "tdx_hostfwd_netdev: no -netdev user,id=nic0 in the device list" >&2; return 1; }
    TDX_DEVICE_ARGS=("${out[@]}")
}

# tdx_tap_up: the tap TDX_NET_TAP made (when missing), put on the bridge
# TDX_NET_BRIDGE and brought up. A tap of that name
# left by an earlier launch is put on the bridge again, never trusted to be
# there. Status 1, the reason on stderr, when the bridge is missing or a step
# fails.
tdx_tap_up() {
    ip link show "$TDX_NET_BRIDGE" >/dev/null 2>&1 \
        || { echo "no bridge ${TDX_NET_BRIDGE} on this host (GUEST_BRIDGE)" >&2; return 1; }
    if ! ip link show "$TDX_NET_TAP" >/dev/null 2>&1; then
        ip tuntap add dev "$TDX_NET_TAP" mode tap || { echo "ip tuntap add ${TDX_NET_TAP} failed" >&2; return 1; }
    fi
    ip link set "$TDX_NET_TAP" master "$TDX_NET_BRIDGE" \
        || { echo "ip link set ${TDX_NET_TAP} master ${TDX_NET_BRIDGE} failed" >&2; return 1; }
    ip link set "$TDX_NET_TAP" up || { echo "ip link set ${TDX_NET_TAP} up failed" >&2; return 1; }
}

# tdx_image_launch_args QGS_JSON: TDX_LAUNCH_ARGS, the whole QEMU argument list
# of a TD launched from this image: tdx_machine_args' machine with the image's
# kernel, initrd and command line, then tdx_image_devices' NIC and drives (no
# port forwarded), then the pidfile, from MEMORY, VCPUS, OVMF, KERNEL,
# INITRD, APPEND, CONSOLE_LOG, ROOT_IMG, DATA_IMG, CREDS_IMG and PIDFILE; for
# a GPU image WEIGHTS_IMG and, with --gpu (GPU_PASS=1), GPU_VFIO
# too; both unset or empty for any other image, whose list does not move.
# Apart from launch_tdx so that the list can be held, byte for byte, by a
# test.
tdx_image_launch_args() {
    tdx_machine_args td "$MEMORY" "$VCPUS" "$OVMF" "file:${CONSOLE_LOG}" "$1" \
        -kernel "$KERNEL" -initrd "$INITRD" -append "$APPEND" || return 1
    local gpu_addrs=""
    [ "${GPU_PASS:-0}" != 1 ] || gpu_addrs=${GPU_VFIO:-}
    # shellcheck disable=SC2086
    tdx_image_devices "$ROOT_IMG" "$DATA_IMG" "$CREDS_IMG" ${WEIGHTS_IMG:+"$WEIGHTS_IMG"} $gpu_addrs
    # GUEST_NET=tap (tdx_net_mode): the NIC's backend only.
    if [ -n "${TDX_NET_TAP:-}" ]; then tdx_tap_netdev || return 1; fi
    # GUEST_HOSTFWD (tdx_hostfwd_mode): the NIC's backend only.
    if [ -n "${TDX_NET_HOSTFWD:-}" ]; then tdx_hostfwd_netdev || return 1; fi
    # QEMU_CONFINE_ARGS in place of -daemonize, as
    # in snp_image_launch_args; RTMR0 is the device list's, unchanged.
    [ "${#QEMU_CONFINE_ARGS[@]}" -gt 0 ] || { echo "tdx_image_launch_args: QEMU_CONFINE_ARGS empty (qemu_confine_args not run)" >&2; return 1; }
    TDX_LAUNCH_ARGS=("${TDX_HEAD_ARGS[@]}" "${TDX_MACHINE_ARGS[@]}" "${TDX_DEVICE_ARGS[@]}"
                     -pidfile "$PIDFILE" "${QEMU_CONFINE_ARGS[@]}")
}

# qgs_socket_json QGS_CONF: the quote-generation-socket QEMU must be given
# for the transport qgs.conf names - vsock when a `port = N` line is not
# commented out, the Unix socket otherwise (QGS's default). Its body is
# byte for byte the TDX lab script's, which the image test holds; carried
# here so that this script needs no file beside it, and never read from one.
qgs_socket_json() {
    local p=""
    [ -f "$1" ] && p=$(sed -n -E 's/^[[:space:]]*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$1" | head -n 1 || true)
    if [ -n "$p" ]; then
        printf '{"type":"vsock","cid":"2","port":"%s"}' "$p"
    else
        printf '{"type":"unix","path":"%s"}' "$QGS_SOCKET"
    fi
}

launch_tdx() {
    local qemu="${QEMU:-qemu-system-x86_64}"
    local qgs_conf=/etc/qgs.conf
    # The network: QEMU user networking unless GUEST_NET=tap,
    # checked before anything is printed or launched.
    tdx_net_mode || die "GUEST_NET: refused (the reason is above)"
    tdx_hostfwd_mode || die "GUEST_HOSTFWD: refused (the reason is above)"
    # A TD's devices are in its measured ACPI tables, and no TDX
    # profile lists a plain volume's disk (the builder refuses it too).
    [ -z "${PLAIN_VOLUMES:-}" ] || die "plain volumes (${PLAIN_VOLUMES}) are for a SEV-SNP image: a TD's devices are measured"
    # The device list first, before --measure prints anything: the manifest's
    # expected measurement holds for the profile's device list only. A GPU
    # image's weights volume and, with --gpu, its GPUs are in it.
    local gpu_addrs=""
    [ "${GPU_PASS:-0}" != 1 ] || gpu_addrs=${GPU_VFIO:-}
    # shellcheck disable=SC2086
    tdx_image_devices "$ROOT_IMG" "$DATA_IMG" "$CREDS_IMG" ${WEIGHTS_IMG:+"$WEIGHTS_IMG"} $gpu_addrs
    local want why
    want=$(tdx_device_list "${TDX_DEVICE_ARGS[@]}")
    why=$(tdx_devices_problem "$TDX_DEVICES" "$want")
    [ -z "$why" ] || die "$why"
    # TDX: the measurement is not recomputed here; occam-image verify does it
    # with the builder's tdx_launch. MRTD and RTMR0 come from the firmware, the
    # memory and the profile's ACPI digests, RTMR1 and RTMR2 from the
    # artefacts, just checked against the manifest.
    say "expected TD measurement (manifest, computed by the builder): ${EXPECTED}"
    say "  its RTMR0 holds for the devices ${want}; only the TD's quote confirms it, by the keys being released"
    if [ -n "$TDX_NET_TAP" ]; then
        say "  network: GUEST_NET=tap, tap ${TDX_NET_TAP} on ${TDX_NET_BRIDGE}, MAC ${TDX_NET_MAC}: the same devices, another netdev backend, RTMR0 expected unchanged"
    fi
    if [ -n "$TDX_NET_HOSTFWD" ]; then
        say "  network: GUEST_HOSTFWD, this host's 127.0.0.1:${TDX_NET_HOSTFWD} forwarded to the TD's ${TDX_HOSTFWD_GUEST_PORT}: the same devices, another netdev backend, RTMR0 expected unchanged (not observed)"
    fi
    [ "$MODE" = measure ] && exit 0

    ! RUNNING_PID=$(qemu_guest_pid "$PIDFILE") || die "a guest of ${OUT} is already running (pid ${RUNNING_PID}, launched with -pidfile ${PIDFILE}); stop it first: $0 ${OUT} --stop"
    command -v "$qemu" >/dev/null || die "no ${qemu} (package qemu-system-x86, or QEMU=)"
    # The ACPI tables are QEMU's: another QEMU build, other tables, another RTMR0.
    local have
    have=$(dpkg-query -W -f '${Version}' qemu-system-x86 2>/dev/null || true)
    [ "$have" = "$TDX_QEMU" ] || die "QEMU package ${have:-<none>} is not profile ${PROFILE}'s ${TDX_QEMU}: its ACPI tables, and so RTMR0, would differ"
    [ "$(cat /sys/module/kvm_intel/parameters/tdx 2>/dev/null)" = Y ] \
        || die "kvm_intel has no tdx=Y: this host does not launch TDs (occam-host audit says what is missing)"
    if [ "${GPU_PASS:-0}" = 1 ] && ! "$qemu" -object iommufd,help >/dev/null 2>&1; then
        die "--gpu: this QEMU has no iommufd object, through which the GPUs are passed"
    fi
    # The GPUs themselves: each on vfio-pci with its
    # VFIO character device, before anything starts, so that a refusal names
    # its function rather than QEMU's bind error.
    if [ "${GPU_PASS:-0}" = 1 ]; then
        local gpu_why
        # shellcheck disable=SC2086
        gpu_why=$(gpu_vfio_problem ${GPU_VFIO:-}) || die "--gpu: ${gpu_why}"
    fi
    # GUEST_NET=tap: the TD's tap on the named bridge.
    if [ -n "$TDX_NET_TAP" ]; then
        tdx_tap_up || die "GUEST_NET=tap: the tap ${TDX_NET_TAP} is not up on ${TDX_NET_BRIDGE} (the reason is above)"
        say "network: tap ${TDX_NET_TAP} on ${TDX_NET_BRIDGE}, MAC ${TDX_NET_MAC}; the bridge's DHCP or routing is this host's"
    fi
    # The reading of qgs.conf is this script's own (qgs_socket_json, above),
    # so that the packaged copy launches a TD wherever it was written.
    local qgs_json
    qgs_json=$(qgs_socket_json "$qgs_conf")
    say "QGS ${qgs_json} (from ${qgs_conf})"

    # The credential's drive: its tar, or zeros - TDX_CREDS_SIZE
    # bytes either way, read-only, third and last.
    trap shred_creds EXIT
    tdx_creds_image "$CREDENTIAL"
    if [ -n "$CREDENTIAL" ]; then
        say "enrolment credential attached as the third, read-only disk"
    else
        say "no --enrolment-credential: the third disk holds zeros, and the TD enrols without one, which a tenant that requires one refuses"
    fi

    : > "$CONSOLE_LOG"
    # A TD's machine (tdx_machine_args, one definition), with the
    # image's devices, and no forwarded
    # port. -m and -smp are the profile's, as the ACPI generation used them.
    qemu_run_user_for img "$PIDFILE" || die "the QEMU run user: no slot (above)"
    qemu_run_user_ensure || die "the QEMU run user: refused (above)"
    qemu_socket_access "$qgs_json" || die "the QGS socket: refused (above)"
    qemu_confine_args "$qemu" || die "QEMU's confinement: refused (above)"
    tdx_image_launch_args "$qgs_json" || die "the TD's QEMU arguments could not be built"
    [ "${GPU_PASS:-0}" != 1 ] || QEMU_MEMLOCK=unlimited
    qemu_start "${OUT}/qemu.log" "$qemu" "${TDX_LAUNCH_ARGS[@]}" || die "QEMU did not start (its messages above)" 1
}

case "$TEE" in
    SEV_SNP) [ -z "${GUEST_HOSTFWD:-}" ] || die "GUEST_HOSTFWD is a TD's on QEMU user networking: a SEV-SNP guest is on its own tap of br-snp"
             launch_snp ;;
    TDX)     [ -z "$ID_BLOCK_FILE" ] || die "--id-block is SEV-SNP's: a TD has no ID block"
             launch_tdx ;;
esac
ok "launched (pid $(cat "$PIDFILE"), console ${CONSOLE_LOG})"

# ------------------------------------------------------------------ outcome
# The full verity check reads the whole root before anything mounts, so a
# large root takes minutes: TIMEOUT (default 900 s). The credential's disk is
# read once, by the /init, and goes once an outcome is known (shred_creds,
# armed before it was written).
DEADLINE=$(( $(date +%s) + TIMEOUT ))
while :; do
    if grep -q "occam-init: switch_root" "$CONSOLE_LOG" 2>/dev/null; then
        grep "occam-init:" "$CONSOLE_LOG" | sed 's/^/  /'
        ok "the guest verified its root, unlocked /data and switched to the image's /sbin/init"
        exit 0
    fi
    if grep -q "occam-init: FATAL" "$CONSOLE_LOG" 2>/dev/null || ! running; then
        grep "occam-init:" "$CONSOLE_LOG" | sed 's/^/  /' || tail -n 30 "$CONSOLE_LOG"
        bad "the guest stopped before switch_root: its disks stay locked"
        exit 1
    fi
    [ "$(date +%s)" -lt "$DEADLINE" ] || { bad "no outcome within ${TIMEOUT} s; last console lines:"; tail -n 30 "$CONSOLE_LOG"; exit 1; }
    sleep 3
done
