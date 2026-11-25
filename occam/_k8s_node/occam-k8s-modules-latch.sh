#!/bin/sh
# The k8s-node recipe's module latch (oCCAM lot K8S-9, K8S-HARD-03), run once
# per boot by occam-k8s-modules-latch.service before k3s starts: it loads
# the modules a node needs (modules.conf, measured with the root), then sets
# kernel.modules_disabled=1, which no write can undo until the next boot, and
# reads it back. A module the kernel loads later is one nobody measured; none
# can be loaded once the latch holds. POSIX sh; measured with the node's
# dm-verity root. Written 2026-10-17; never run on a node.
#
# Why the list: this runs before k3s starts (never after it: k3s's READY
# waits on the untrusted Kubernetes server), so every module k3s loads at
# start (pkg/agent/syssetup/setup.go:33-43 at v1.37.1+k3s1), and every one
# the CNI, kube-proxy's rules and the network policy controller load when
# they first need one (a VXLAN interface, a Service's NAT rules, an ipset),
# is loaded here first; k3s's own modprobe then finds its modules loaded. The list is composed from those sources, not captured on a
# node: K8S-3 compares it with the "modules at the latch" line this prints
# and with lsmod after a Service with two endpoints and a NetworkPolicy. A
# module that fails to load is a WARN and the latch is set anyway: the node
# then lacks that module, which fails closed (the feature it serves does not
# work), never open.
#
# If the value does not read back 1 after the write, the node powers off with
# a FATAL line on its console, as the fence and the image's /init do on every
# failure: a node that cannot latch its modules does not run pods.
#
# The environment overrides below exist for the recipe's tests only (as the
# fence's and the storage step's); the unit sets none.
LIST=${OCCAM_K8S_MODULES_LIST:-/etc/occam-k8s/modules.conf}
DISABLED=${OCCAM_K8S_MODULES_DISABLED:-/proc/sys/kernel/modules_disabled}
MODPROBE=${OCCAM_K8S_MODPROBE:-modprobe}
PROC_MODULES=${OCCAM_K8S_PROC_MODULES:-/proc/modules}
POWEROFF=${OCCAM_K8S_POWEROFF:-systemctl poweroff --force --force}

set -f

say() { printf 'occam-k8s-modules-latch: %s\n' "$*"; }

latch() {
    if [ ! -e "$DISABLED" ]; then
        say "no module support in this kernel ($DISABLED absent): nothing to latch"
        exit 0
    fi
    if [ "$(cat "$DISABLED" 2>/dev/null)" = 1 ]; then
        say "already latched (kernel.modules_disabled=1): nothing loaded"
        exit 0
    fi
    loaded=0
    failed=""
    if [ -f "$LIST" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            line=${line%%#*}
            # shellcheck disable=SC2086 # split on blanks, globbing off (set -f)
            set -- $line
            [ "$#" -eq 0 ] && continue
            if [ "$#" -ne 1 ]; then
                say "WARN: not a module name, not loaded: $line"
                continue
            fi
            m=$1
            case "$m" in
                *[!A-Za-z0-9_-]*)
                    say "WARN: not a module name, not loaded: $m"
                    continue ;;
            esac
            if $MODPROBE -- "$m"; then
                loaded=$((loaded + 1))
            else
                say "WARN: modprobe $m failed"
                failed="$failed $m"
            fi
        done < "$LIST"
    else
        say "WARN: no module list at $LIST: nothing loaded before the latch"
    fi
    say "modules at the latch: $(awk '{ print $1 }' "$PROC_MODULES" 2>/dev/null | sort | tr '\n' ' ' | sed 's/ $//')"
    echo 1 > "$DISABLED" 2>/dev/null
    if [ "$(cat "$DISABLED" 2>/dev/null)" != 1 ]; then
        say "FATAL: kernel.modules_disabled does not read 1 after the write: powering off"
        $POWEROFF
        exit 1
    fi
    nfailed=0
    for _ in $failed; do nfailed=$((nfailed + 1)); done
    say "kernel.modules_disabled=1 until the next boot ($loaded loaded, $nfailed failed:${failed:- none})"
    exit 0
}

case "${1:-}" in
    latch) latch ;;
    *) say "usage: occam-k8s-modules-latch.sh latch"; exit 2 ;;
esac
