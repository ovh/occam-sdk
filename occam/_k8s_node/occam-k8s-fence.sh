#!/bin/sh
# The k8s-node recipe's local fence (oCCAM lot K8S-1, K8S-REV-01, Q-K-13),
# run by occam-k8s-fence.service: `arm` when k3s is about to start, `fence`
# when the oCCAM agent has stopped (a revocation, a retired policy, a crash).
# Since K8S-2 (2026-10-20), `refuse`, run by occam-k8s-refuse.service on a
# refusal of trust (`k8s_join.py exec-k3s` or `ca-check`): it says the
# refusal recorded under /run/occam/k8s-join, kills k3s whatever its state,
# then stops every pod as `fence` does, the same wait and power-off.
# POSIX sh; measured with the node's dm-verity root. Written 2026-10-16; never
# run on a node.
#
# `fence` kills every pod: it writes 1 into cgroup.kill (Linux 5.14 and later)
# of the pods' cgroups, under the systemd cgroup driver (kubepods.slice) and
# the cgroupfs one (kubepods), and of k3s's own unit (its containerd shims stay
# there under KillMode=process), then waits until each of them reports
# `populated 0`. Nothing here asks or waits for the Kubernetes server. If they
# are still populated after the wait, the node powers off with a FATAL line on
# its console (the user's decision of 2026-10-16, the image's /init's rule):
# a fallback, never the path. That decision counts 60 s from the agent's stop:
# k3s's own stop comes first and is bounded at 10 s (its TimeoutStopSec), so
# the wait here is 50 s, and occam-k8s-fence.service's TimeoutStopSec leaves
# this script room to reach the power-off (the recipe's tests hold all three).
#
# Since K8S-7 (2026-10-18), once every pod has stopped, `fence` also unmounts
# each pod secret volume left mounted: every mount point of
# /proc/self/mountinfo under <kubelet root>/pods/*/volumes/kubernetes.io~csi/
# */mount (the kubelet's CSI target path, pkg/volume/csi/csi_mounter.go:91-94
# and csi_util.go:177-179 at Kubernetes v1.37.1), the tmpfs the Secrets Store
# CSI driver writes a pod's secrets in. A secret must not outlive the agent's
# stop in the node's memory with no pod to read it, so an unmount that fails
# powers the node off too, the same rule (K8S-SEC-03, K8S-SEC-05, K8S-REV-01).
#
# The environment overrides below exist for the recipe's tests only (as
# OCCAM_AUDIT_DEV_ROOT does for 0_AUDIT_PLATFORM.sh); the unit sets none.
ROOT=${OCCAM_K8S_CGROUP_ROOT:-/sys/fs/cgroup}
SYSTEMCTL=${OCCAM_K8S_SYSTEMCTL:-systemctl}
POWEROFF=${OCCAM_K8S_POWEROFF:-systemctl poweroff --force --force}
WAIT=${OCCAM_K8S_FENCE_WAIT:-50}
MOUNTINFO=${OCCAM_K8S_MOUNTINFO:-/proc/self/mountinfo}
UMOUNT=${OCCAM_K8S_UMOUNT:-umount}
KUBELET_ROOT=${OCCAM_K8S_KUBELET_ROOT:-/var/lib/kubelet}
REFUSED=${OCCAM_K8S_REFUSED:-/run/occam/k8s-join/refused}
K3S_UNIT=occam-k3s-agent.service

say() { printf 'occam-k8s-fence: %s\n' "$*"; }

targets() {
    for d in "$ROOT/kubepods.slice" "$ROOT/kubepods" "$ROOT/system.slice/$K3S_UNIT"; do
        if [ -d "$d" ]; then printf '%s\n' "$d"; fi
    done
}

populated() {
    # 0 when some target still holds a process, 1 when none does.
    for d in $(targets); do
        if [ -f "$d/cgroup.events" ] && ! grep -qx 'populated 0' "$d/cgroup.events"; then
            return 0
        fi
    done
    return 1
}

secret_volumes() {
    # The mount points of the pods' CSI volumes, deepest first: the fifth
    # field of each mountinfo line, kept when it is
    # <kubelet root>/pods/<uid>/volumes/kubernetes.io~csi/<volume>/mount.
    [ -r "$MOUNTINFO" ] || return 0
    while read -r _id _parent _dev _root mnt _rest; do
        case "$mnt" in
            "$KUBELET_ROOT"/pods/*/volumes/kubernetes.io~csi/*/mount)
                rel=${mnt#"$KUBELET_ROOT"/pods/}
                case "$rel" in
                    */*/*/*/*/*) ;;
                    */volumes/kubernetes.io~csi/*/mount) printf '%s\n' "$mnt" ;;
                esac
                ;;
        esac
    done < "$MOUNTINFO" | sort -r -u
}

unmount_secret_volumes() {
    for mnt in $(secret_volumes); do
        if $UMOUNT "$mnt"; then
            say "pod secret volume unmounted: $mnt"
        else
            say "FATAL: the pod secret volume $mnt could not be unmounted: powering off"
            $POWEROFF
            exit 1
        fi
    done
}

arm() {
    if [ ! -f "$ROOT/cgroup.controllers" ]; then
        say "FATAL: cgroup v2 required at $ROOT: no k3s without the fence"
        exit 1
    fi
    say "fence armed: no pod outlives the oCCAM agent"
    exit 0
}

stop_pods() {
    # Every pod's cgroup and k3s's killed, then waited for; $1 says since
    # when the wait counts, in the power-off's FATAL line.
    for d in $(targets); do
        if [ -f "$d/cgroup.kill" ]; then
            echo 1 > "$d/cgroup.kill" || say "cannot write $d/cgroup.kill"
        fi
    done
    waited=0
    while populated; do
        if [ "$waited" -ge "$WAIT" ]; then
            say "FATAL: pods still running ${WAIT} s after the fence began $1: powering off"
            $POWEROFF
            exit 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
    say "every pod stopped"
    unmount_secret_volumes
    exit 0
}

fence() {
    say "the oCCAM agent stopped: stopping every pod"
    if $SYSTEMCTL is-active --quiet "$K3S_UNIT"; then
        say "$K3S_UNIT still active: killed"
        $SYSTEMCTL kill --signal=SIGKILL "$K3S_UNIT"
    fi
    stop_pods "(60 s after the agent stopped)"
}

refuse() {
    # K8S-2: k3s is killed whatever its state (a k3s restarting in the
    # meantime is refused at its start by the marker), then every pod.
    reason="no reason recorded"
    if [ -r "$REFUSED" ]; then
        reason=$(head -c 512 "$REFUSED" | tr -d '\r\n')
    fi
    say "refused: $reason: stopping k3s and every pod"
    $SYSTEMCTL kill --signal=SIGKILL "$K3S_UNIT" || say "$K3S_UNIT not running"
    stop_pods "(after a refusal of trust)"
}

case "${1:-}" in
    arm) arm ;;
    fence) fence ;;
    refuse) refuse ;;
    *) say "usage: occam-k8s-fence.sh arm|fence|refuse"; exit 2 ;;
esac
