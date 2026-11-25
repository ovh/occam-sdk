#!/bin/sh
# The k8s-node recipe's storage step (oCCAM lot K8S-1), run by
# occam-k8s-storage.service before k3s: containerd's root on the image's /data
# volume, bind-mounted at /var/lib/rancher/k3s/agent/containerd. POSIX sh;
# measured with the node's dm-verity root. Written 2026-10-17; never run on a
# node.
#
# Why: an oCCAM image's root is an overlayfs (deployment/image/image-init.sh,
# `mount -t overlay ... /newroot`, then switch_root), and k3s refuses to start
# its default "overlayfs" snapshotter on a root that cannot carry an overlay's
# upper directory: pkg/agent/config/config_linux.go:24-28 at v1.37.1+k3s1
# calls containerd's OverlaySupported(<data-dir>/agent/containerd) (the path,
# pkg/agent/config/config.go:568), which mounts a test overlay whose upper is
# in that directory, and Linux refuses an overlayfs as an upper (it lacks
# RENAME_WHITEOUT: fs/overlayfs/super.c, "upper fs missing required
# features"). Read in those sources (the review of 2026-10-17), not observed.
# /data is ext4 inside LUKS2 with integrity, opened by the image's /init with
# the released key and mounted at /run/occam-image/data before switch_root:
# the images and snapshots containerd writes are encrypted, and persist across
# boots whatever the overlay's upper is (tmpfs or /data). Only containerd's
# root moves: the air-gap images archive the recipe measured stays in the
# root, at /var/lib/rancher/k3s/agent/images.
#
# Every refusal stops here with a FATAL line, and k3s, which requires this
# unit, does not start. A bind already in place (a second run) is kept.
#
# The environment overrides below exist for the recipe's tests only (as
# occam-k8s-fence.sh's); the unit sets none.
DATA=${OCCAM_K8S_DATA:-/run/occam-image/data}
TARGET=${OCCAM_K8S_CONTAINERD_ROOT:-/var/lib/rancher/k3s/agent/containerd}
MOUNTINFO=${OCCAM_K8S_MOUNTINFO:-/proc/self/mountinfo}
MOUNT=${OCCAM_K8S_MOUNT:-mount}
SOURCE=$DATA/k8s/containerd

say() { printf 'occam-k8s-storage: %s\n' "$*"; }
fatal() { say "FATAL: $*"; exit 1; }

fstype_at() {
    # The file system type of the topmost mount whose mount point is exactly
    # $1 (mountinfo's fifth field; the type follows the "-" separator), empty
    # when $1 is not a mount point. Mount points with a space or another
    # escaped character are not read: none of these paths has one.
    awk -v p="$1" '
        $5 == p { for (i = 7; i <= NF; i++) if ($i == "-") { t = $(i + 1); break } }
        END { print t }
    ' "$MOUNTINFO"
}

mount_root() {
    t=$(fstype_at "$DATA")
    if [ "$t" != ext4 ]; then
        fatal "$DATA is not the image's /data (an ext4 mount point; read '${t:-no mount}'): no k3s, whose overlayfs snapshotter cannot use the overlay root"
    fi
    t=$(fstype_at "$TARGET")
    if [ "$t" = ext4 ]; then
        say "containerd's root $TARGET already on /data (ext4)"
        exit 0
    fi
    if [ -n "$t" ]; then
        fatal "$TARGET is already a $t mount point, not /data's"
    fi
    mkdir -p "$SOURCE" || fatal "cannot create $SOURCE"
    chmod 0700 "$SOURCE" || fatal "cannot make $SOURCE 0700"
    mkdir -p "$TARGET" || fatal "cannot create $TARGET"
    $MOUNT --bind "$SOURCE" "$TARGET" || fatal "the bind of $SOURCE on $TARGET failed"
    t=$(fstype_at "$TARGET")
    if [ "$t" != ext4 ]; then
        fatal "after the bind, $TARGET reads '${t:-no mount}', not ext4"
    fi
    say "containerd's root $TARGET on /data (ext4, $SOURCE)"
    exit 0
}

case "${1:-}" in
    mount) mount_root ;;
    *) say "usage: occam-k8s-storage.sh mount"; exit 2 ;;
esac
