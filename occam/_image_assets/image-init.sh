#!/bin/busybox sh
#
# /init of an occam-image confidential VM. Copied into the initramfs by the
# image builder, and so inside the launch measurement (SEV-SNP:
# kernel-hashes; TDX: RTMR2). It runs on AMD SEV-SNP and on Intel TDX, to
# switch_root.
#
#   /dev/vda  root.img   LUKS2 (aes-xts, no integrity) holding F ‖ T: the
#                        customer's root filesystem F, then its dm-verity hash
#                        tree T at byte FS_SIZE. The verity root hash is the
#                        `roothash=` token of the measured command line, so a
#                        root other than F is another measurement or a verity
#                        failure, never a silent change
#   /dev/vdb  data.img   LUKS2 with --integrity hmac-sha256, formatted here at
#                        first boot; holds the overlay's upper layer
#   /dev/vdc  creds      read-only: a tar holding
#                        enrolment.credential, the tenant's enrolment
#                        credential, attached by image-guest.sh
#                        --enrolment-credential. Outside the measurement:
#                        SEV-SNP measures no device, and a TD measures its
#                        device list (the ACPI tables, RTMR0) but no disk's
#                        content. On SEV-SNP the disk is there only with a
#                        credential; on TDX always, zeros - an
#                        empty archive - when none was given, so that its
#                        presence never moves RTMR0
#
# An image built for OpenStack Nova (TARGET=nova in node.env):
# vda is the root disk Nova makes from the Glance image (root.img: a GPT disk
# whose one partition, vda1 at sector 2048, holds the LUKS2 container, since
# Nova launches no disk image that starts with a LUKS header), vdb the
# flavor's ephemeral disk (Nova formats it ext4, which is no LUKS header, so
# the first boot formats it here), and no third disk: the credential is the
# instance's user data, read from Nova's metadata service.
#
# Both keys (<id>-root, <id>-data) are released only against an attestation:
# whole by oCCAM, or 2-of-2 with the customer's share releaser (KEY_MODE=split).
#
# Every failure powers the guest off. There is no console to type a passphrase
# at: the serial line belongs to the host, and a passphrase typed there is a
# passphrase the host has.

export PATH=/bin:/sbin:/usr/bin:/usr/sbin

# /run/occam-image, never /run/occam: that is the agent unit's
# RuntimeDirectory, which systemd takes over (and removes on every stop)
# in the running system, where this /run is moved whole. The first image
# mounted its root and /data there, and the running system's agent never
# started.
SECRETS_DIR=/run/occam-image/secrets
halt() {
    echo "occam-init: FATAL: $*" > /dev/console 2>/dev/null || echo "occam-init: FATAL: $*"
    # The keys, if they were written, go before the guest does.
    for k in "$SECRETS_DIR/root" "$SECRETS_DIR/data" "$SECRETS_DIR/data-next"; do
        [ -f "$k" ] && shred -u "$k" 2>/dev/null
    done
    /bin/busybox poweroff -f
    while :; do /bin/busybox sleep 3600; done
}
log() { echo "occam-init: $*" > /dev/console 2>/dev/null || echo "occam-init: $*"; }

/bin/busybox --install -s /bin || halt "busybox could not install its applets"

mount -t proc     proc   /proc                || halt "mount /proc"
mount -t sysfs    sysfs  /sys                 || halt "mount /sys"
mount -t devtmpfs dev    /dev                 || halt "mount /dev"
mount -t tmpfs    run    /run -o mode=0755    || halt "mount /run"
mount -t configfs none   /sys/kernel/config   || halt "mount configfs"

# The modules taken from the customer's /lib/modules (sev-guest or tdx-guest,
# virtio, dm-crypt, dm-verity, dm-integrity, overlay…), in dependency order as
# the builder wrote them.
while read -r m; do
    [ -n "$m" ] || continue
    insmod "$m" || halt "insmod $m"
done < /etc/occam/modules.order

# ---------------------------------------------------------------- measured config
# >>> node-config
# /etc/occam/node.env is in the initramfs, so in the measurement. Read, never
# sourced: a value is data, and a line such as `X=$(…)` must never run. A key
# written twice is refused rather than resolved - the builder writes each once,
# and "the first one wins" is a rule a reader of the file could not guess.
NODE_ENV=/etc/occam/node.env
[ -f "$NODE_ENV" ] || halt "no ${NODE_ENV}: this initramfs was not built by occam-image"
cfg() { sed -n "s/^$1=//p" "$NODE_ENV" | head -1; }
for key in IMAGE_ID TEE KEY_MODE FS_SIZE OVERLAY NET CLAIM_TRIES OCCAM_TEE_TYPE OCCAM_SHARE_RELEASER_URL; do
    [ "$(grep -c "^${key}=" "$NODE_ENV")" -le 1 ] || halt "node.env sets ${key} more than once"
done
# The key mode okms's three lines, which only that mode writes (a loop of
# their own: the one above lists the keys every node.env carries).
for key in OCCAM_OKMS_URL OCCAM_OKMS_CA OCCAM_OKMS_KEY_ID OCCAM_OKMS_BLOBS; do
    [ "$(grep -c "^${key}=" "$NODE_ENV")" -le 1 ] || halt "node.env sets ${key} more than once"
done
IMAGE_ID=$(cfg IMAGE_ID)
TEE=$(cfg TEE)
KEY_MODE=$(cfg KEY_MODE)
FS_SIZE=$(cfg FS_SIZE)
OVERLAY=$(cfg OVERLAY)
NET=$(cfg NET)
CLAIM_TRIES=$(cfg CLAIM_TRIES)

# The image id names the secrets (<id>-root, <id>-data) and the policy
# (image-<id>): 12 lowercase hex characters, nothing else.
case "$IMAGE_ID" in
    ""|*[!0-9a-f]*) halt "IMAGE_ID '${IMAGE_ID}' is not lowercase hexadecimal" ;;
esac
[ "${#IMAGE_ID}" -eq 12 ] || halt "IMAGE_ID is ${#IMAGE_ID} characters, not 12"

# The TEE decides which device the agent asks for evidence, and the agent's
# OCCAM_TEE_TYPE must say the same, or it would ask the wrong one. With GPUs
# it is the composite type, TEE_WITH_NVIDIA_GPU, and
# OCCAM_GPU_COUNT their number: both come from the measured launch profile,
# through this measured file - never from a detection. A count is
# written once, 1 to 16, and only beside the composite type.
case "$TEE" in
    SEV_SNP) TEE_DEV=/dev/sev-guest ;;
    TDX)     TEE_DEV=/dev/tdx_guest ;;
    *)       halt "TEE '${TEE}' is neither SEV_SNP nor TDX" ;;
esac
GPU_COUNT=""
case "$(cfg OCCAM_TEE_TYPE)" in
    "$TEE")
        [ "$(grep -c '^OCCAM_GPU_COUNT=' "$NODE_ENV")" -eq 0 ] \
            || halt "OCCAM_GPU_COUNT is set and OCCAM_TEE_TYPE is ${TEE}: a GPU count needs the ${TEE}_WITH_NVIDIA_GPU type" ;;
    "${TEE}_WITH_NVIDIA_GPU")
        [ "$(grep -c '^OCCAM_GPU_COUNT=' "$NODE_ENV")" -eq 1 ] \
            || halt "OCCAM_TEE_TYPE is ${TEE}_WITH_NVIDIA_GPU: OCCAM_GPU_COUNT must be set exactly once"
        GPU_COUNT=$(cfg OCCAM_GPU_COUNT)
        case "$GPU_COUNT" in
            ""|*[!0-9]*|0*) halt "OCCAM_GPU_COUNT '${GPU_COUNT}' is not a positive integer" ;;
        esac
        [ "${#GPU_COUNT}" -le 2 ] && [ "$GPU_COUNT" -le 16 ] \
            || halt "OCCAM_GPU_COUNT '${GPU_COUNT}' is more than 16" ;;
    *)
        halt "OCCAM_TEE_TYPE '$(cfg OCCAM_TEE_TYPE)' is neither ${TEE} nor ${TEE}_WITH_NVIDIA_GPU" ;;
esac

# split: the customer's releaser holds one share, so its URL must be there;
# whole: a releaser URL would be a build that does not mean what it says.
# customer: the customer's releaser holds each key whole and
# oCCAM none, so the URL must be there and the agent told to ask the releaser
# alone (OCCAM_SECRET_SOURCE=releaser, written once); no other mode sets it.
[ "$(grep -c '^OCCAM_SECRET_SOURCE=' "$NODE_ENV")" -le 1 ] || halt "node.env sets OCCAM_SECRET_SOURCE more than once"
case "$KEY_MODE" in
    split|whole)
        [ "$(grep -c '^OCCAM_SECRET_SOURCE=' "$NODE_ENV")" -eq 0 ] \
            || halt "KEY_MODE=${KEY_MODE} and an OCCAM_SECRET_SOURCE is set: only KEY_MODE=customer sets it" ;;
esac
case "$KEY_MODE" in
    split) [ -n "$(cfg OCCAM_SHARE_RELEASER_URL)" ] || halt "KEY_MODE=split and no OCCAM_SHARE_RELEASER_URL" ;;
    whole) [ -z "$(cfg OCCAM_SHARE_RELEASER_URL)" ] || halt "KEY_MODE=whole and an OCCAM_SHARE_RELEASER_URL is set" ;;
    customer)
        [ -n "$(cfg OCCAM_SHARE_RELEASER_URL)" ] || halt "KEY_MODE=customer and no OCCAM_SHARE_RELEASER_URL"
        [ "$(cfg OCCAM_SECRET_SOURCE)" = releaser ] \
            || halt "KEY_MODE=customer and OCCAM_SECRET_SOURCE is not releaser: the agent would ask oCCAM, which holds no key" ;;
    okms)
        [ -z "$GPU_COUNT" ] \
            || halt "KEY_MODE=okms is refused with GPUs (OCCAM_TEE_TYPE ${TEE}_WITH_NVIDIA_GPU): not built for a GPU image"
        [ "$(cfg OCCAM_SECRET_SOURCE)" = okms ] \
            || halt "KEY_MODE=okms and OCCAM_SECRET_SOURCE is not okms: the agent would ask oCCAM, which holds no key"
        [ "$(grep -c '^OCCAM_SHARE_RELEASER_URL=' "$NODE_ENV")" -eq 0 ] \
            || halt "KEY_MODE=okms and an OCCAM_SHARE_RELEASER_URL is set"
        [ -n "$(cfg OCCAM_OKMS_URL)" ] || halt "KEY_MODE=okms and no OCCAM_OKMS_URL"
        # The measured trust anchors of the agent's OKMS client:
        # an https OKMS is reached under the CA the image names and no other,
        # an http one (a fake) has none. The agent reads the anchors again
        # under its own rules (the shared fixture's ca_line_cases).
        case "$(cfg OCCAM_OKMS_URL)" in
            https://*)
                [ -n "$(cfg OCCAM_OKMS_CA)" ] \
                    || halt "KEY_MODE=okms with an https OKMS and no OCCAM_OKMS_CA: the agent trusts no public root for its OKMS" ;;
            *)
                [ "$(grep -c '^OCCAM_OKMS_CA=' "$NODE_ENV")" -eq 0 ] \
                    || halt "KEY_MODE=okms with an http OKMS and an OCCAM_OKMS_CA: only an https OKMS has one" ;;
        esac
        okms_h='[0-9a-f]'
        # shellcheck disable=SC2254
        case "$(cfg OCCAM_OKMS_KEY_ID)" in
            $okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h-$okms_h$okms_h$okms_h$okms_h-$okms_h$okms_h$okms_h$okms_h-$okms_h$okms_h$okms_h$okms_h-$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h$okms_h) ;;
            *) halt "KEY_MODE=okms and OCCAM_OKMS_KEY_ID is not a lowercase UUID" ;;
        esac
        # Each disk key's blob, named exactly (a blob holds neither "," nor
        # "=", so ",<name>=" can only start an entry). The agent reads the
        # whole list again under its own rules before it asks OKMS.
        for okms_name in "${IMAGE_ID}-root" "${IMAGE_ID}-data"; do
            case ",$(cfg OCCAM_OKMS_BLOBS)," in
                *",${okms_name}="*) ;;
                *) halt "KEY_MODE=okms and OCCAM_OKMS_BLOBS names no ${okms_name}" ;;
            esac
        done ;;
    *)     halt "KEY_MODE '${KEY_MODE}' is neither whole, split, customer nor okms" ;;
esac
# The key mode okms: the customer's
# OKMS releases each key toward this attested guest alone; its three lines
# belong to that mode, and no other mode reads them.
case "$KEY_MODE" in
    whole|split|customer)
        [ "$(grep -c '^OCCAM_OKMS_' "$NODE_ENV")" -eq 0 ] \
            || halt "KEY_MODE=${KEY_MODE} and an OCCAM_OKMS_ line is set: only KEY_MODE=okms sets one" ;;
esac

# FS_SIZE is where the hash tree starts inside the opened root, so it is a
# --hash-offset: a positive whole number of 4096-byte blocks. No leading zero
# (ash would read 010 as octal), at most 15 digits (no overflow in $(( ))).
case "$FS_SIZE" in
    ""|*[!0-9]*|0*) halt "FS_SIZE '${FS_SIZE}' is not a positive integer" ;;
esac
[ "${#FS_SIZE}" -le 15 ] || halt "FS_SIZE '${FS_SIZE}' is too large"
[ $((FS_SIZE % 4096)) -eq 0 ] || halt "FS_SIZE ${FS_SIZE} is not a multiple of 4096"

case "$OVERLAY" in
    data|tmpfs) ;;
    *) halt "OVERLAY '${OVERLAY}' is neither data nor tmpfs" ;;
esac

# NET=dhcp, or NET=static:<a.b.c.d/n>,<gateway>,<dns>. Every field is checked
# for shape here, so that a typo stops the boot with its name rather than as an
# `ip` error on an address nobody can see.
is_ipv4() {
    case "$1" in ""|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
    old_ifs=$IFS; IFS=.; set -f
    # shellcheck disable=SC2086
    set -- $1
    set +f; IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for o in "$@"; do
        case "$o" in 0) ;; 0*) return 1 ;; esac
        [ "${#o}" -le 3 ] && [ "$o" -le 255 ] || return 1
    done
    return 0
}
NET_CIDR=""; NET_GW=""; NET_DNS=""
case "$NET" in
    dhcp) ;;
    static:*)
        net_rest=${NET#static:}
        case "$net_rest" in
            *,*,*,*) halt "NET '${NET}' has more than three fields" ;;
            *,*,*)   ;;
            *)       halt "NET '${NET}' is not static:<cidr>,<gateway>,<dns>" ;;
        esac
        NET_CIDR=${net_rest%%,*}; net_rest=${net_rest#*,}
        NET_GW=${net_rest%%,*};   NET_DNS=${net_rest#*,}
        net_prefix=${NET_CIDR#*/}
        [ "$net_prefix" != "$NET_CIDR" ] || halt "NET address '${NET_CIDR}' has no /prefix"
        case "$net_prefix" in ""|*[!0-9]*) halt "NET prefix '${net_prefix}' is not a number" ;; esac
        [ "${#net_prefix}" -le 2 ] && [ "$net_prefix" -ge 1 ] && [ "$net_prefix" -le 32 ] || halt "NET prefix /${net_prefix} is not 1-32"
        is_ipv4 "${NET_CIDR%/*}" || halt "NET address '${NET_CIDR%/*}' is not an IPv4 address"
        is_ipv4 "$NET_GW"        || halt "NET gateway '${NET_GW}' is not an IPv4 address"
        is_ipv4 "$NET_DNS"       || halt "NET dns '${NET_DNS}' is not an IPv4 address"
        ;;
    *) halt "NET '${NET}' is neither dhcp nor static:<cidr>,<gateway>,<dns>" ;;
esac

case "${CLAIM_TRIES:=5}" in
    *[!0-9]*|0*) halt "CLAIM_TRIES '${CLAIM_TRIES}' is not a positive integer" ;;
esac
[ "${#CLAIM_TRIES}" -le 3 ] || halt "CLAIM_TRIES '${CLAIM_TRIES}' is too large"

# The launcher this image was built for: no TARGET
# line, the image-guest.sh launch of an oCCAM host (every image built
# before); TARGET=nova, an OpenStack Nova direct kernel boot.
# Measured like every line here. It names
# the node (occam-nova-image-<id>-<instance>, which the listings show as the
# role cvm_nova_image) and where the enrolment credential comes from (Nova's
# metadata service, not a third disk); the disks are the same, vda the
# root, vdb /data (the flavor's ephemeral disk).
[ "$(grep -c '^TARGET=' "$NODE_ENV")" -le 1 ] || halt "node.env sets TARGET more than once"
TARGET=$(cfg TARGET)
case "$TARGET" in
    "")   NODE_PREFIX=occam-image ;;
    nova) NODE_PREFIX=occam-nova-image
          [ "$TEE" = SEV_SNP ] || halt "TARGET=nova and TEE=${TEE}: a Nova image is SEV-SNP only"
          [ "$NET" = dhcp ]    || halt "TARGET=nova and NET=${NET}: Neutron gives the address, NET must be dhcp" ;;
    *)    halt "TARGET '${TARGET}' is neither absent nor nova" ;;
esac
[ "$(cfg OCCAM_NODE_ID)" = "${NODE_PREFIX}-${IMAGE_ID}" ] \
    || halt "OCCAM_NODE_ID '$(cfg OCCAM_NODE_ID)' of node.env is not ${NODE_PREFIX}-${IMAGE_ID}"
# <<< node-config

[ -e "$TEE_DEV" ] || halt "no ${TEE_DEV}: the guest driver did not load, or this is not a ${TEE} guest"
# A TDX quote is not read from /dev/tdx_guest: the agent asks configfs-tsm
# (occam_shared::tsm_report), the kernel turning the TD report into a quote
# through the host's QGS. Its directory exists only once tsm_report (built in,
# or a module of modules.order) and tdx_guest are both there; without it the
# claim would fail on every attempt with a reason that names neither.
if [ "$TEE" = TDX ]; then
    [ -d /sys/kernel/config/tsm/report ] \
        || halt "no /sys/kernel/config/tsm/report: configfs-tsm is missing (tsm_report), so this TD cannot produce a quote"
fi

# >>> cmdline-tokens
# The root hash is the one `roothash=` token of the measured command line, the
# spelling occam_shared::measured_root checks at registration; the image id is
# the one `occam.image=` token, and must be the IMAGE_ID of node.env (both are
# measured; two values would be a build that does not agree with itself).
# Split with the default IFS - space, tab, newline - which is the splitting
# measured_root applies, and with globbing off so a token is never a file name.
ROOT_HASH=""; rh_count=0
CMD_IMAGE=""; im_count=0
set -f
for tok in $(cat /proc/cmdline); do
    case "$tok" in
        roothash=*)    rh_count=$((rh_count + 1)); ROOT_HASH=${tok#roothash=} ;;
        occam.image=*) im_count=$((im_count + 1)); CMD_IMAGE=${tok#occam.image=} ;;
    esac
done
set +f
[ "$rh_count" -eq 1 ] || halt "the command line carries ${rh_count} roothash= tokens; exactly one is required: this boot binds no root"
case "$ROOT_HASH" in
    *[!0-9a-f]*) halt "roothash= is not lowercase hexadecimal: this boot binds no root" ;;
esac
[ "${#ROOT_HASH}" -eq 64 ] || halt "roothash= is ${#ROOT_HASH} characters, not 64: this boot binds no root"
[ "$im_count" -eq 1 ] || halt "the command line carries ${im_count} occam.image= tokens; exactly one is required"
[ "$CMD_IMAGE" = "$IMAGE_ID" ] || halt "occam.image=${CMD_IMAGE} on the command line is not IMAGE_ID ${IMAGE_ID} of node.env"
# <<< cmdline-tokens

# ---------------------------------------------------------------- network
ip link set lo up                              || halt "lo"
i=0
until [ -d /sys/class/net/eth0 ]; do
    i=$((i + 1)); [ "$i" -gt 50 ] && halt "no eth0: virtio_net did not bind"
    usleep 100000
done
ip link set eth0 up                            || halt "eth0"
if [ "$NET" = dhcp ]; then
    # -q: quit once a lease is held. Without it udhcpc stays in the foreground
    # renewing, and this /init never gets past this line. The lease is not
    # renewed after that: the customer's own network stack takes eth0 over
    # after switch_root. The script (written by the builder) sets the address,
    # the route and /etc/resolv.conf of the initramfs.
    [ -x /etc/occam/udhcpc.script ] || halt "NET=dhcp and no executable /etc/occam/udhcpc.script"
    udhcpc -i eth0 -s /etc/occam/udhcpc.script -t 10 -n -q \
        || halt "no DHCP lease on eth0 after 10 attempts"
    log "network: DHCP lease on eth0"
else
    ip addr add "$NET_CIDR" dev eth0           || halt "address ${NET_CIDR}"
    ip route add default via "$NET_GW"         || halt "route via ${NET_GW}"
    echo "nameserver ${NET_DNS}" > /etc/resolv.conf || halt "resolv.conf"
    log "network ${NET_CIDR} via ${NET_GW}, dns ${NET_DNS}"
fi

for d in vda vdb; do
    i=0
    until [ -b "/dev/$d" ]; do
        i=$((i + 1)); [ "$i" -gt 50 ] && halt "no /dev/$d: vda is the encrypted root, vdb the data volume"
        usleep 100000
    done
done

# >>> root-device
# The device the root container is opened from. image-guest.sh attaches
# root.img as vda, a bare LUKS2 container. Nova launches no disk image that
# starts with a LUKS header (qemu-img detects luks and nova/virt/images.py
# refuses it as not the declared raw),
# so a Nova image's root.img (TARGET=nova) is a GPT disk whose ONE partition,
# at sector 2048, holds the same container.
# The partition table is the host's to write: anything but that
# one partition at 2048 stops the boot here. A container moved or changed by
# the host does not open with the released key, or fails dm-verity below.
SYS_BLOCK=${SYS_BLOCK:-/sys/block}
ROOT_DEV=/dev/vda
case "${TARGET:-}" in
    nova)
        i=0
        until [ -d "$SYS_BLOCK/vda/vda1" ]; do
            i=$((i + 1)); [ "$i" -gt 50 ] && halt "no partition vda1 on the root disk: a Nova image's root.img is a GPT disk with one partition (an image built before it is a bare container: build it again)"
            usleep 100000
        done
        rd_parts=0
        for rd_p in "$SYS_BLOCK"/vda/vda*; do
            [ -d "$rd_p" ] && rd_parts=$((rd_parts + 1))
        done
        [ "$rd_parts" -eq 1 ] || halt "the root disk has ${rd_parts} partitions: a Nova image's root.img has exactly one, the host's table was changed"
        [ "$(cat "$SYS_BLOCK/vda/vda1/start" 2>/dev/null)" = 2048 ] \
            || halt "partition vda1 does not start at sector 2048: the root disk's table was changed"
        ROOT_DEV=/dev/vda1 ;;
esac
# <<< root-device

# libdevmapper waits for udev to create the /dev/mapper node, and there is no
# udev here: without this every dmsetup call would hang on a cookie nobody
# answers. cryptsetup keeps its locks under /run/cryptsetup.
export DM_DISABLE_UDEV=1
# Absolute paths for the device tools: `busybox --install` puts its own mke2fs
# in /bin, ahead of /usr/sbin, and that applet knows no -t: a first format
# through it fails after the key has been released.
mkdir -p /run/cryptsetup "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR"

# ---------------------------------------------------------------- the keys
# The keys come BEFORE the root is checked: the
# hash tree is inside the encryption, so nothing can be verified without
# K_root. What the release is bound to is the measurement - kernel, this
# initramfs, the command line with roothash= - so a VM that gets the keys is
# one that will check the root against that hash before mounting anything.
#
# The agent reads its configuration from the environment; every OCCAM_ line of
# node.env is exported, and only those. OCCAM_SECRETS names <id>-root and
# <id>-data (and, when the builder enables rotation, the optional
# <id>-data-next?) with their paths under /run/occam-image/secrets.
while IFS= read -r line; do
    case "$line" in OCCAM_*=*) export "$line" ;; esac
done < "$NODE_ENV"

# >>> instance-node-id
# Every VM of an image is its own node. With one OCCAM_NODE_ID per image, two
# VMs of it were one enclave (UNIQUE (tenant_id, node_id) among live rows):
# each enrolment renewed the other's and revoked its certificate, and the two
# took turns. The suffix is drawn here, at every
# boot, and handed to the running system's agent through /run, which moves
# into it whole: its unit reads ${IMAGE_RUN}/agent.env after
# /etc/occam/agent.env, and the later file wins. Not measured, and need not
# be: it names a node, it proves nothing.
IMAGE_RUN=${IMAGE_RUN:-/run/occam-image}
INSTANCE=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
case "$INSTANCE" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) halt "no instance id from /dev/urandom (got '${INSTANCE}')" ;;
esac
# The default's line stays written out: the agent's k8s_policy test reads it.
case "${NODE_PREFIX:-occam-image}" in
    occam-image) OCCAM_NODE_ID="occam-image-${IMAGE_ID}-${INSTANCE}" ;;
    *)           OCCAM_NODE_ID="${NODE_PREFIX}-${IMAGE_ID}-${INSTANCE}" ;;
esac
export OCCAM_NODE_ID
mkdir -p "$IMAGE_RUN" || halt "mkdir ${IMAGE_RUN}"
printf 'OCCAM_NODE_ID=%s\n' "$OCCAM_NODE_ID" > "${IMAGE_RUN}/agent.env" || halt "write ${IMAGE_RUN}/agent.env"
chmod 0644 "${IMAGE_RUN}/agent.env"
log "node ${OCCAM_NODE_ID}"
# <<< instance-node-id

# The two credential sources are functions, and which one runs is the block
# credential-dispatch below, which the script's tests run with and
# without TARGET=nova (an `if` outside both blocks could be inverted with
# every case green).
cred_from_disk() {
# >>> credential-disk
# The tenant's enrolment credential, from the optional read-only
# third disk: a tar of one file, enrolment.credential, copied next to this
# boot's agent.env as ${IMAGE_RUN}/enrolment.credential, root's and 0600 for
# the --claim-once agent below (root), handed to the running system's agent
# by the same agent.env (it is chowned to that agent's group once the root is
# mounted, block credential-owner). Not measured, and need not be: it says
# which tenant admits this VM, and the control plane checks it against the
# tenant's registered key - every VM of an image is one measurement, and the
# credential, not the image, is what the tenant gives one launch and not
# another. No disk, or an empty archive - the zeros a TD's launcher attaches
# when it was given no credential: the VM enrols without a
# credential, which a tenant that requires one refuses (the agent exits 79,
# final). A disk that is not an archive, or holds anything but that one file,
# stops the boot. A Nova image (TARGET=nova) reads it from the metadata
# service instead: block credential-metadata, below.
CRED_DEV=${CRED_DEV:-/dev/vdc}
CRED_FILE=${IMAGE_RUN}/enrolment.credential
i=0
until [ -e "$CRED_DEV" ] || [ "$i" -ge "${CRED_WAIT:-20}" ]; do
    i=$((i + 1)); usleep 100000
done
cred_names=""
cred_none="no credentials disk at ${CRED_DEV}"
if [ -e "$CRED_DEV" ]; then
    cred_stage=$(mktemp -d "${IMAGE_RUN}/cred.XXXXXX") || halt "no staging directory for the credential"
    tar -xf "$CRED_DEV" -C "$cred_stage" 2>/dev/null \
        || halt "${CRED_DEV} is not a tar archive: the credentials disk is unusable"
    cred_names=$(ls -A "$cred_stage")
    if [ -z "$cred_names" ]; then
        rm -rf "$cred_stage"
        cred_none="the credentials disk at ${CRED_DEV} is an empty archive, no credential given"
    fi
fi
if [ -n "$cred_names" ]; then
    [ "$cred_names" = enrolment.credential ] \
        || halt "the credentials disk holds '${cred_names}', not enrolment.credential alone"
    [ -f "$cred_stage/enrolment.credential" ] && [ ! -L "$cred_stage/enrolment.credential" ] \
        || halt "enrolment.credential on ${CRED_DEV} is not a regular file"
    [ -s "$cred_stage/enrolment.credential" ] || halt "enrolment.credential on ${CRED_DEV} is empty"
    ( umask 077; cat "$cred_stage/enrolment.credential" > "$CRED_FILE" ) \
        || halt "the credential could not be written to ${CRED_FILE}"
    chmod 0600 "$CRED_FILE" || halt "chmod ${CRED_FILE}"
    rm -rf "$cred_stage"
    OCCAM_ENROLMENT_CREDENTIAL_FILE=$CRED_FILE
    export OCCAM_ENROLMENT_CREDENTIAL_FILE
    printf 'OCCAM_ENROLMENT_CREDENTIAL_FILE=%s\n' "$CRED_FILE" >> "${IMAGE_RUN}/agent.env" \
        || halt "write ${IMAGE_RUN}/agent.env"
    log "enrolment credential from ${CRED_DEV}"
else
    log "${cred_none}: enrolling without an enrolment credential"
fi
# <<< credential-disk
}
cred_from_metadata() {
# >>> credential-metadata
# A Nova image: the credential is the instance's user
# data (`openstack server create --user-data <the credential file>`), read
# from Nova's metadata service over the network this /init just brought up.
# Not measured, like the third disk it replaces: the host can read and
# replace it (it can already), and the control plane checks it against the
# tenant's key. Nothing else is accepted as user data: one line, the
# credential's own alphabet, `occam-ec1.` first; anything else stops the
# boot, so a cloud-config handed by mistake is said and not ignored. No user
# data after CRED_TRIES attempts (a 404 and an unreachable service read
# alike): enrolling without a credential, as without the third disk.
CRED_URL=${CRED_URL:-http://169.254.169.254/openstack/latest/user_data}
CRED_FILE=${IMAGE_RUN}/enrolment.credential
cred_stage=$(mktemp -d "${IMAGE_RUN}/cred.XXXXXX") || halt "no staging directory for the credential"
cred_got=""
i=0
while [ "$i" -lt "${CRED_TRIES:-5}" ]; do
    i=$((i + 1))
    # Read at most 4097 bytes: the body is never written whole, and 4097
    # says it is larger than a credential's 4096 (checked below). wget's own
    # exit is the pipeline's first: kept from a file, as busybox sh has no
    # pipefail.
    if { wget -q -T 5 -O - "$CRED_URL" 2>/dev/null; echo $? > "$cred_stage/rc"; } \
            | head -c 4097 > "$cred_stage/user_data" && [ "$(cat "$cred_stage/rc")" = 0 ]; then
        cred_got=1
        break
    fi
    rm -f "$cred_stage/user_data"
    sleep "${CRED_SLEEP:-2}"
done
cred_text=""
if [ -n "$cred_got" ]; then
    [ "$(wc -c < "$cred_stage/user_data" | tr -d ' ')" -le 4096 ] \
        || halt "the user data at ${CRED_URL} is larger than 4096 bytes: not an enrolment credential"
    cred_lines=$(grep -c '' "$cred_stage/user_data")
    cred_text=$(cat "$cred_stage/user_data")
    if [ -n "$cred_text" ]; then
        [ "$cred_lines" -eq 1 ] \
            || halt "the user data at ${CRED_URL} is ${cred_lines} lines: an enrolment credential is one"
        case "$cred_text" in
            *[!A-Za-z0-9._-]*) halt "the user data at ${CRED_URL} is not an enrolment credential (a character outside its alphabet)" ;;
            occam-ec1.?*) ;;
            *) halt "the user data at ${CRED_URL} is not an enrolment credential (it does not start occam-ec1.)" ;;
        esac
    fi
fi
rm -rf "$cred_stage"
if [ -n "$cred_text" ]; then
    ( umask 077; printf '%s\n' "$cred_text" > "$CRED_FILE" ) \
        || halt "the credential could not be written to ${CRED_FILE}"
    chmod 0600 "$CRED_FILE" || halt "chmod ${CRED_FILE}"
    OCCAM_ENROLMENT_CREDENTIAL_FILE=$CRED_FILE
    export OCCAM_ENROLMENT_CREDENTIAL_FILE
    printf 'OCCAM_ENROLMENT_CREDENTIAL_FILE=%s\n' "$CRED_FILE" >> "${IMAGE_RUN}/agent.env" \
        || halt "write ${IMAGE_RUN}/agent.env"
    log "enrolment credential from the metadata service's user data"
elif [ -n "$cred_got" ]; then
    log "the instance's user data is empty: enrolling without an enrolment credential"
else
    log "no user data at ${CRED_URL} after ${i} attempts: enrolling without an enrolment credential"
fi
# <<< credential-metadata
}
# >>> credential-dispatch
case "${TARGET:-}" in
    nova) cred_from_metadata ;;
    *)    cred_from_disk ;;
esac
# <<< credential-dispatch

# 75 is "try again": the control plane or the share releaser did not answer,
# or an attestation did not pass yet. Anything else is final - 78 is a
# misconfigured image, 79 a refused enrolment credential, and a signal or a
# crash is not a reason to retry.
tries=0
while :; do
    tries=$((tries + 1))
    /usr/bin/occam-agent --claim-once
    rc=$?
    [ "$rc" -eq 0 ] && break
    [ "$rc" -eq 75 ] || halt "occam-agent --claim-once exited ${rc}: not a transient failure, not retrying"
    [ "$tries" -ge "$CLAIM_TRIES" ] && halt "the keys of image ${IMAGE_ID} were not released after ${tries} attempts: the disks stay locked"
    log "the keys were not released (attempt ${tries}); retrying in 10 s"
    sleep 10
done
ROOT_KEY=$SECRETS_DIR/root
KEY=$SECRETS_DIR/data
NEXT=$SECRETS_DIR/data-next
[ -s "$ROOT_KEY" ] || halt "the agent reported success and wrote no key at ${ROOT_KEY}"
[ -s "$KEY" ]      || halt "the agent reported success and wrote no key at ${KEY}"

# >>> key-commitment
# The key commitment. A released key is wrapped to this guest's public
# key, which anyone can wrap to: the host, which carries the customer's
# releaser and can wipe /data's LUKS header, could hand a key of its own, and
# the first-boot branch below would format /data with it. The builder wrote
# in node.env (measured) the commitment of each disk key,
#   SHA256("occam/key-commit/v1\0" || u32_be(len) || name || u32_be(len) || key)
# (occam_shared::key_commitment, the agent's check), and the agent refused a
# key whose commitment differs. Checked again here, in shell, before any
# cryptsetup: defence in depth, a second reader of the same formula. An
# image of this init always carries them (the builder that writes this file
# writes them); none is a build that does not mean what it says.
# No next key either: no commitment can name a key chosen after the build,
# and the builder never names <id>-data-next. Rotating /data's key is a new
# image.
u32be() {
    printf "\\$(printf %03o $(($1 >> 24 & 255)))\\$(printf %03o $(($1 >> 16 & 255)))\\$(printf %03o $(($1 >> 8 & 255)))\\$(printf %03o $(($1 & 255)))"
}
key_commit() {  # NAME FILE -> 64 hex on stdout
    kc_len=$(wc -c < "$2" | tr -d ' ')
    { printf 'occam/key-commit/v1\000'; u32be "${#1}"; printf '%s' "$1"; u32be "$kc_len"; cat "$2"; } \
        | sha256sum | cut -c1-64
}
committed_of() {  # NAME -> its commitment in node.env, or nothing
    printf ',%s,' "$(cfg OCCAM_SECRET_COMMITMENTS)" | sed -n "s/.*,$1=\([0-9a-f]\{64\}\),.*/\1/p"
}
[ "$(grep -c '^OCCAM_SECRET_COMMITMENTS=' "$NODE_ENV")" -eq 1 ] \
    || halt "node.env carries no OCCAM_SECRET_COMMITMENTS (or more than one): the disk keys are not authenticated"
for kc in root:"$ROOT_KEY" data:"$KEY"; do
    kc_name="${IMAGE_ID}-${kc%%:*}"; kc_file=${kc#*:}
    kc_want=$(committed_of "$kc_name")
    [ "${#kc_want}" -eq 64 ] || halt "node.env commits to no ${kc_name}: the disk keys are not authenticated"
    [ "$(key_commit "$kc_name" "$kc_file")" = "$kc_want" ] \
        || halt "the key released for ${kc_name} is not the one this image was built with (its commitment differs): a host or a releaser substituted it"
done
[ -e "$NEXT" ] && halt "a next /data key was written: no commitment can name a key chosen after the build"
log "the disk keys are the ones this image was built with (their commitments)"
# <<< key-commitment

# ---------------------------------------------------------------- the root
# --readonly: the root is never written, and the host attaches it read-only.
/usr/sbin/cryptsetup open --readonly --key-file "$ROOT_KEY" "$ROOT_DEV" rootc \
    || halt "the released root key does not open ${ROOT_DEV}: another key, or a header changed on the host"
# K_root has done its only job; it does not stay in memory a moment longer.
shred -u "$ROOT_KEY" || rm -f "$ROOT_KEY"
[ -e "$ROOT_KEY" ] && halt "the root key could not be removed from /run"
# Every block, before anything is mounted: dm-verity alone checks a block when
# it is READ, so a ciphertext changed on the host (which decrypts to garbage)
# would otherwise surface only at the first read of that block, from the
# running system. `verify` reads the whole of F against T first.
/usr/sbin/veritysetup verify /dev/mapper/rootc /dev/mapper/rootc "$ROOT_HASH" --hash-offset="$FS_SIZE" \
    || halt "dm-verity refused the root against ${ROOT_HASH} (full check): it is not the root this image was built with"
/usr/sbin/veritysetup open /dev/mapper/rootc root /dev/mapper/rootc "$ROOT_HASH" --hash-offset="$FS_SIZE" \
    || halt "dm-verity refused the root against ${ROOT_HASH}: it is not the root this image was built with"
# The lower layer and the data volume are mounted under /run, which moves into
# the new root whole: after switch_root the running system sees them at
# /run/occam-image/lower and /run/occam-image/data, and its shutdown can unmount them (a
# mount left on the discarded initramfs could never be cleanly unmounted).
LOWER=/run/occam-image/lower
DATA=/run/occam-image/data
mkdir -p "$LOWER" "$DATA" /newroot
mount -t ext4 -o ro /dev/mapper/root "$LOWER" || halt "the verified root does not mount"
log "root verified against ${ROOT_HASH}"

# >>> credential-owner
# The credential, for the running system's agent: it runs as
# occam:occamgrp (the unit the builder installs), so the file becomes
# root:occamgrp 0640, the group read from the verified root's /etc/group. A
# root without that group cannot run the agent the builder installed: the boot
# stops rather than leave the agent a credential it cannot read.
if [ -f "$CRED_FILE" ]; then
    cred_gid=$(sed -n 's/^occamgrp:[^:]*:\([0-9][0-9]*\):.*/\1/p' "${LOWER}/etc/group" | head -n 1)
    [ -n "$cred_gid" ] || halt "the verified root has no occamgrp group: its agent could not read the enrolment credential"
    chown "0:${cred_gid}" "$CRED_FILE" && chmod 0640 "$CRED_FILE" \
        || halt "the enrolment credential could not be handed to the agent's group"
fi
# <<< credential-owner

# ---------------------------------------------------------------- /data
if /usr/sbin/cryptsetup isLuks /dev/vdb; then
    if /usr/sbin/cryptsetup open --key-file "$KEY" /dev/vdb data 2>/dev/null; then
        OPENED=current
    elif [ -s "$NEXT" ] && /usr/sbin/cryptsetup open --key-file "$NEXT" /dev/vdb data; then
        # A rotation already applied on an earlier boot, before the tenant
        # finalised it: the next key is the one the volume holds now.
        OPENED=next
    else
        halt "the released key does not open /data: another key, or a header changed on the host"
    fi
    log "/data unlocked (${OPENED} key)"
    # ---- rotation: add the next key, remove the current one, prove both
    if [ "$OPENED" = current ] && [ -s "$NEXT" ]; then
        log "re-keying /data: the tenant released a next key"
        /usr/sbin/cryptsetup luksAddKey -q --key-file "$KEY" /dev/vdb "$NEXT" \
            || halt "luksAddKey of the next key failed; /data still opens with the current one"
        /usr/sbin/cryptsetup open --test-passphrase --key-file "$NEXT" /dev/vdb \
            || halt "the next key was added and does not open /data: not removing the current one"
        /usr/sbin/cryptsetup luksRemoveKey -q /dev/vdb "$KEY" \
            || halt "could not remove the current key after adding the next one"
        if /usr/sbin/cryptsetup open --test-passphrase --key-file "$KEY" /dev/vdb 2>/dev/null; then
            halt "the previous key still opens /data after its removal"
        fi
        log "/data re-keyed: the next key opens it and the previous one no longer does"
    fi
else
    # First boot: a volume with no LUKS header is formatted HERE, with the
    # released key, so the key never exists outside this guest. A host that
    # wipes the volume to trigger this gains nothing it did not have - it
    # already controls whether the data exists; it still cannot read it.
    log "first boot: /data has no LUKS header - formatting it with the released key"
    /usr/sbin/cryptsetup luksFormat -q --type luks2 --integrity hmac-sha256 --key-file "$KEY" /dev/vdb \
        || halt "luksFormat /data failed"
    /usr/sbin/cryptsetup open --key-file "$KEY" /dev/vdb data || halt "the volume just formatted does not open"
    /usr/sbin/mke2fs -q -t ext4 -L occamdata /dev/mapper/data || halt "mkfs /data failed"
fi
for k in "$KEY" "$NEXT"; do
    [ -e "$k" ] || continue
    shred -u "$k" || rm -f "$k"
    [ -e "$k" ] && halt "a disk key could not be removed from /run"
done
mount -t ext4 /dev/mapper/data "$DATA" || halt "the unlocked /data does not mount"

# ---------------------------------------------------------------- overlay root
# >>> overlay-dirs
# The base system stays the measured, read-only one; what the running system
# writes goes to the upper layer: on /data (encrypted, integrity-protected,
# persistent - the customer's state) or on a tmpfs (OVERLAY=tmpfs, lost at
# every power-off).
if [ "$OVERLAY" = data ]; then
    UPPER_BASE=$DATA/overlay
else
    UPPER_BASE=/run/occam-image/overlay
fi
# <<< overlay-dirs
if [ "$OVERLAY" = tmpfs ]; then
    mkdir -p "$UPPER_BASE" && mount -t tmpfs -o mode=0755 overlay-upper "$UPPER_BASE" \
        || halt "tmpfs for the overlay"
fi
mkdir -p "$UPPER_BASE/upper" "$UPPER_BASE/work" || halt "overlay directories under ${UPPER_BASE}"
mount -t overlay overlay -o "lowerdir=${LOWER},upperdir=${UPPER_BASE}/upper,workdir=${UPPER_BASE}/work" /newroot \
    || halt "the overlay root does not mount"
[ -x /newroot/sbin/init ] || [ -L /newroot/sbin/init ] || halt "the root has no /sbin/init"
log "overlay root mounted (upper on ${OVERLAY}); switching to the verified root"

# ---------------------------------------------------------------- switch
mkdir -p /newroot/dev /newroot/run 2>/dev/null
# Said before /dev moves: after it, /dev/console is no longer at that path.
# image-guest.sh waits for this line.
log "switch_root to /sbin/init of image ${IMAGE_ID}"
mount --move /dev /newroot/dev   || halt "move /dev"
mount --move /run /newroot/run   || halt "move /run"
umount /sys/kernel/config 2>/dev/null
umount /sys /proc 2>/dev/null
exec switch_root /newroot /sbin/init
halt "switch_root returned"
