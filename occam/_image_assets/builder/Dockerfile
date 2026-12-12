# occam-image builder: the container `occam-image build` runs.
#
# Build context (the SDK CLI stages it; every file at its root):
#   Dockerfile          this file
#   build.py            the builder
#   tdx_launch.py       the expected TD measurement
#   tdx_image.py        the SDK's occam/tdx_image.py        (unchanged copy)
#   tdx_measurement.py  the SDK's occam/tdx_measurement.py  (unchanged copy)
#   okms_release.py     the SDK's occam/okms_release.py     (unchanged copy; the key mode okms)
#   image-init.sh       the guest's /init
#
# Two build arguments, both REQUIRED, deliberately without a default: a
# default would be a digest or a date nobody measured.
#
#   BASE_DIGEST  the sha256 digest of ubuntu:24.04 to pin, e.g. from
#                  docker buildx imagetools inspect ubuntu:24.04
#                or docker pull ubuntu:24.04 && docker inspect \
#                  --format '{{index .RepoDigests 0}}' ubuntu:24.04
#                Pass it as "sha256:<64 hex>".
#   SNAPSHOT     the Ubuntu archive snapshot every package comes from,
#                as snapshot.ubuntu.com names it: YYYYMMDDTHHMMSSZ
#                (e.g. 20261001T000000Z). Same date, same packages.
#
#   docker build --build-arg BASE_DIGEST=sha256:… --build-arg SNAPSHOT=… -t occam-image-builder .
#
# Run privileged (LUKS needs device-mapper, the root needs loop devices) with
# the host's /dev, so that loop and mapper nodes created after the container
# started are visible in it:
#
#   docker run --rm --privileged -v /dev:/dev -v <in>:/in:ro -v <out>:/out \
#       -e OCCAM_IMAGE_CONTAINER_DIGEST=<this image's digest> occam-image-builder --qcow2 /in/… …
#
# The staging tree and the plaintext root filesystem live on a tmpfs mounted
# by build.py: give the container memory for about 2.5x the used size of the
# customer's root partition.

# The default is pins.env's BASE_DIGEST, the same value `occam-image build
# --build-container` passes with --build-arg (pins.env stays the source:
# test_dockerfile_default_base_is_the_pinned_one holds the two equal). A
# digest of zeros, naming no image, was reported by image scanners as a base
# they could not scan; with no default at all, BuildKit printed at every
# build "InvalidDefaultArgInFrom".
ARG BASE_DIGEST=sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ubuntu:24.04@${BASE_DIGEST}

ARG SNAPSHOT
# snapshot.ubuntu.com answers http with a redirect to https, and the base image has no CA certificates: ca-certificates
# comes first from the live archive - it validates TLS to the snapshot and
# builds nothing - then every other package from the pinned snapshot.
RUN test -n "${SNAPSHOT}" || { echo "--build-arg SNAPSHOT=YYYYMMDDTHHMMSSZ is required (pins.env, beside this Dockerfile)" >&2; exit 1; } \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates \
 && sed -i -E "s#^URIs: .*#URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/#" /etc/apt/sources.list.d/ubuntu.sources \
 && grep -q "snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/" /etc/apt/sources.list.d/ubuntu.sources \
 && rm -rf /var/lib/apt/lists/* \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-utils cryptsetup-bin e2fsprogs busybox-static cpio kmod zstd xz-utils gzip \
      python3 python3-venv ca-certificates util-linux mount fdisk coreutils \
 && rm -rf /var/lib/apt/lists/*

# sev-snp-measure 0.0.13 is the version on the reference platform, and cryptography 50.0.1 the floor
# the decision-plane scripts install with it.
# UNVERIFIED: transitive dependencies are not hash-pinned; a lock file with
# --require-hashes has to be generated on a Linux host.
RUN python3 -m venv /opt/snp-measure \
 && /opt/snp-measure/bin/pip install --no-cache-dir 'sev-snp-measure==0.0.13' 'cryptography==50.0.1' \
 && ln -s /opt/snp-measure/bin/sev-snp-measure /usr/local/bin/sev-snp-measure \
 && sev-snp-measure --help >/dev/null

COPY build.py tdx_launch.py tdx_image.py tdx_measurement.py okms_release.py image-init.sh /opt/occam-image/
# The pins, for build.py's builder digest (part of the image id): the same
# files over the same base and snapshot give the same digest on any machine,
# where the local image id (docker image inspect) differs at every rebuild.
ARG BASE_DIGEST
ARG SNAPSHOT
ENV OCCAM_IMAGE_BASE_DIGEST=${BASE_DIGEST} OCCAM_IMAGE_SNAPSHOT=${SNAPSHOT}
RUN chmod 0755 /opt/occam-image/build.py /opt/occam-image/image-init.sh \
 && cpio --help | grep -q -- --reproducible \
 && ! ldd /bin/busybox >/dev/null 2>&1

# Root on purpose: the builder runs `docker run --privileged -v /dev:/dev`
# because LUKS2 and dm-verity need device-mapper, loop devices and mounts,
# which a non-root user cannot set up even in a privileged container. It runs
# on the customer's machine, on the customer's own image, and exits. Scanner
# rules DS002 (trivy) and missing-user-entrypoint (semgrep) are accepted for
# that reason.
# trivy:ignore:DS002
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["python3", "/opt/occam-image/build.py"]
