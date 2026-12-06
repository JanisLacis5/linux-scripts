#!/usr/bin/env bash
set -euo pipefail

VM_DIR="${HOME}/dev/builds_linux"

MEMORY="2048"
CPUS="2"

usage() {
    cat <<EOF
Usage:
  $0 <build-dir> <disk-image> [vm-number]

Examples:
  $0 ./build images/ubuntu.img
  $0 ./net-build images/ubuntu-vm2.img

Relative build directories resolve from the current directory.
Relative disk images resolve from ${VM_DIR}.
The Ubuntu root filesystem must be on /dev/vda1.

The VM number selects unique host ports:
  SSH: 2221 + vm-number (2222 for VM 1)
  GDB: 1234 + vm-number (1235 for VM 1)

If vm-number is omitted, it is inferred from a -vmN image suffix;
images without that suffix use VM number 1.
EOF
}

if [[ $# -lt 2 || $# -gt 3 ]]; then
    usage
    exit 1
fi

KERNEL_BUILD_DIR="$1"
DISK_INPUT="$2"
KERNEL_IMAGE="${KERNEL_BUILD_DIR}/arch/x86/boot/bzImage"

if [[ "$DISK_INPUT" = /* ]]; then
    DISK="$DISK_INPUT"
else
    DISK="${VM_DIR}/${DISK_INPUT}"
fi

DISK_DIR="${DISK%/*}"
DISK_FILENAME="${DISK##*/}"
DISK_STEM="${DISK_FILENAME%.*}"

if [[ $# -eq 3 ]]; then
    VM_NUMBER="$3"
elif [[ "$DISK_STEM" =~ -vm([1-9][0-9]*)$ ]]; then
    VM_NUMBER="${BASH_REMATCH[1]}"
else
    VM_NUMBER="1"
fi

if [[ ! "$VM_NUMBER" =~ ^[1-9][0-9]*$ ]]; then
    echo "Invalid VM number: $VM_NUMBER (expected a positive integer)" >&2
    usage
    exit 1
fi

SSH_PORT=$((2221 + VM_NUMBER))
GDB_PORT=$((1234 + VM_NUMBER))

SEED="${DISK_DIR}/seed-${DISK_STEM}.img"

if [[ ! -f "$DISK" ]]; then
    echo "Missing disk image: $DISK"
    exit 1
fi

if [[ ! -f "$SEED" ]]; then
    echo "Missing cloud-init seed image: $SEED"
    exit 1
fi

COMMON_ARGS=(
    qemu-system-x86_64
    -enable-kvm
    -m "$MEMORY"
    -smp "$CPUS"
    -drive "file=${DISK},format=qcow2,if=virtio"
    -drive "file=${SEED},format=raw,if=virtio"
    -virtfs "local,path=${KERNEL_BUILD_DIR},mount_tag=kernelbuild,security_model=mapped-xattr,readonly=off"
    # have this next to the build dir
    -virtfs "local,path=${KERNEL_BUILD_DIR}/../custom_scripts,mount_tag=custom_scripts,security_model=mapped-xattr,readonly=off"
    # Management NIC
    -netdev "user,id=mgmt,hostfwd=tcp::${SSH_PORT}-:22"
    -device virtio-net-pci,netdev=mgmt

    # Development NIC
    -netdev tap,id=test,ifname=tap-test,script=no,downscript=no,vhost=on \
    -device virtio-net-pci,netdev=test
    -gdb "tcp::${GDB_PORT}"
    -nographic
)

if [[ ! -f "$KERNEL_IMAGE" ]]; then
    echo "Missing kernel image: $KERNEL_IMAGE"
    exit 1
fi

exec "${COMMON_ARGS[@]}" \
    -kernel "$KERNEL_IMAGE" \
    -append "root=/dev/vda1 console=ttyS0 rootwait rw nokaslr"
