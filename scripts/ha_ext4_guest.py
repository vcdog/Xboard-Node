"""Launch the fault binary in a network-isolated QEMU guest with a fresh tmpfs disk."""
import os
import subprocess
import time


def run_guest(folder, binary):
    def docker(*args):
        return subprocess.check_output(["docker", *args]).decode().strip()

    if docker("context", "show") != "desktop-linux" or os.getenv("DOCKER_HOST"):
        raise RuntimeError("requires local Docker Desktop")
    boot = folder / "boot.sh"
    init = folder / "init"
    boot.write_bytes(r"""#!/bin/sh
set -eu
umask 077
cd /vm
FORWARD=restrict=on
test ! -e network.raw
 truncate -s 160M network.raw
 mkfs.ext4 -q -F network.raw
mkdir -p root/bin root/dev root/proc root/sys root/tmp root/data root/modules
cp /bin/busybox.static root/bin/busybox
cp /node root/node
cp /init root/init
chmod 755 root/init root/node
if [ ! -e root/modules/000.ko ]; then
k=$(ls /lib/modules | head -1)
i=0
for mod in virtio_blk virtio_net ext4; do
 modprobe -S "$k" --show-depends "$mod" | awk '/^insmod/{print $2}' | while read -r f; do
  i=$(ls root/modules | wc -l)
  gzip -dc "$f" >root/modules/$(printf %03d "$i").ko
 done
done
fi
(cd root && find . | cpio -o -H newc >/tmp/initrd)
exec qemu-system-x86_64 -accel tcg -cpu max -smp 1 -m 360 -nodefaults -display none -monitor none -no-shutdown -kernel /boot/vmlinuz-virt -initrd /tmp/initrd -append 'console=ttyS0 quiet panic=0 random.trust_cpu=on' -chardev socket,id=tty,path=/tmp/tty,server=on,wait=off,logfile=/tmp/console -serial chardev:tty -drive file=network.raw,format=raw,if=virtio,cache=directsync -netdev "user,id=lan,$FORWARD" -device virtio-net-pci,netdev=lan
""".encode())
    init.write_bytes(r"""#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
for x in /modules/*; do insmod "$x" || echo MODULE_ERROR; done
ip link set lo up

mount -t ext4 /dev/vda /data || exit 1
chmod 700 /data
export TMPDIR=/data XSE_EXT4_LAB=1
/node -test.v -test.timeout=180s -test.run '^TestHAFaultOverlay$'
echo "GUEST_RESULT $?"
umount /data && poweroff -f
""".encode())
    name = docker("create", "--rm", "--network", "none", "--memory", "600m",
                  "--tmpfs", "/vm:rw,exec,size=280m", "-v", str(binary)+":/node:ro",
                  "local/xse-vm:ha", "sh", "/boot.sh")
    try:
        docker("cp", str(init), name+":/init")
        docker("cp", str(boot), name+":/boot.sh")
        docker("start", name)
        for _ in range(130):
            time.sleep(2)
            log = docker("exec", name, "sh", "-c", "cat /tmp/console 2>/dev/null || true")
            if "Power down" in log or "Kernel panic" in log:
                break
        print(log)
        if "GUEST_RESULT 0" not in log or log.count("remounted ext4 before recovery") != 15 or "Power down" not in log:
            raise RuntimeError("ext4 acceptance failed")
    finally:
        docker("stop", "-t", "2", name)
