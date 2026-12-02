# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 yzddMr6
# The one-volume-at-a-time helper pattern follows GunyahVM's macOS assembly helper
# (src/gunyahvm/macos_create.py) and macOS-DroidVM's scripts/make-macos-disk.py.
"""APFS on a Linux host: the pinned apfsprogs and linux-apfs-rw, and a throwaway KVM guest that runs them.

Linux writes APFS only through the out-of-tree linux-apfs-rw module, which has crashed hosts in large copies
(macOS-DroidVM, make-macos-disk.py). So the module never loads into the build host's kernel: each job boots
a selected Linux kernel image under KVM with a small initramfs (busybox, GNU tar, apfs.ko built for that
kernel) and the job's disk images as virtio disks (/dev/vda, /dev/vdb, ... in the order given), runs one
shell script and powers off. A module crash ends the guest, not the host. mkapfs runs on the host: it only
writes a file.

Host needs: qemu-system-x86_64 with /dev/kvm, busybox-static, git, make and the compiler used by the guest
headers. The build entry point extracts the pinned kernel and headers into its output directory.
"""
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = HERE.parent / 'pins/image-tools.lock.toml'
OK = 'APFS-JOB-OK'


class Failed(Exception):
    pass


def run(command, **options):
    return subprocess.run([str(c) for c in command], check=True, **options)


def sha256_file(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class Tools:
    """The pinned APFS tools, built under WORK/tools (kept between runs)."""

    def __init__(self, work, release=None, kernel=None):
        self.work = Path(work) / 'tools'
        self.work.mkdir(parents=True, exist_ok=True)
        self.lock = tomllib.loads(LOCK.read_text())
        self.release = release or self.lock['guest']['release']
        self.kernel_image = Path(kernel) if kernel else Path(f'/boot/vmlinuz-{self.release}')
        self.headers = Path(f'/lib/modules/{self.release}/build')
        if not release and not kernel and os.environ.get('APFS_GUEST_ROOT'):
            root = Path(os.environ['APFS_GUEST_ROOT'])
            self.kernel_image = root / 'boot' / ('vmlinuz-' + self.release)
            self.headers = root / 'usr/src' / ('linux-headers-' + self.release)

    def source(self, name):
        """A clean checkout of the pinned commit with the pinned patches applied."""
        pin = self.lock[name]
        tree = self.work / f'{name}-{pin["commit"][:8]}'
        stamp = tree / '.pinned'
        patches = [*pin.get('patches', [])]
        if sys.platform == 'darwin':
            patches.extend(pin.get('darwin_patches', []))
        patch_ids = [sha256_file(HERE / p) for p in patches]
        identity = '\n'.join([pin['commit'], *patch_ids])
        if stamp.is_file() and stamp.read_text() == identity:
            return tree
        if tree.exists():
            shutil.rmtree(tree)
        archive = os.environ.get(pin.get('archive_env', ''), '')
        if archive:
            # An offline copy: `git archive --prefix=NAME-SHORT/` of the commit, checked by its digest.
            if sha256_file(archive) != pin['archive_sha256']:
                raise Failed(f'{archive}: not the pinned {name} archive')
            run(['tar', '-xzf', archive, '-C', self.work])
            unpacked = self.work / f'{name}-{pin["commit"][:8]}'
            if not unpacked.is_dir():
                raise Failed(f'{archive}: no {unpacked.name}/ inside')
        else:
            run(['git', 'clone', '--quiet', '--filter=blob:none', '--no-checkout', pin['git'], tree])
            run(['git', '-C', tree, 'checkout', '--quiet', pin['commit']])
            head = subprocess.check_output(['git', '-C', tree, 'rev-parse', 'HEAD'], text=True).strip()
            if head != pin['commit']:
                raise Failed(f'{name}: checked out {head}, pinned {pin["commit"]}')
        for patch in patches:
            run(['patch', '-s', '-p1', '-d', tree, '-i', HERE / patch])
        stamp.write_text(identity)
        return tree

    def mkapfs(self):
        tree = self.source('apfsprogs')
        binary = tree / 'mkapfs/mkapfs'
        if not binary.is_file():
            run(['make', '-s', '-C', tree / 'mkapfs'], stdout=subprocess.DEVNULL)
        return binary

    def apfsck(self):
        tree = self.source('apfsprogs')
        binary = tree / 'apfsck/apfsck'
        if not binary.is_file():
            run(['make', '-s', '-C', tree / 'apfsck'], stdout=subprocess.DEVNULL)
        return binary

    def module(self):
        tree = self.source('linux-apfs-rw')
        built = tree / f'apfs-{self.release}.ko'
        if built.is_file():
            return built
        if not (self.headers / 'Makefile').is_file():
            raise Failed(f'no kernel headers for {self.release} ({self.headers})')
        (tree / 'version.h').write_text(f'#define GIT_COMMIT "{self.lock["linux-apfs-rw"]["commit"][:8]}"\n')
        run(['make', '-s', '-C', self.headers, f'M={tree}', f'-j{min(8, os.cpu_count() or 1)}', 'modules'],
            stdout=subprocess.DEVNULL)
        shutil.copy2(tree / 'apfs.ko', built)
        return built

    def kernel(self):
        if not os.access(self.kernel_image, os.R_OK):
            raise Failed(f'supply a readable guest kernel for {self.release}')
        return self.kernel_image


def _binaries():
    """GNU tar and its libraries (busybox's tar keeps neither every owner nor every hard link)."""
    files = {shutil.which('tar')}
    for line in subprocess.check_output(['ldd', shutil.which('tar')], text=True).splitlines():
        parts = line.split()
        for part in parts:
            if part.startswith('/'):
                files.add(part)
    return sorted(Path(f) for f in files)


INIT = """#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/usr/bin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /tmp /m
mount -t tmpfs tmp /tmp
insmod /apfs.ko || { echo APFS-JOB-FAILED insmod; poweroff -f; }
echo 3 > /proc/sys/kernel/printk
sh -e /job.sh
status=$?
sync
echo
if [ $status = 0 ]; then echo APFS-JOB-OK; else echo "APFS-JOB-FAILED $status"; fi
poweroff -f
"""


def initramfs(tools, script, path):
    root = path.with_suffix('.d')
    if root.exists():
        shutil.rmtree(root)
    for directory in ('bin', 'dev', 'proc', 'sys', 'tmp', 'm', 'usr/bin'):
        (root / directory).mkdir(parents=True, exist_ok=True)
    busybox = shutil.which('busybox')
    if not busybox or 'statically linked' not in subprocess.check_output(['file', '-L', busybox], text=True):
        raise Failed('a static busybox is needed (Debian/Ubuntu: busybox-static)')
    shutil.copy2(busybox, root / 'bin/busybox')
    for binary in _binaries():
        target = root / str(binary).lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, target)
    shutil.copy2(tools.module(), root / 'apfs.ko')
    (root / 'init').write_text(INIT)
    (root / 'job.sh').write_text(script)
    os.chmod(root / 'init', 0o755)
    listing = subprocess.check_output(['find', '.', '-print0'], cwd=root)
    with open(path, 'wb') as out:
        subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc', '-R', '0:0', '-0'], cwd=root, input=listing,
                       stdout=out, check=True)
    shutil.rmtree(root)
    return path


def job(tools, name, script, disks, log, memory_mib=4096, cpus=4, timeout=7200, ranges=None):
    """Run SCRIPT with DISKS [(path, writable)] as /dev/vda...; console goes to LOG.

    RANGES optionally maps a disk index to an (offset, size) byte window.
    """
    work = tools.work.parent
    image = initramfs(tools, script, work / f'{name}.initramfs')
    command = ['qemu-system-x86_64', '-enable-kvm', '-cpu', 'host', '-m', str(memory_mib), '-smp', str(cpus),
               '-kernel', tools.kernel(), '-initrd', image, '-append', 'console=ttyS0 panic=-1 loglevel=3',
               '-nographic', '-no-reboot', '-nodefaults', '-serial', 'stdio']
    for index, (path, writable) in enumerate(disks):
        if not Path(path).is_file():
            raise Failed(f'guest disks must be regular image files: {path}')
        filename = str(Path(path).resolve()).replace(',', ',,')
        window = (f",offset={ranges[index][0]},size={ranges[index][1]}" if ranges and index in ranges else "")
        command += ['-drive', f'file={filename},format=raw{window},if=virtio,cache=writeback,aio=threads,'
                              f'readonly={"off" if writable else "on"},discard=unmap']
    print(f'helper {name}: ' + ' '.join(f'{Path(p).name}{"" if w else "(ro)"}' for p, w in disks), flush=True)
    with open(log, 'w') as out:
        try:
            result = subprocess.run([str(c) for c in command], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                           timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            raise Failed(f'helper {name}: no result in {timeout} s (log {log})')
    image.unlink()
    text = Path(log).read_text(errors='replace')
    if result.returncode or OK not in text.splitlines():
        tail = '\n'.join(text.splitlines()[-25:])
        raise Failed(f'helper {name} failed (log {log}):\n{tail}')
    return text


def q(value):
    return shlex.quote(str(value))
