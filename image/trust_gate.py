# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Inventory final APFS bytes, construct their trust cache, and gate boot payloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import uuid
import tomllib

import apfs_vm
from packed_ramdisk import regions


def prepare_scanner(work):
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    project = Path(__file__).resolve().parents[1]
    if platform.system() == 'Darwin':
        scanner = work / 'macho-inventory-macos'
        subprocess.run(['xcrun', 'clang', '-O2', project / 'image/macho_inventory.c',
                        '-o', scanner], check=True)
        return scanner
    image = tomllib.loads((project / 'pins/kernel-build.lock.toml').read_text())['container']['image']
    subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}',
                    '--memory', '2g', '--cpus', '2', '-v', f'{project}:/project:ro', '-v', f'{work}:/work', image,
                    'gcc', '-O2', '-static', '/project/image/macho_inventory.c', '-o', '/work/macho-inventory'], check=True)
    return work / 'macho-inventory'


def inventory_records(path):
    records = []
    with Path(path).open('rb') as f:
        if f.read(8) != b'MACHINV1':
            raise ValueError(f'{path}: incomplete Mach-O inventory')
        while True:
            header = f.read(20)
            if len(header) != 20:
                raise ValueError(f'{path}: truncated inventory')
            length, cpu, sub, kind, size = struct.unpack('<5I', header)
            if not length:
                break
            name = f.read(length).decode('utf-8', 'surrogateescape')
            blob = f.read(size)
            if len(blob) != size:
                raise ValueError(f'{name}: truncated signature')
            directories = []
            if size:
                magic, total, count = struct.unpack_from('>III', blob)
                if magic != 0xfade0cc0 or total > size or 12 + count * 8 > total:
                    raise ValueError(f'{name}: invalid embedded signature')
                for i in range(count):
                    slot, at = struct.unpack_from('>II', blob, 12 + i * 8)
                    if at + 8 > total:
                        raise ValueError(f'{name}: invalid signature slot')
                    tag, n = struct.unpack_from('>II', blob, at)
                    if at + n > total:
                        raise ValueError(f'{name}: invalid signature length')
                    if tag != 0xfade0c02:
                        continue
                    if n < 44:
                        raise ValueError(f'{name}: short CodeDirectory')
                    algorithm = blob[at + 37]
                    hashes = {1: 'sha1', 2: 'sha256', 3: 'sha256', 4: 'sha384'}
                    if algorithm not in hashes:
                        raise ValueError(f'{name}: unsupported CodeDirectory hash {algorithm}')
                    digest = hashlib.new(hashes[algorithm], blob[at:at+n]).digest()[:20]
                    directories.append((algorithm, digest.hex()))
            # XNU prefers full SHA-256 over truncated SHA-256, and SHA-384 over either.
            rank = {1: 1, 3: 2, 2: 3, 4: 4}
            best = max(directories, key=lambda d: rank[d[0]]) if directories else (0, None)
            records.append(dict(path=name, cpu=cpu, subtype=sub, filetype=kind, hash_type=best[0], cdhash=best[1]))
    return records


def root_stat(path):
    st = Path(path).stat()
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def root_windows(path):
    with Path(path).open('rb') as f:
        h = f.read(4096)
    magic, version, count, total = struct.unpack_from('<8sIIQ', h)
    if magic != b'SHNGROOT' or version != 1 or count != 2 or total != Path(path).stat().st_size:
        raise ValueError('Expected the assembled OS/SystemOS root image')
    result = []
    end = 4096
    for i, expected in enumerate(('OS', 'SystemOS')):
        name, offset, size = struct.unpack_from('<32sQQ', h, 24 + 128*i)
        if (name.rstrip(b'\0') != expected.encode() or not size or size % 4096
            or offset % 4096 or offset < end or offset + size > total):
            raise ValueError(f'Invalid {expected} window in root image')
        result.append((expected, offset, size))
        end = offset + size
    return result


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path else None


def darwin_inventory(root_image, windows, named_seeds, work, scanner):
    from apfs_darwin import copy_window, mount_readonly

    records = []
    # DiskImages cannot mount onto some external work volumes, including APFS with ownership disabled.
    with (tempfile.TemporaryDirectory(prefix='apfs-inventory-', dir=work) as temp,
          tempfile.TemporaryDirectory(prefix='apfs-mounts-', dir='/private/tmp') as mount_directory):
        temp = Path(temp)
        mounts = Path(mount_directory)
        sources = []
        for name, offset, size in windows:
            image = temp / f'{name}.img'
            copy_window(root_image, offset, size, image)
            sources.append((name, image))
        for name, source in [*sources, *named_seeds]:
            inventory = temp / f'{name}.inventory'
            with mount_readonly(source, mounts / name) as mount, inventory.open('xb') as output:
                subprocess.run([scanner, mount], check=True, stdout=output)
            prefix = f'{mount}/'
            for entry in inventory_records(inventory):
                if not entry['path'].startswith(prefix):
                    raise ValueError(f'{name}: inventory path outside the mounted image')
                entry['path'] = f'/image/{name}/' + entry['path'][len(prefix):]
                records.append(entry)
    return records


def linux_inventory(root_image, windows, named_seeds, work, scanner):
    labels = [name for name, _, _ in windows] + [name for name, _ in named_seeds]
    disks = [(root_image, False) for _ in windows] + [(p, False) for _, p in named_seeds]
    outputs = [work / (name + '.inventory') for name in labels]
    for p in outputs:
        with p.open('wb') as f:
            f.truncate(1024 << 20)
    count = len(disks)
    disks += [(p, True) for p in outputs]
    script = ''
    for i, name in enumerate(labels):
        mount = '/image/' + name
        script += f'mkdir -p {mount}\nmount -t apfs -o ro /dev/vd{chr(97+i)} {mount}\n'
        script += f'{apfs_vm.q(scanner)} {mount} > /dev/vd{chr(97+count+i)}\numount {mount}\n'
    original = apfs_vm._binaries
    apfs_vm._binaries = lambda: [*original(), Path(scanner)]
    try:
        tools = apfs_vm.Tools(work)
        guest = tools.work / ('guest-' + tools.release)
        if guest.is_dir():
            tools.kernel_image = guest / 'boot' / ('vmlinuz-' + tools.release)
        apfs_vm.job(tools, 'macho-inventory', script, disks, work / 'inventory.log',
                    timeout=1800, ranges={i: (off, size) for i, (_, off, size) in enumerate(windows)})
    finally:
        apfs_vm._binaries = original
    return [r for p in outputs for r in inventory_records(p)]


def scan(root_image, data_seed, work, scanner, root_inventory=None, project_image=None):
    work = Path(work); work.mkdir(parents=True, exist_ok=True)
    packed = [('Data', data_seed)] + ([('Project', project_image)] if project_image else [])
    windows = [] if root_inventory else root_windows(root_image)
    inventory = darwin_inventory if platform.system() == 'Darwin' else linux_inventory
    with tempfile.TemporaryDirectory(prefix='inventory-seeds-', dir=work) as temp:
        named_seeds = []
        for name, source in packed:
            target = Path(temp) / f'{name}.img'
            logical, extents = regions(Path(source).read_bytes())
            with target.open('xb') as f:
                f.truncate(logical)
                for offset, block in extents:
                    f.seek(offset); f.write(block)
            named_seeds.append((name, target))
        records = inventory(root_image, windows, named_seeds, work, scanner)
    if root_inventory:
        root = json.loads(Path(root_inventory).read_text())
        st = Path(root_image).stat()
        if root['root_stat'] != [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]:
            raise ValueError('Root image changed since the supplied inventory')
        records = root['records'] + records
    else:
        st = Path(root_image).stat()
        (work / 'root-inventory.json').write_text(json.dumps(dict(root_stat=[st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns],
            records=[r for r in records if not r['path'].startswith(('/image/Data/', '/image/Project/'))]), indent=2) + '\n')
    inventory = dict(root_stat=root_stat(root_image), seed_sha256=file_sha256(data_seed), project_sha256=file_sha256(project_image),
                     records=records)
    _, excluded = signable_records(records)
    (work / 'non-user-executable.json').write_text(json.dumps(excluded, indent=2) + '\n')
    (work / 'inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')
    return inventory


def modules(blob):
    count, = struct.unpack_from('<I', blob)
    if count < 1 or 4 + 4*count > len(blob):
        raise ValueError('Invalid trust-cache module table')
    starts = struct.unpack_from(f'<{count}I', blob, 4)
    if starts[0] != 4 + 4*count or list(starts) != sorted(set(starts)):
        raise ValueError('Invalid trust-cache offsets')
    return [blob[a:b] for a, b in zip(starts, (*starts[1:], len(blob)))]


def trusted(blob):
    hashes = set()
    for module in modules(blob):
        version, _, count = struct.unpack_from('<I16sI', module)
        if version != 2 or len(module) != 24 + 24*count:
            raise ValueError('Expected version-2 trust cache')
        for i in range(count):
            at = 24 + 24*i
            hashes.add((module[at:at+20].hex(), module[at+20]))
    return hashes


def signable_records(records):
    # Inventory every slice. Unsigned GPU executables and boot-kernel images
    # have no AMFI CodeDirectory; do not manufacture a userspace hash for them.
    # A foreign unsigned FAT slice is not selected when a signed ARM64 slice
    # exists. An unsigned ARM64 userspace image always fails the gate.
    arm64 = {r['path'] for r in records if r['cpu'] == 0x100000c and r['cdhash']}
    checked, excluded = [], []
    for r in records:
        reason = None
        if not r['cdhash']:
            if r['cpu'] == 0x1000013 and r['filetype'] == 13:
                reason = 'MH_GPU_EXECUTE shader (GPU ISA)'
            elif r['path'].startswith('/image/OS/System/Library/Kernels/') and (r['subtype'] & 0x40000000 or r['cpu'] == 0x1000007):
                reason = 'boot kernel image (IMG4 authentication, no AMFI CodeDirectory)'
            elif r['cpu'] in (7, 0x1000007) and r['path'] in arm64:
                reason = 'unselected x86 FAT slice; signed ARM64 slice checked'
        if reason:
            excluded.append(dict(r, reason=reason))
        else:
            checked.append(r)
    return checked, excluded


def make_trust(records, base):
    records, _ = signable_records(records)
    missing = [r for r in records if not r['cdhash']]
    if missing:
        raise ValueError('Unsigned Mach-O files: ' + ', '.join(r['path'] for r in missing))
    entries = sorted({(r['cdhash'], r['hash_type']) for r in records} - trusted(base))
    raw = b''.join(bytes.fromhex(h) + bytes([t, 0, 0, 0]) for h, t in entries)
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, 'onepluspad-2pro-macos:' + hashlib.sha256(raw).hexdigest())
    own = struct.pack('<I16sI', 2, identifier.bytes, len(entries)) + raw
    layers = [own, *modules(base)]
    starts = []; at = 4 + 4*len(layers)
    for layer in layers:
        starts.append(at); at += len(layer)
    return struct.pack(f'<{len(layers)+1}I', len(layers), *starts) + b''.join(layers)


def payload(path):
    blob = Path(path).read_bytes()
    if blob.startswith(b'ANDROID!'):
        # A payload begins with four sizes and a 1024-byte command line, then an MH_FILESET KC.
        start = 0
        while True:
            pos = blob.find(b'\xcf\xfa\xed\xfe', start)
            if pos < 1040:
                if pos < 0: raise ValueError(f'{path}: no boot payload')
                start = pos + 4; continue
            if struct.unpack_from('<I', blob, pos+12)[0] == 12:
                sizes = struct.unpack_from('<4I', blob, pos-1040)
                if all(sizes) and pos-1040+1040+sum(sizes) <= len(blob):
                    blob = blob[pos-1040:]; break
            start = pos + 4
    sizes = struct.unpack_from('<4I', blob)
    parts = []; at = 1040
    for n in sizes:
        parts.append(blob[at:at+n]); at += n
    if at > len(blob) or len(parts[3]) != sizes[3]:
        raise ValueError(f'{path}: truncated payload')
    return parts


def gate(inventory, root_image, data_seed, images, project_image=None):
    if inventory['root_stat'] != root_stat(root_image):
        raise ValueError('Root image changed after signing inventory')
    if inventory['seed_sha256'] != hashlib.sha256(Path(data_seed).read_bytes()).hexdigest():
        raise ValueError('Data seed changed after signing inventory')
    if inventory.get('project_sha256') != file_sha256(project_image):
        raise ValueError('Project image changed after signing inventory')
    embedded = Path(data_seed).read_bytes() + (Path(project_image).read_bytes() if project_image else b'')
    records, excluded = signable_records(inventory['records'])
    if images:
        print(f"Inventory: {len(inventory['records'])} Mach-O slices; {len(excluded)} non-user-executable slices recorded separately")
    failed = []
    for image in images:
        parts = payload(image)
        if parts[2] != embedded:
            raise ValueError(f'{image}: embedded Data or project image differs from the scanned ones')
        hashes = trusted(parts[3])
        absent = [r for r in records if (r['cdhash'], r['hash_type']) not in hashes]
        for r in absent:
            print(f"MISSING {image}: {r['path']} cpu={r['cpu']:#x} cdhash={r['cdhash'] or 'UNSIGNED'}")
        print(f"{'FAIL' if absent else 'PASS'} {image}: {len(records)} Mach-O slices, {len(absent)} missing")
        failed += absent
    return not failed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root-image', type=Path, required=True)
    p.add_argument('--data-seed', type=Path, required=True)
    p.add_argument('--project-image', type=Path, help='packed project image carried after the Data seed')
    p.add_argument('--work', type=Path)
    p.add_argument('--scanner', type=Path)
    p.add_argument('--inventory', type=Path, help='reuse a scan bound to the unchanged root image and Data seed')
    p.add_argument('--root-inventory', type=Path)
    p.add_argument('--write-trustcache', type=Path)
    p.add_argument('--base-trustcache', type=Path)
    p.add_argument('--boot-image', action='append', default=[], type=Path)
    a = p.parse_args()
    if a.inventory:
        inventory = json.loads(a.inventory.read_text())
        gate(inventory, a.root_image, a.data_seed, [], a.project_image)
    else:
        if not a.work or (not a.scanner and platform.system() != 'Darwin'):
            p.error('scanning requires --work and, outside macOS, --scanner')
        scanner = a.scanner or prepare_scanner(a.work)
        inventory = scan(a.root_image, a.data_seed, a.work, scanner, a.root_inventory, a.project_image)
    if a.write_trustcache:
        if not a.base_trustcache:
            p.error('--write-trustcache requires --base-trustcache')
        a.write_trustcache.write_bytes(make_trust(inventory['records'], a.base_trustcache.read_bytes()))
    if a.boot_image and not gate(inventory, a.root_image, a.data_seed, a.boot_image, a.project_image):
        raise SystemExit(1)

if __name__ == '__main__':
    main()
