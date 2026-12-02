# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Mount raw APFS images through the macOS disk image driver."""
from contextlib import contextmanager
from pathlib import Path
import plistlib
import re
import subprocess


@contextmanager
def mount_image(image, mountpoint, *, readonly, owners):
    image = Path(image).resolve(strict=True)
    if not image.is_file():
        raise ValueError(f'{image}: expected an image file')
    with image.open('rb') as stream:
        stream.seek(32)
        if stream.read(4) != b'NXSB':
            raise ValueError(f'{image}: expected a raw APFS container')
    mountpoint = Path(mountpoint).resolve()
    mountpoint.mkdir()
    command = [
        'hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage',
        '-nobrowse', '-owners', 'on' if owners else 'off', '-mount', 'required',
        '-mountpoint', mountpoint, '-plist',
    ]
    if readonly:
        command.append('-readonly')
    attached = subprocess.check_output([*command, image])
    entities = plistlib.loads(attached)['system-entities']
    device = entities[0]['dev-entry']
    if not re.fullmatch(r'/dev/disk[0-9]+', device):
        raise ValueError(f'{image}: missing backing disk in hdiutil response')
    try:
        mounts = [Path(entry['mount-point']).resolve() for entry in entities if 'mount-point' in entry]
        if mounts != [mountpoint]:
            raise ValueError(f'{image}: expected exactly one mounted APFS volume')
        yield mountpoint
    finally:
        subprocess.run(['hdiutil', 'detach', device], check=True, stdout=subprocess.DEVNULL)


def mount_readonly(image, mountpoint):
    return mount_image(image, mountpoint, readonly=True, owners=False)


def copy_window(image, offset, size, output):
    """Extract a raw window for DiskImages, leaving fully zero blocks sparse."""
    zeros = bytes(8 << 20)
    with Path(image).open('rb') as source, Path(output).open('xb') as destination:
        source.seek(offset)
        remaining = size
        while remaining:
            count = min(remaining, len(zeros))
            block = source.read(count)
            if len(block) != count:
                raise ValueError(f'{image}: truncated APFS window')
            if block == zeros:
                destination.seek(count, 1)
            else:
                destination.write(block)
            remaining -= count
        destination.truncate(size)
