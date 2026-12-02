# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check the native inventory against real, disposable APFS images."""
import errno
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

IMAGE = Path(__file__).resolve().parents[2] / 'image'
sys.path.insert(0, str(IMAGE))
from packed_ramdisk import PAGE, pack, regions
import trust_gate


@unittest.skipUnless(sys.platform == 'darwin', 'requires macOS DiskImages and Clang')
class DarwinInventory(unittest.TestCase):
    def test_large_sparse_seed_records_allocated_pages(self):
        with tempfile.TemporaryDirectory(prefix='erhai-sparse-seed-') as temp:
            raw, packed = Path(temp) / 'raw.img', Path(temp) / 'packed.img'
            size = 3 << 30
            offset = (2 << 30) + PAGE
            payload = b'x' * PAGE
            with raw.open('xb') as stream:
                stream.truncate(size)
                stream.seek(offset)
                stream.write(payload)
            pack(raw, packed)
            self.assertEqual(regions(packed.read_bytes()), (size, [(offset, payload)]))

    def test_large_sparse_seed_stops_on_seek_error(self):
        with tempfile.TemporaryDirectory(prefix='erhai-sparse-seed-') as temp:
            raw, packed = Path(temp) / 'raw.img', Path(temp) / 'packed.img'
            with raw.open('xb') as stream:
                stream.truncate(3 << 30)
            with patch('os.lseek', side_effect=OSError(errno.EIO, 'input/output error')):
                with self.assertRaisesRegex(OSError, 'input/output error'):
                    pack(raw, packed)
            self.assertFalse(packed.exists())

    def test_signed_binary_in_root_windows_and_data_seed(self):
        with tempfile.TemporaryDirectory(prefix='erhai-apfs-test-') as temp:
            work = Path(temp)
            files = work / 'files'
            files.mkdir()
            program = files / 'fixture'
            subprocess.run(['xcrun', 'clang', '-x', 'c', '-', '-o', program],
                           input='int main(void) { return 0; }\n', text=True, check=True)
            signature = subprocess.run(['codesign', '-dvvvv', program], check=True,
                                       capture_output=True, text=True).stderr
            expected, = (line.split('=', 1)[1] for line in signature.splitlines()
                         if line.startswith('CDHash='))

            raw = work / 'fixture.dmg'
            subprocess.run(['hdiutil', 'create', '-size', '64m', '-layout', 'NONE',
                            '-fs', 'APFS', '-volname', 'ErhaiFixture', raw],
                           check=True, capture_output=True)
            mount = work / 'mount'
            mount.mkdir()
            attached = subprocess.check_output(['hdiutil', 'attach', '-nobrowse',
                                                '-mountpoint', mount, '-plist', raw])
            device = plistlib.loads(attached)['system-entities'][0]['dev-entry']
            try:
                shutil.copy2(program, mount)
            finally:
                subprocess.run(['hdiutil', 'detach', device], check=True, capture_output=True)
            root = work / 'root.img'
            size = raw.stat().st_size
            header = bytearray(4096)
            struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', 1, 2, 4096 + 2 * size)
            for index, label in enumerate((b'OS', b'SystemOS')):
                struct.pack_into('<32sQQ', header, 24 + 128 * index, label, 4096 + size * index, size)
            with root.open('wb') as stream:
                stream.write(header)
                for _ in range(2):
                    with raw.open('rb') as volume:
                        shutil.copyfileobj(volume, stream)
            seed = work / 'seed.img'
            pack(raw, seed)
            original = hashlib.sha256(root.read_bytes()).hexdigest()
            subprocess.run([sys.executable, IMAGE / 'trust_gate.py', '--root-image', root,
                            '--data-seed', seed, '--work', work], check=True)
            scanned = json.loads((work / 'inventory.json').read_text())
            actual = {(record['path'], record['cdhash']) for record in scanned['records']}
            self.assertEqual(actual, {(f'/image/{label}/fixture', expected)
                                      for label in ('OS', 'SystemOS', 'Data')})
            reused = trust_gate.scan(root, seed, work, work / 'macho-inventory-macos',
                                     root_inventory=work / 'root-inventory.json')
            self.assertEqual(scanned, reused)
            with root.open('rb') as stream:
                self.assertEqual(original, hashlib.file_digest(stream, 'sha256').hexdigest())
