#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise real host framing against a PTY and a command-recording executable."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import pty
import shlex
import subprocess
import sys
import tempfile
import threading
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
import transport
from transport import Fastboot, Serial


class TransportTest(unittest.TestCase):
    def test_serial_roundtrip_and_exit_status(self):
        master, slave = pty.openpty()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.bin'
            # Two and a half pieces: incompressible bytes, then a padded image's zeros and text.
            source.write_bytes(os.urandom(transport.CHUNK) + bytes(transport.CHUNK) + bytes(range(256)) * 8192)
            upload = root / 'upload.bin'
            output = root / 'output.bin'
            # The actual target server is POSIX shell; run it through bash so the
            # host checks framing, terminal echo and exit propagation unchanged.
            server = (REPO / 'boot/installer/server').read_text()
            if sys.platform == 'darwin':
                # The target has BusyBox in /bin. The equivalent macOS utilities live in /usr/bin.
                server = server.replace('export PATH=/bin ', 'export PATH=/bin:/usr/bin ', 1)
            process = subprocess.Popen(['bash', '-c', server],
                                       stdin=master, stdout=master, stderr=master,
                                       start_new_session=True)
            try:
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    serial = Serial(os.ttyname(slave))
                    self.assertEqual(serial.run("printf 'first\\nsecond\\n'"), 'first\nsecond')
                    before = serial.sequence
                    serial.upload(source, str(upload))
                    # One command clears the target, then one per piece; the line is framed again right after.
                    self.assertEqual(serial.sequence - before, 1 + 3)
                    self.assertEqual(upload.read_bytes(), source.read_bytes())
                    self.assertEqual(serial.run('echo after'), 'after')
                    serial.download(str(upload), output)
                    self.assertEqual(source.read_bytes(), output.read_bytes())
                    with self.assertRaises(RuntimeError):
                        serial.run('exit 7')
                    with self.assertRaisesRegex(RuntimeError, 'Download of .* failed'):
                        serial.download(str(root / 'missing'), root / 'missing.out')
                    serial.close()
                # The log names the transfer once and then reports progress only.
                uploads = [line for line in log.getvalue().splitlines() if line.startswith('SERIAL upload')]
                self.assertEqual(uploads[0], f'SERIAL upload {source} -> {upload} ({source.stat().st_size} bytes)')
                self.assertEqual([line.split()[2] for line in uploads[1:]], ['40%', '80%', '100%'])
            finally:
                process.terminate()
                process.wait(timeout=5)
                os.close(master)
                os.close(slave)

    def test_fastboot_executable_records_exact_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / 'fake-fastboot'
            log = root / 'commands.jsonl'
            fake.write_text('#!' + sys.executable + '\nimport sys,json\n'
                            'with open(' + repr(str(log)) + ', "a") as out: out.write(json.dumps(sys.argv[1:])+"\\n")\n'
                            'print("(bootloader) current-slot: a\\nOKAY")\n')
            fake.chmod(0o755)
            fb = Fastboot('FIXTURE', str(fake))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(fb.variable('current-slot'), 'a')
                fb.flash('macos_root', root / 'root image.sparse')
            commands = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(commands, [['-s', 'FIXTURE', 'getvar', 'current-slot'],
                              ['-s', 'FIXTURE', '-S', '256M', 'flash', 'macos_root', str(root / 'root image.sparse')]])


if __name__ == '__main__':
    unittest.main()
