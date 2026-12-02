#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 yzddMr6
# The member-by-member download follows GunyahVM's macOS input code (src/gunyahvm/macos_inputs.py) and
# UniXNU-xiaomipad8pro's tooling/k273/ipsw-members.py (BSD-2-Clause-Patent, Copyright (c) 2026 Leo Zhang).
"""Fetch the pinned Apple inputs: single members of Apple's restore IPSWs, by HTTP range.

Only the members the build uses are downloaded (about 13 GB of the 27 GB macOS 27.3 IPSW). The lock
(pins/apple.lock.toml) names, for every member, the IPSW URL, the ZIP entry and its geometry (local
header offset, method, sizes, CRC-32) and the SHA-256 of its content. A member is downloaded in chunks
over several connections into NAME.part (the chunks done are recorded in NAME.part.json, so an
interrupted run resumes where it stopped), checked against the ZIP CRC-32 and the pinned SHA-256, and
only then renamed to NAME. A member already present with its pinned hash is skipped.

An Apple Encrypted Archive member (*.aea) is decrypted beside it on this host (tools/apple_aea.py; no
macOS tools): the FCS key its metadata names is fetched from Apple once and kept in CACHE/BUILD/keys/,
and the plain image's SHA-256 is pinned like a member's.

  fetch-inputs.py list  [--source BUILD]                 identities and components of an IPSW (from the server)
  fetch-inputs.py pin   [--source BUILD]                 (re)derive the members' geometry from the server; keeps hashes
  fetch-inputs.py fetch [--only NAME ...] [--small]      download, check, decrypt; record new hashes in the lock
  fetch-inputs.py verify                                 rehash every present file against the lock

Common options: --lock FILE (default: pins/apple.lock.toml beside this tool), --cache DIR (default:
$APPLE_CACHE or ./cache/apple; files go to CACHE/BUILD/), --jobs N (connections per member, default 6).
A hash the lock does not have yet is recorded on the first download (the lock then pins it); a hash it
has is enforced. Nothing fetched here belongs in a source repository.
"""
import argparse
import hashlib
import json
import os
import plistlib
import shutil
import struct
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.request
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import apple_aea  # noqa: E402

HERE = Path(__file__).resolve().parent
LOCK = HERE.parent / 'pins/apple.lock.toml'
CHUNK = 32 << 20
PIECE = 1 << 20
SMALL = 64 << 20
RETRIES = 12
OPENER = apple_aea.apple_opener()


class Failed(Exception):
    pass


# --- HTTP -------------------------------------------------------------------------------------------

def request(url, start=None, end=None, method='GET'):
    headers = {'Accept-Encoding': 'identity', 'User-Agent': 'fetch-inputs/1'}
    if start is not None:
        headers['Range'] = f'bytes={start}-{end}'
    response = OPENER(urllib.request.Request(apple_aea.official(url), headers=headers, method=method), timeout=60)
    apple_aea.official(response.geturl())
    return response


def head(url):
    with request(url, method='HEAD') as response:
        return int(response.headers['Content-Length']), response.headers.get('x-amz-meta-digest-sha256')


def get_range(url, start, end, total=None):
    for attempt in range(RETRIES):
        try:
            with request(url, start, end) as response:
                if response.status != 206 or (total and response.headers.get('Content-Range') != f'bytes {start}-{end}/{total}'):
                    raise OSError(f'not the requested range ({response.status} {response.headers.get("Content-Range")})')
                data = response.read()
            if len(data) != end - start + 1:
                raise OSError('short range response')
            return data
        except (OSError, urllib.error.URLError) as error:
            if attempt == RETRIES - 1:
                raise Failed(f'{url} {start}-{end}: {error}') from error
            time.sleep(min(30, 2 + 2 ** attempt))


# --- ZIP --------------------------------------------------------------------------------------------

class Ipsw:
    """The central directory of a remote ZIP (ZIP64 aware), read with two or three range requests."""

    def __init__(self, url):
        self.url = url
        self.size, self.server_sha256 = head(url)
        tail_start = max(0, self.size - (1 << 16) - 22)
        tail = get_range(url, tail_start, self.size - 1, self.size)
        at = tail.rfind(b'PK\x05\x06')
        if at < 0:
            raise Failed('no ZIP end of central directory')
        count, cd_size, cd_offset = struct.unpack_from('<HII', tail, at + 10)
        if 0xffff in (count,) or 0xffffffff in (cd_size, cd_offset):
            locator = tail.rfind(b'PK\x06\x07', 0, at)
            (record_at,) = struct.unpack_from('<Q', tail, locator + 8)
            record = get_range(url, record_at, record_at + 55, self.size)
            if record[:4] != b'PK\x06\x06':
                raise Failed('bad ZIP64 end of central directory')
            count, cd_size, cd_offset = struct.unpack_from('<QQQ', record, 32)
        directory = get_range(url, cd_offset, cd_offset + cd_size - 1, self.size)
        self.entries, at = {}, 0
        while at < len(directory):
            if directory[at:at + 4] != b'PK\x01\x02':
                raise Failed('bad ZIP central directory')
            method, crc, csize, usize = struct.unpack_from('<H4xIII', directory, at + 10)
            nlen, elen, clen = struct.unpack_from('<HHH', directory, at + 28)
            (offset,) = struct.unpack_from('<I', directory, at + 42)
            name = directory[at + 46:at + 46 + nlen].decode()
            extra, e = directory[at + 46 + nlen:at + 46 + nlen + elen], 0
            while e + 4 <= len(extra):
                tag, length = struct.unpack_from('<HH', extra, e)
                if tag == 1:
                    values = list(struct.unpack_from('<' + 'Q' * (length // 8), extra, e + 4))
                    if usize == 0xffffffff:
                        usize = values.pop(0)
                    if csize == 0xffffffff:
                        csize = values.pop(0)
                    if offset == 0xffffffff:
                        offset = values.pop(0)
                e += 4 + length
            self.entries[name] = {'header': offset, 'method': method, 'compressed': csize, 'bytes': usize,
                                  'crc32': f'{crc:08x}'}
            at += 46 + nlen + elen + clen
        if len(self.entries) != count:
            raise Failed(f'central directory: {len(self.entries)} entries, the end record says {count}')

    def read(self, name):
        entry = self.entries[name]
        start = data_start(self.url, entry['header'], entry['method'], self.size)
        raw = get_range(self.url, start, start + entry['compressed'] - 1, self.size)
        return zlib.decompress(raw, -15) if entry['method'] == 8 else raw

    def identity(self, device_class):
        manifest = plistlib.loads(self.read('BuildManifest.plist'))
        for item in manifest['BuildIdentities']:
            info = item['Info']
            if info.get('DeviceClass') == device_class and info.get('RestoreBehavior') == 'Erase':
                return manifest, item
        raise Failed(f'no Erase identity for {device_class}')


def data_start(url, header, method, total):
    local = get_range(url, header, header + 29, total)
    if local[:4] != b'PK\x03\x04':
        raise Failed(f'{url}: no local header at {header}: the IPSW no longer has the pinned layout')
    (local_method,) = struct.unpack_from('<H', local, 8)
    nlen, elen = struct.unpack_from('<HH', local, 26)
    if local_method != method:
        raise Failed(f'{url}: the member at {header} changed its method')
    return header + 30 + nlen + elen


# --- lock -------------------------------------------------------------------------------------------

SOURCE_KEYS = ['url', 'bytes', 'server_sha256', 'product', 'build', 'identity', 'chip_id', 'board_id', 'components']
MEMBER_KEYS = ['file', 'source', 'component', 'path', 'header', 'method', 'compressed', 'bytes', 'crc32', 'sha256',
               'sha256_also', 'plain', 'plain_bytes', 'plain_sha256', 'plain_sha256_also', 'fcs_key_sha256']
HEADER = """\
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Apple inputs of the macOS images, pinned: written by tools/fetch-inputs.py (pin: geometry from Apple's server;
# fetch: a hash not yet pinned is recorded at the first download, a pinned one is enforced). Apple's files are
# never part of this repository; only their names, places and digests are.
#
# [source.BUILD]  one restore IPSW: its URL, size and the server's whole-file SHA-256 (x-amz-meta-digest-sha256,
#                 not checked: only members are downloaded), the BuildManifest identity the members come from.
# [[member]]      one ZIP entry of a source: file (the local name in CACHE/BUILD/), path (the entry), header (its
#                 local header offset), method (0 stored, 8 deflated), compressed/bytes, crc32, sha256 of the
#                 content (inflated when deflated). sha256_also names who else recorded the same digest.
#                 An Apple Encrypted Archive also pins the decrypted image (plain, plain_bytes, plain_sha256) and
#                 the SHA-256 of the FCS key file its metadata URL served (fcs_key_sha256).
"""


def toml_value(value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return '[' + ', '.join(toml_value(v) for v in value) + ']'
    text = str(value)
    if any(c in text for c in '"\\\n'):
        raise Failed(f'cannot write {text!r} into the lock')
    return f'"{text}"'


def ordered(table, keys):
    return [k for k in keys if k in table] + sorted(k for k in table if k not in keys)


class Lock:
    def __init__(self, path):
        self.path = path
        data = tomllib.loads(path.read_text()) if path.exists() else {}
        self.sources = data.get('source', {})
        self.members = data.get('member', [])
        self.mutex = threading.Lock()

    def save(self):
        with self.mutex:
            lines = [HEADER]
            for name, source in self.sources.items():
                lines.append(f'[source."{name}"]')
                lines += [f'{k} = {toml_value(source[k])}' for k in ordered(source, SOURCE_KEYS)]
                lines.append('')
            for member in self.members:
                lines.append(f'# {member.get("component", "")}')
                lines.append('[[member]]')
                lines += [f'{k} = {toml_value(member[k])}' for k in ordered(member, MEMBER_KEYS)]
                lines.append('')
            temporary = self.path.with_name(self.path.name + '.new')
            temporary.write_text('\n'.join(lines))
            os.replace(temporary, self.path)

    def record(self, member, **values):
        """Pin values not pinned yet; refuse a value that differs from a pinned one."""
        for key, value in values.items():
            pinned = member.get(key)
            if pinned in (None, ''):
                member[key] = value
                print(f'{member["file"]}: {key} {value} recorded', flush=True)
            elif pinned != value:
                raise Failed(f'{member["file"]}: {key} {value}, the lock pins {pinned}')
        self.save()


# --- download ---------------------------------------------------------------------------------------

def sha256_file(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def present(path, size, sha256, verify):
    """PATH holds SIZE bytes of SHA256. A sidecar PATH.sha256 (size, mtime, digest) saves a rehash."""
    if not path.is_file() or path.is_symlink() or path.stat().st_size != size or not sha256:
        return False
    record = path.with_name(path.name + '.sha256')
    stat = path.stat()
    if not verify and record.is_file():
        try:
            data = json.loads(record.read_text())
            if data == {'bytes': stat.st_size, 'mtime_ns': stat.st_mtime_ns, 'sha256': sha256}:
                return True
        except ValueError:
            pass
    actual = sha256_file(path)
    if actual != sha256:
        return False
    remember(path, actual)
    return True


def remember(path, sha256):
    stat = path.stat()
    path.with_name(path.name + '.sha256').write_text(
        json.dumps({'bytes': stat.st_size, 'mtime_ns': stat.st_mtime_ns, 'sha256': sha256}) + '\n')


def download(source, member, directory, jobs):
    """The member's stored bytes into NAME.part, chunk by chunk; return the part file."""
    name, total = member['file'], member['compressed']
    part, state_path = directory / (name + '.part'), directory / (name + '.part.json')
    state = {}
    if part.exists() and state_path.exists():
        try:
            state = json.loads(state_path.read_text())
        except ValueError:
            state = {}
    if state.get('path') != member['path'] or state.get('chunk') != CHUNK or state.get('bytes') != total:
        state = {}
    chunks = (total + CHUNK - 1) // CHUNK
    done = set(state.get('done', []))
    missing = [i for i in range(chunks) if i not in done]
    need = sum(min(CHUNK, total - i * CHUNK) for i in missing)
    if shutil.disk_usage(directory).free < need + (1 << 30):
        raise Failed(f'{name}: not enough free space in {directory} for {need >> 20} MiB')
    start = state.get('start') or data_start(source['url'], member['header'], member['method'], source['bytes'])
    lock, errors, received = threading.Lock(), [], [total - need]
    queue = list(missing)
    fd = os.open(part, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o644)

    def save():
        temporary = state_path.with_name(state_path.name + '.new')
        temporary.write_text(json.dumps({'path': member['path'], 'start': start, 'chunk': CHUNK, 'bytes': total,
                                         'done': sorted(done)}))
        os.replace(temporary, state_path)

    def worker():
        failures = 0
        while not errors:
            with lock:
                if not queue:
                    return
                index = queue.pop(0)
            first = index * CHUNK
            length = min(CHUNK, total - first)
            buffer = bytearray()
            try:
                with request(source['url'], start + first, start + first + length - 1) as response:
                    if response.status != 206 or \
                            response.headers.get('Content-Range') != f'bytes {start + first}-{start + first + length - 1}/{source["bytes"]}':
                        raise OSError('not the requested range')
                    while len(buffer) < length:
                        piece = response.read(min(PIECE, length - len(buffer)))
                        if not piece:
                            raise OSError('connection closed')
                        buffer += piece
                os.pwrite(fd, buffer, first)
                with lock:
                    done.add(index)
                    received[0] += length
                    save()
                failures = 0
            except (OSError, urllib.error.URLError) as error:
                with lock:
                    queue.append(index)
                failures += 1
                if failures > RETRIES:
                    errors.append(error)
                    return
                time.sleep(min(30, 2 ** failures))

    try:
        os.ftruncate(fd, total)
        save()
        threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, min(jobs, len(missing))))]
        began, last = time.monotonic(), time.monotonic()
        first_received = received[0]
        for thread in threads:
            thread.start()
        while any(t.is_alive() for t in threads):
            time.sleep(1)
            if time.monotonic() - last >= 60:
                last = time.monotonic()
                rate = (received[0] - first_received) / (last - began)
                print(f'{name}: {received[0] >> 20}/{total >> 20} MiB, {rate / 1e6:.1f} MB/s', flush=True)
        os.fsync(fd)
    finally:
        os.close(fd)
    if errors:
        raise Failed(f'{name}: the download keeps failing ({errors[0]}); run again to resume')
    if len(done) != chunks:
        raise Failed(f'{name}: incomplete download; run again to resume')
    return part


def finish(member, part, final):
    """Check the downloaded entry against the ZIP CRC-32; return (path of the content, its sha256)."""
    crc, sha, size = 0, hashlib.sha256(), 0
    if member['method'] == 8:
        content = final.with_name(final.name + '.inflate')
        engine = zlib.decompressobj(-15)
        with open(part, 'rb') as source, open(content, 'wb') as out:
            while block := source.read(16 << 20):
                data = engine.decompress(block)
                crc, size = zlib.crc32(data, crc), size + len(data)
                sha.update(data)
                out.write(data)
            data = engine.flush()
            crc, size = zlib.crc32(data, crc), size + len(data)
            sha.update(data)
            out.write(data)
    elif member['method'] == 0:
        content = part
        with open(part, 'rb') as source:
            while block := source.read(16 << 20):
                crc, size = zlib.crc32(block, crc), size + len(block)
                sha.update(block)
    else:
        raise Failed(f'{member["file"]}: ZIP method {member["method"]}')
    if size != member['bytes'] or f'{crc:08x}' != member['crc32']:
        for path in {part, content}:
            path.unlink(missing_ok=True)
        part.with_name(part.name + '.json').unlink(missing_ok=True)
        raise Failed(f'{member["file"]}: {size} bytes, CRC-32 {crc:08x}; the ZIP says {member["bytes"]}, '
                     f'{member["crc32"]}: removed, run again')
    return content, sha.hexdigest()


def fetch_member(lock, member, cache, jobs, verify):
    source = lock.sources[member['source']]
    directory = cache / source['build']
    directory.mkdir(parents=True, exist_ok=True)
    final = directory / member['file']
    if present(final, member['bytes'], member.get('sha256'), verify):
        print(f'{member["file"]}: present', flush=True)
    else:
        if member.get('sha256') and final.exists():
            print(f'{member["file"]}: present but not the pinned content; fetching again', flush=True)
        print(f'{member["file"]}: {member["compressed"] >> 20} MiB from {source["build"]}', flush=True)
        began = time.monotonic()
        part = download(source, member, directory, jobs)
        content, digest = finish(member, part, final)
        if member.get('sha256') and digest != member['sha256']:
            content.unlink()
            part.unlink(missing_ok=True)
            raise Failed(f'{member["file"]}: sha256 {digest}, the lock pins {member["sha256"]}: removed')
        os.replace(content, final)
        part.unlink(missing_ok=True)
        (directory / (member['file'] + '.part.json')).unlink(missing_ok=True)
        remember(final, digest)
        lock.record(member, sha256=digest)
        seconds = time.monotonic() - began
        print(f'{member["file"]}: ok, {member["compressed"] / max(seconds, 1e-3) / 1e6:.1f} MB/s, sha256 {digest}', flush=True)
    if member.get('plain'):
        decrypt_member(lock, member, final, directory, verify)


def decrypt_member(lock, member, archive, directory, verify):
    plain = directory / member['plain']
    if present(plain, member.get('plain_bytes'), member.get('plain_sha256'), verify):
        print(f'{member["plain"]}: present', flush=True)
        return
    _, _, values = apple_aea.metadata(archive)
    keys = directory / 'keys'
    keys.mkdir(exist_ok=True)
    pem_path = keys / (member['file'] + '.fcs.pem')
    if pem_path.is_file():
        pem = pem_path.read_bytes()
    else:
        pem = apple_aea.fcs_key_pem(values)
        temporary = pem_path.with_name(pem_path.name + '.new')
        temporary.write_bytes(pem)
        os.chmod(temporary, 0o600)
        os.replace(temporary, pem_path)
    lock.record(member, fcs_key_sha256=hashlib.sha256(pem).hexdigest())
    key = apple_aea.archive_key(values, pem)
    print(f'{member["file"]}: decrypting to {member["plain"]}', flush=True)
    partial = plain.with_name(plain.name + '.part')
    partial.unlink(missing_ok=True)
    began = time.monotonic()
    size, digest = apple_aea.decrypt(archive, partial, key, workers=min(8, os.cpu_count() or 1))
    if member.get('plain_sha256') and digest != member['plain_sha256']:
        partial.unlink()
        raise Failed(f'{member["plain"]}: sha256 {digest}, the lock pins {member["plain_sha256"]}')
    os.replace(partial, plain)
    remember(plain, digest)
    lock.record(member, plain_bytes=size, plain_sha256=digest)
    print(f'{member["plain"]}: ok, {size} bytes in {time.monotonic() - began:.0f} s, sha256 {digest}', flush=True)


# --- commands ---------------------------------------------------------------------------------------

def command_list(lock, args):
    for name, source in lock.sources.items():
        if args.source and name != args.source:
            continue
        ipsw = Ipsw(source['url'])
        manifest = plistlib.loads(ipsw.read('BuildManifest.plist'))
        print(f'{name}: {manifest["ProductVersion"]} ({manifest["ProductBuildVersion"]}), {ipsw.size} bytes, '
              f'server sha256 {ipsw.server_sha256}')
        classes = sorted({(i['Info'].get('DeviceClass'), i['Info'].get('RestoreBehavior')) for i in manifest['BuildIdentities']})
        print('  identities: ' + ', '.join(f'{c}/{b}' for c, b in classes))
        _, identity = ipsw.identity(source['identity'])
        for key, value in sorted(identity['Manifest'].items()):
            path = value.get('Info', {}).get('Path')
            entry = ipsw.entries.get(path) if path else None
            if entry:
                print(f'  {entry["compressed"] >> 20:8d} MiB  {key:40s} {path}')


def command_pin(lock, args):
    for name, source in lock.sources.items():
        if args.source and name != args.source:
            continue
        ipsw = Ipsw(source['url'])
        manifest, identity = ipsw.identity(source['identity'])
        if manifest['ProductBuildVersion'] != source['build']:
            raise Failed(f'{name}: the IPSW is {manifest["ProductBuildVersion"]}, the lock says {source["build"]}')
        if source.get('bytes') not in (None, ipsw.size) or source.get('server_sha256') not in (None, ipsw.server_sha256):
            raise Failed(f'{name}: the server now has another file ({ipsw.size} bytes, {ipsw.server_sha256})')
        source.update(bytes=ipsw.size, server_sha256=ipsw.server_sha256,
                      chip_id=int(identity['ApChipID'], 0), board_id=int(identity['ApBoardID'], 0))
        old = {m['path']: m for m in lock.members if m['source'] == name}
        rest = [m for m in lock.members if m['source'] != name]
        mine = []
        wanted = [(c, identity['Manifest'][c]['Info']['Path']) for c in source['components']]
        wanted += [(path, path) for path in source.get('extra', [])]
        for component, path in wanted:
            entry = ipsw.entries[path]
            member = old.get(path, {})
            for key in ('header', 'method', 'compressed', 'bytes', 'crc32'):
                if member.get(key) not in (None, entry[key]):
                    print(f'{path}: {key} changed ({member[key]} -> {entry[key]}): its hashes are dropped', file=sys.stderr)
                    for k in ('sha256', 'plain_bytes', 'plain_sha256', 'fcs_key_sha256'):
                        member.pop(k, None)
            member.update({'file': Path(path).name, 'source': name, 'component': component, 'path': path, **entry})
            if path.endswith('.aea'):
                member.setdefault('plain', Path(path).name[:-4])
            mine.append(member)
        lock.members = rest + sorted(mine, key=lambda m: m['compressed'])
        print(f'{name}: {len(mine)} members, {sum(m["compressed"] for m in mine) / 1e9:.2f} GB of {ipsw.size / 1e9:.2f} GB')
    lock.save()


def selected(lock, args):
    members = lock.members
    if args.only:
        members = [m for m in members if m['file'] in args.only or m['component'] in args.only or m.get('plain') in args.only]
        if not members:
            raise Failed(f'no member named {args.only}')
    if args.small:
        members = [m for m in members if m['compressed'] <= SMALL]
    return sorted(members, key=lambda m: m['compressed'])


def command_fetch(lock, args):
    for member in selected(lock, args):
        fetch_member(lock, member, args.cache, args.jobs, False)


def command_verify(lock, args):
    bad = 0
    for member in selected(lock, args):
        directory = args.cache / lock.sources[member['source']]['build']
        for name, size, digest in [(member['file'], member['bytes'], member.get('sha256'))] + \
                ([(member['plain'], member.get('plain_bytes'), member.get('plain_sha256'))] if member.get('plain') else []):
            path = directory / name
            if not path.exists():
                print(f'{name}: absent')
                bad += 1
            elif present(path, size, digest, True):
                print(f'{name}: ok')
            else:
                print(f'{name}: DIFFERS from the lock')
                bad += 1
    if bad:
        raise Failed(f'{bad} files absent or different')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['list', 'pin', 'fetch', 'verify'])
    parser.add_argument('--lock', type=Path, default=LOCK)
    parser.add_argument('--cache', type=Path, default=Path(os.environ.get('APPLE_CACHE', 'cache/apple')))
    parser.add_argument('--source')
    parser.add_argument('--only', nargs='+')
    parser.add_argument('--small', action='store_true', help=f'only members up to {SMALL >> 20} MiB')
    parser.add_argument('--jobs', type=int, default=6)
    args = parser.parse_args()
    lock = Lock(args.lock)
    try:
        {'list': command_list, 'pin': command_pin, 'fetch': command_fetch, 'verify': command_verify}[args.command](lock, args)
    except (Failed, apple_aea.Invalid) as error:
        raise SystemExit(f'fetch-inputs: {error}')


if __name__ == '__main__':
    main()
