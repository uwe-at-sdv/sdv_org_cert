"""Boundary tests for S5; also run under python -O."""
from sdv.sec.util.signed_frame import BinaryHeader, HEADER_SIZE
import asyncio
import base64
import dataclasses
import json
import shutil
import struct
import subprocess
from types import SimpleNamespace

import pytest

from sdv.org.cert.common import protocol as p
from sdv.org.cert.common import validation as v
from sdv.org.cert.common.exceptions import error_bad_public_key, error_public_key_too_small, error_base
from sdv.org.cert.server import main as server
from sdv.org.cert.server import sign


def string(value):
    return struct.pack('>I', len(value)) + value


def key(kind, *fields, extra=b''):
    return kind + ' ' + base64.b64encode(string(kind.encode()) + b''.join(map(string, fields)) + extra).decode()


ED = key('ssh-ed25519', bytes(range(32)))


def request(public_key=ED):
    return p.request_gen_certificate('uwe', 'full', public_key, 'admin', 60)


@pytest.mark.parametrize('value', [True, False, 1.0, '1', None])
def test_integer_validation_rejects_non_integers(value):
    with pytest.raises(error_base):
        v.validate_int(value)
    with pytest.raises(error_base):
        v.require_int_in_config('config', {'number': value}, 'number')


@pytest.mark.parametrize('value', [1, True, None, []])
def test_string_validation_without_assert(value):
    with pytest.raises(error_base):
        v.validate_string(value)


@pytest.mark.parametrize('raw', [
    b'{"account":"uwe","account":"chris"}',
    b'{"nested":{"a":1,"a":2}}',
    b'{"account":"uwe","acc\\u006funt":"chris"}',
    b'{"validity_sec":NaN}', b'{"validity_sec":Infinity}', b'{"validity_sec":-Infinity}',
    b'{"validity_sec":1e999}', b'{"validity_sec":60.0}', b'{"validity_sec":6e1}',
    b'{"x":"\xff"}', b'{}{}',
])
def test_strict_json_decoder(raw):
    with pytest.raises(ValueError):
        p.decode_json(raw)


@pytest.mark.parametrize('bad_key', [
    'ssh-ed25519 !!!!', 'ssh-ed25519 AAAA',
    ED.replace('ssh-ed25519 ', 'ssh-rsa ', 1),
    ED + '\n' + ED, 'command="true" ' + ED,
    ED + '\x00comment', ED + '\ud800',
    key('ssh-ed25519', b'x' * 31), key('ssh-ed25519', b'x' * 33),
    key('ssh-ed25519', b'x' * 32, extra=b'x'),
    'ssh-ed25519 ' + base64.b64encode(b'\xff\xff\xff\xff').decode(),
    key('ecdsa-sha2-nistp256', b'nistp384', b'\x04' + bytes(64)),
    key('ecdsa-sha2-nistp256', b'nistp256', b'\x04' + bytes(63)),
    key('sk-ssh-ed25519@openssh.com', bytes(32)),
    key('sk-ssh-ed25519@openssh.com', bytes(32), b''),
    key('ssh-ed25519-cert-v01@openssh.com', bytes(32)),
])
def test_invalid_public_key_structure(bad_key):
    with pytest.raises(error_bad_public_key):
        request(bad_key).validate()


@pytest.mark.parametrize('suffix', ['', ' comment', ' comment\n', ' comment\r\n'])
def test_one_key_with_optional_comment_and_line_ending(suffix):
    request(ED + suffix).validate()


def rsa_blob(bits):
    # Synthetic integers test binary encoding/bit counting only, not key validity.
    number = (1 << (bits - 1)) + 1
    raw = number.to_bytes((bits + 7) // 8, 'big')
    if raw[0] & 0x80:
        raw = b'\0' + raw
    return key('ssh-rsa', b'\x01\x00\x01', raw).split()[1]


@pytest.mark.parametrize('bits', [2041, 2047, 2048, 2049])
def test_exact_rsa_bit_length(bits):
    blob = rsa_blob(bits)
    assert v.get_rsa_key_bits(blob) == bits
    if bits < 2048:
        with pytest.raises(error_public_key_too_small):
            v.validate_public_key('ssh-rsa ' + blob)
    else:
        v.validate_public_key('ssh-rsa ' + blob)


@pytest.mark.parametrize('modulus', [b'', b'\0', b'\x80', b'\0\x01', b'\0\0\x80'])
def test_invalid_rsa_mpints(modulus):
    with pytest.raises(error_bad_public_key):
        v.get_rsa_key_bits(key('ssh-rsa', b'\x03', modulus).split()[1])


def test_rsa_truncation_and_trailing_data():
    raw = base64.b64decode(rsa_blob(2048))
    for blob in (raw[:-1], raw + b'junk'):
        with pytest.raises(error_bad_public_key):
            v.get_rsa_key_bits(base64.b64encode(blob).decode())


@pytest.mark.parametrize('kind,bits', [('ed25519', None), ('rsa', 2048), ('ecdsa', 256), ('ecdsa', 384), ('ecdsa', 521)])
def test_real_openssh_public_keys(tmp_path, kind, bits):
    executable = shutil.which('ssh-keygen')
    if executable is None:
        pytest.skip('ssh-keygen required')
    command = [executable, '-q', '-t', kind, '-N', '', '-f', str(tmp_path / 'key')]
    if bits:
        command += ['-b', str(bits)]
    subprocess.run(command, check=True, capture_output=True, timeout=15)
    public = (tmp_path / 'key.pub').read_text()
    v.validate_public_key(public)
    # FIDO public blobs can be tested without hardware: wrap a real public key
    # in the specified wire layout, adding the application string.
    if kind == 'ed25519' or (kind == 'ecdsa' and bits == 256):
        original_type, blob = public.split()[:2]
        raw = base64.b64decode(blob)
        suffix = raw[4 + len(original_type):]
        sk_type = 'sk-' + original_type + '@openssh.com'
        sk_blob = string(sk_type.encode()) + suffix + string(b'ssh:')
        sk_public = sk_type + ' ' + base64.b64encode(sk_blob).decode()
        v.validate_public_key(sk_public)
        (tmp_path / 'sk.pub').write_text(sk_public + '\n')
        subprocess.run([executable, '-l', '-f', str(tmp_path / 'sk.pub')], check=True, capture_output=True, timeout=5)


class Writer:
    def __init__(self):
        self.data = bytearray()
        self.closed = False
    def get_extra_info(self, name):
        return None
    def is_closing(self):
        return self.closed
    def write(self, data):
        self.data.extend(data)
    async def drain(self):
        pass
    def close(self):
        self.closed = True
    async def wait_closed(self):
        pass


def forbidden(*args, **kwargs):
    pytest.fail('invalid request reached authentication, nonce reservation or signing')


def setup_handler(monkeypatch, limit=8192):
    monkeypatch.setattr(server, 'get_config', lambda: SimpleNamespace(max_length_of_request=limit, debug=False))
    for name in ('verify_data', 'get_nonce_cache', 'sign'):
        monkeypatch.setattr(server, name, forbidden)


@pytest.mark.parametrize('changes', [
    {'magic': 'BADMAGIC'}, {'version': 0}, {'version': 0x02000000},
    {'payload_length': 0}, {'payload_length': 100001}, {'signature_length': 0},
    {'signature_length': p.MAX_SIGNATURE_LENGTH + 1},
    {'payload_length': p.MAX_REQUEST_FRAME_LENGTH, 'signature_length': 1},
])
def test_invalid_header_rejected_before_body_reads(monkeypatch, changes):
    setup_handler(monkeypatch, 100000)
    header = dataclasses.replace(p.create_header('REQ_CERT', 0x01000000, 1, 1), **changes)
    class Reader:
        reads = 0
        async def readexactly(self, count):
            self.reads += 1
            assert self.reads == 1, 'body read before all header fields were checked'
            assert count == HEADER_SIZE
            return header.to_bytes()
    writer = Writer()
    asyncio.run(server.handle_client(Reader(), writer))
    assert writer.closed
    assert p.response_certificate.from_bytes(bytes(writer.data[HEADER_SIZE:])).status == 'ERROR'


@pytest.mark.parametrize('payload', [
    b'[]', b'{}', b'{"account":"uwe","account":"uwe"}',
    request('ssh-ed25519 AAAA').to_bytes(),
    json.dumps({**request().to_json_object(), 'extra': 1}).encode(),
    json.dumps({**request().to_json_object(), 'validity_sec': True}).encode(),
])
def test_bad_payload_never_reaches_backend(monkeypatch, payload):
    setup_handler(monkeypatch)
    header = p.create_header('REQ_CERT', 0x01000000, len(payload), 1)
    writer = Writer()
    async def run():
        reader = asyncio.StreamReader()
        reader.feed_data(header.to_bytes() + payload + b'x')
        reader.feed_eof()
        await server.handle_client(reader, writer)
    asyncio.run(run())
    assert p.response_certificate.from_bytes(bytes(writer.data[HEADER_SIZE:])).status == 'ERROR'


def test_nonce_wire_roundtrip():
    header = p.create_header('REQ_CERT', 0x01023456, 20, 10)
    assert header.to_bytes() == struct.pack("<8sIIQ16sI", b"REQ_CERT", 0x01023456, 20, header.timestamp, header.nonce, 10)
    assert len(header.nonce) == 16
    assert BinaryHeader.from_bytes(header.to_bytes()) == header
    assert header.version_triple() == (1, 2, 0x3456)


@pytest.mark.parametrize('length,signature_length,limit', [
    (1, 1, 8192), (8192, p.MAX_SIGNATURE_LENGTH, 8192),
    (p.MAX_REQUEST_FRAME_LENGTH - HEADER_SIZE - p.MAX_SIGNATURE_LENGTH,
     p.MAX_SIGNATURE_LENGTH, p.MAX_REQUEST_FRAME_LENGTH),
])
def test_header_boundaries_allow_body_read(monkeypatch, length, signature_length, limit):
    setup_handler(monkeypatch, limit)
    header = p.create_header('REQ_CERT', 0x01000000, length, signature_length)
    class Reader:
        def __init__(self):
            self.reads = []
        async def readexactly(self, count):
            self.reads.append(count)
            if len(self.reads) == 1:
                return header.to_bytes()
            # End test at the first body read; invalid JSON needs no backend.
            raise asyncio.IncompleteReadError(b'', count)
    reader, writer = Reader(), Writer()
    asyncio.run(server.handle_client(reader, writer))
    assert reader.reads == [HEADER_SIZE, length]


def test_openssh_rejects_invalid_point_before_ca_signing(tmp_path, monkeypatch):
    executable = shutil.which('ssh-keygen')
    if executable is None:
        pytest.skip('ssh-keygen required')
    # Valid wire layout, invalid EC point: let the established implementation
    # reject it. No arithmetic or curve validation is duplicated in our code.
    public = key('ecdsa-sha2-nistp256', b'nistp256', b'\x04' + bytes(64))
    v.validate_public_key(public)
    monkeypatch.setattr(sign, 'get_config', lambda: SimpleNamespace(path_to_ssh_keygen=executable))
    profile = SimpleNamespace(authorize=lambda req: None)
    monkeypatch.setattr(sign, 'get_profile_config', lambda: SimpleNamespace(authorize=lambda req: profile))
    original_run = subprocess.run
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        assert '-s' not in command, 'invalid key reached CA signing'
        return original_run(command, **kwargs)
    monkeypatch.setattr(sign.subprocess, 'run', run)
    with pytest.raises(error_bad_public_key):
        sign.sign(request(public))
    assert len(calls) == 1
