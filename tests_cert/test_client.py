import asyncio
import dataclasses
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tomllib

import pytest
from jsonschema import ValidationError

from sdv.org.cert.client.client import certificate_client, error_client, MAX_RESPONSE_LENGTH
from sdv.org.cert.client.config import config
from sdv.org.cert.common.protocol import binary_header, request_gen_certificate, response_certificate


@pytest.fixture(scope='module')
def credentials(tmp_path_factory):
    if not shutil.which('ssh-keygen') or not shutil.which('openssl'):
        pytest.skip('OpenSSH and OpenSSL required')
    root = tmp_path_factory.mktemp('client-api')
    for key in ('auth', 'certified'):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(root / key)], check=True)
    for name in ('server', 'unrelated'):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(root / (name + '.key')), '-out', str(root / (name + '.crt')),
                        '-days', '1', '-subj', '/CN=cert.example.org',
                        '-addext', 'subjectAltName=DNS:cert.example.org'], check=True, capture_output=True)
    (root / 'allowed_signers').write_text('alice ' + (root / 'auth.pub').read_text())
    data = tomllib.loads((Path(__file__).resolve().parents[1] / 'examples/cert-client.toml').read_text())
    data['network'].update(cert_service_hostname='127.0.0.1', tls_server_name='cert.example.org')
    data['cert']['namespace'] = 'client-test-namespace'
    data['paths'].update(path_to_root_certificate=str(root / 'server.crt'), path_to_sign_key=str(root / 'auth'))
    data['principals']['office'].update(path_to_private_key=str(root / 'certified'),
        path_to_public_key=str(root / 'certified.pub'), path_to_certificate=str(root / 'result-cert.pub'))
    return root, config.from_dict(data)


def test_request_uses_principal_configuration(credentials):
    root, cfg = credentials
    client = certificate_client(cfg)
    req = client.make_request()
    assert (req.account, req.profile, req.principal, req.validity_sec) == ('alice', 'office', 'office', 43200)
    assert req.public_key == (root / 'certified.pub').read_text()
    assert 'target_host' not in req.to_json_object()
    assert client.make_request(validity_sec=60).validity_sec == 60
    other = dataclasses.replace(cfg.principals['office'], profile='full', default_validity_sec=120)
    cfg = dataclasses.replace(cfg, principals={**cfg.principals, 'admin': dataclasses.replace(other,
        path_to_private_key=str(root / 'admin'), path_to_public_key=str(root / 'admin.pub'),
        path_to_certificate=str(root / 'admin-cert.pub'))})
    (root / 'admin.pub').write_text((root / 'certified.pub').read_text())
    req = certificate_client(cfg).make_request('admin')
    assert (req.profile, req.principal, req.validity_sec) == ('full', 'admin', 120)


@pytest.mark.parametrize('kwargs', [{'principal': 'unknown'}, {'validity_sec': 9}, {'validity_sec': 43201}, {'validity_sec': True}])
def test_invalid_selection(credentials, kwargs):
    _, cfg = credentials
    with pytest.raises(RuntimeError):
        certificate_client(cfg).make_request(**kwargs)


@pytest.mark.parametrize('tls_case', ['valid', 'wrong-name', 'wrong-ca'])
def test_real_tls_and_request_signature(credentials, tls_case):
    root, cfg = credentials
    Path(cfg.principals['office'].path_to_certificate).unlink(missing_ok=True)
    ssh_keygen = shutil.which('ssh-keygen')
    assert ssh_keygen is not None
    certificate_ca = root / ('wire-certificate-ca-' + tls_case)
    subprocess.run([ssh_keygen, '-q', '-t', 'ed25519', '-N', '', '-f', str(certificate_ca)], check=True)
    subprocess.run([ssh_keygen, '-q', '-s', str(certificate_ca), '-I', 'sdv_alice_office',
        '-V', '-5s:+600s', '-n', 'office', '-O', 'clear', str(root / 'certified.pub')], check=True)
    generated_certificate = (root / 'certified-cert.pub').read_text(encoding='utf-8')
    async def run():
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(root / 'server.crt', root / 'server.key')
        seen = asyncio.get_running_loop().create_future()
        async def handler(reader, writer):
            try:
                header = binary_header.from_bytes(await reader.readexactly(binary_header.SIZE))
                payload = await reader.readexactly(header.length)
                signature = await reader.readexactly(header.sig_length)
                req = request_gen_certificate.from_bytes(payload, header.version)
                signature_file = root / 'request.sig'
                signature_file.write_bytes(signature)
                verified = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(root / 'allowed_signers'),
                    '-I', req.account, '-n', cfg.namespace, '-s', str(signature_file)],
                    input=dataclasses.replace(header, sig_length=0).to_bytes() + payload, capture_output=True)
                assert verified.returncode == 0, verified.stderr
                seen.set_result(req)
                body = response_certificate(generated_certificate, 'OK', '').to_bytes()
                writer.write(binary_header.create('RSP_CERT', 0x01000000, len(body), 0).to_bytes() + body)
                await writer.drain()
            except Exception as exc:
                if not seen.done():
                    seen.set_exception(exc)
            finally:
                writer.close()
                await writer.wait_closed()
        server = await asyncio.start_server(handler, '127.0.0.1', 0, ssl=server_context)
        local = dataclasses.replace(cfg, cert_service_port=server.sockets[0].getsockname()[1])
        if tls_case == 'wrong-name':
            local = dataclasses.replace(local, tls_server_name='localhost')
        elif tls_case == 'wrong-ca':
            local = dataclasses.replace(local, path_to_root_certificate=str(root / 'unrelated.crt'))
        async with server:
            if tls_case == 'valid':
                installed = await certificate_client(local).fetch_certificate(validity_sec=60)
                assert installed == Path(local.principals['office'].path_to_certificate)
                assert installed.read_text(encoding='utf-8') == generated_certificate
                request = await asyncio.wait_for(seen, 2)
                assert request.principal == 'office'
                assert request.public_key == (root / 'certified.pub').read_text()
            else:
                with pytest.raises(ssl.SSLCertVerificationError):
                    await certificate_client(local).request_certificate()
        if tls_case != 'valid':
            assert not Path(local.principals['office'].path_to_certificate).exists()
    asyncio.run(run())


@pytest.mark.parametrize('case', ['magic', 'version', 'signature', 'length', 'json', 'schema', 'rejected', 'timeout'])
def test_bad_responses_close_transport(credentials, monkeypatch, case):
    _, cfg = credentials
    client = certificate_client(cfg, timeout_sec=0.1)
    async def packet(request):
        return b'test packet'
    monkeypatch.setattr(client, '_packet', packet)
    body = response_certificate('certificate', 'OK', '').to_bytes()
    header = binary_header.create('RSP_CERT', 0x01000000, len(body), 0)
    if case == 'magic':
        header = dataclasses.replace(header, magic='REQ_CERT')
    elif case == 'version':
        header = dataclasses.replace(header, version=0x02000000)
    elif case == 'signature':
        header = dataclasses.replace(header, sig_length=1)
    elif case == 'length':
        header = dataclasses.replace(header, length=MAX_RESPONSE_LENGTH + 1)
    elif case == 'json':
        body = b'{"status":"OK","status":"ERROR"}'
    elif case == 'schema':
        body = b'{"status":"OK"}'
    elif case == 'rejected':
        body = response_certificate('', 'ERROR', 'denied').to_bytes()
    if case in ('json', 'schema', 'rejected'):
        header = dataclasses.replace(header, length=len(body))
    reads = []
    class Reader:
        async def readexactly(self, size):
            reads.append(size)
            if case == 'timeout':
                await asyncio.sleep(10)
            return header.to_bytes() if len(reads) == 1 else body
    class Writer:
        closed = False
        def write(self, data):
            pass
        async def drain(self):
            pass
        def close(self):
            self.closed = True
        async def wait_closed(self):
            pass
    writer = Writer()
    async def connect(**kwargs):
        assert kwargs['host'] == cfg.cert_service_hostname
        assert kwargs['port'] == cfg.cert_service_port
        assert kwargs['server_hostname'] == cfg.tls_server_name
        assert kwargs['ssl'].verify_mode == ssl.CERT_REQUIRED
        assert kwargs['ssl'].check_hostname
        return Reader(), writer
    monkeypatch.setattr(asyncio, 'open_connection', connect)
    with pytest.raises((error_client, ValueError, ValidationError, TimeoutError)):
        asyncio.run(client.request_certificate())
    assert writer.closed
    if case in ('magic', 'version', 'signature', 'length'):
        assert reads == [binary_header.SIZE]


def test_fetch_allows_interactive_delay(credentials, monkeypatch):
    _, cfg = credentials
    client = certificate_client(cfg)

    async def delayed_request(*args, **kwargs):
        await asyncio.sleep(5.1)
        return response_certificate('certificate', 'OK', '')

    destination = Path('result-cert.pub')
    monkeypatch.setattr(client, 'request_certificate', delayed_request)
    monkeypatch.setattr(client, 'install_certificate', lambda cert, principal: destination)
    assert asyncio.run(client.fetch_certificate()) == destination


def test_signing_failure_prevents_connection(credentials, monkeypatch):
    _, cfg = credentials
    async def fail_connect(**kwargs):
        pytest.fail('must not connect after signing failure')
    monkeypatch.setattr(asyncio, 'open_connection', fail_connect)
    client = certificate_client(dataclasses.replace(cfg, path_to_sign_key=cfg.path_to_sign_key + '-missing'))
    with pytest.raises(error_client, match='signing failed'):
        asyncio.run(client.request_certificate())


def test_certificate_is_verified_and_atomically_installed(credentials):
    root, cfg = credentials
    ssh_keygen = shutil.which('ssh-keygen')
    assert ssh_keygen is not None
    ca = root / 'client-test-ca'
    subprocess.run([ssh_keygen, '-q', '-t', 'ed25519', '-N', '', '-f', str(ca)], check=True)
    cert_path = root / 'certified-cert.pub'
    subprocess.run([ssh_keygen, '-q', '-s', str(ca), '-I', 'sdv_alice_office',
        '-V', '-5s:+600s', '-n', 'office', '-O', 'clear', str(root / 'certified.pub')], check=True)
    cert_text = cert_path.read_text(encoding='utf-8')
    client = certificate_client(cfg)

    installed = client.install_certificate(cert_text, 'office')

    assert installed == Path(cfg.principals['office'].path_to_certificate)
    assert installed.read_text(encoding='utf-8') == cert_text
    assert installed.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('bad_certificate', ['other-key', 'wrong-principal', 'not-a-certificate'])
def test_invalid_certificate_does_not_replace_existing_file(credentials, bad_certificate):
    root, cfg = credentials
    ssh_keygen = shutil.which('ssh-keygen')
    assert ssh_keygen is not None
    ca = root / ('client-test-ca-' + bad_certificate)
    subprocess.run([ssh_keygen, '-q', '-t', 'ed25519', '-N', '', '-f', str(ca)], check=True)
    if bad_certificate == 'other-key':
        other = root / 'other-user-key'
        subprocess.run([ssh_keygen, '-q', '-t', 'ed25519', '-N', '', '-f', str(other)], check=True)
        public_key = other.with_suffix('.pub')
        principal = 'office'
    elif bad_certificate == 'wrong-principal':
        public_key = root / 'certified.pub'
        principal = 'admin'
    else:
        public_key = root / 'certified.pub'
        principal = 'office'
    candidate = root / 'bad-cert.pub'
    if bad_certificate == 'not-a-certificate':
        candidate.write_text('ssh-ed25519 not-a-certificate user@host\n', encoding='utf-8')
    else:
        subprocess.run([ssh_keygen, '-q', '-s', str(ca), '-I', 'sdv_alice_' + principal,
            '-V', '-5s:+600s', '-n', principal, '-O', 'clear', str(public_key)], check=True)
        candidate = public_key.with_name(public_key.stem + '-cert.pub')
    destination = Path(cfg.principals['office'].path_to_certificate)
    destination.write_text('keep the previous certificate\n', encoding='utf-8')

    with pytest.raises(error_client):
        certificate_client(cfg).install_certificate(candidate.read_text(encoding='utf-8'), 'office')

    assert destination.read_text(encoding='utf-8') == 'keep the previous certificate\n'


def test_client_imports_no_server_code():
    source = str(Path(__file__).resolve().parents[1] / 'src')
    result = subprocess.run([sys.executable, '-I', '-c',
        'import sys; sys.path.insert(0, sys.argv[1]); '
        'from sdv.org.cert.client.client import certificate_client; '
        'assert not any(n.startswith("sdv.org.cert.server") for n in sys.modules)', source],
        capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('cancel', [False, True])
def test_signing_timeout_or_cancellation_stops_process(credentials, monkeypatch, cancel):
    _, cfg = credentials
    client = certificate_client(cfg, signing_timeout_sec=0.01)
    class Process:
        returncode = None
        killed = False
        waited = False
        async def communicate(self, data):
            await asyncio.sleep(10)
        def kill(self):
            self.killed = True
            self.returncode = -9
        async def wait(self):
            self.waited = True
            return self.returncode
    process = Process()
    async def create(*args, **kwargs):
        return process
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    async def run():
        if cancel:
            task = asyncio.create_task(client.sign_request(b'test'))
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            with pytest.raises(TimeoutError):
                await client.sign_request(b'test')
    asyncio.run(run())
    assert process.killed and process.waited
