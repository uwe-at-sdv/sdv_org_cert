import asyncio
import json
import os
import select
import shutil
import signal
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sdv.org.cert.server import main as server


def test_cancelled_request_closes_connection_without_response():
	class Writer:
		closed = False
		def get_extra_info(self, name):
			return None
		def is_closing(self):
			return self.closed
		def write(self, data):
			pytest.fail('cancellation must not produce an uninitialized response')
		def close(self):
			self.closed = True
		async def wait_closed(self):
			pass
	async def run():
		writer = Writer()
		task = asyncio.create_task(server.handle_client(asyncio.StreamReader(), writer))
		await asyncio.sleep(0)
		task.cancel()
		with pytest.raises(asyncio.CancelledError):
			await task
		assert writer.closed
	asyncio.run(run())


def test_missing_config_returns_error(tmp_path, capsys):
	assert server.main(['--config', str(tmp_path / 'missing'), '--check-config']) == 2
	assert 'failed' in capsys.readouterr().err


@pytest.mark.skipif(shutil.which('openssl') is None, reason='openssl needed for temporary TLS credentials')
@pytest.mark.parametrize("provisioning_fields", [False, True])
def test_tls_server_stops_cleanly_with_systemd_signal(tmp_path, provisioning_fields):
	key = tmp_path / 'tls.key'
	cert = tmp_path / 'tls.crt'
	subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
		'-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost',
		'-addext', 'subjectAltName=DNS:localhost'], check=True, capture_output=True)
	profiles = tmp_path / 'profiles.toml'
	profiles.write_text('[accounts.test]\nallowed_principals=["test"]\n[profiles.test]\nallowed_accounts=["test"]\nallowed_principals=["test"]\nallowed_hosts=["test"]\nmax_validity_sec=600\nforce-command=""\n[profiles.test.extensions]\n')
	registry = tmp_path / 'allowed_signers'
	registry.write_text('')
	config = tmp_path / 'config.toml'
	paths = dict(path_to_nonce_cache=str(tmp_path / "state/nonces.sqlite3"), path_to_ssh_keygen=shutil.which('ssh-keygen') or '/bin/true',
		path_to_ssh_ca=str(key), path_to_allowed_signers=str(registry),
		path_to_server_certificate_chain=str(cert), path_to_server_private_key=str(key),
		path_to_profiles=str(profiles))
	if provisioning_fields:
		paths.update(path_to_trusted_ca_certificate="/missing/root.crt",
			path_to_client_instructions="/missing/instructions", path_to_hosts="/missing/hosts.toml")
	config.write_text('[general]\ndebug=false\n[paths]\n' +
		'\n'.join(f'{name}={json.dumps(value)}' for name, value in paths.items()) +
		'\n[network]\nhost="127.0.0.1"\nport=0\nmax_length_of_request=8192\nmax_clock_skew_sec=30\n[cert]\nnamespace="test"\n' + ('[provisioning]\nadmin_name=[]\nadmin_email=false\n' if provisioning_fields else ''))
	command = [sys.executable, '-u', '-m', 'sdv.org.cert.server.main', '--config', str(config)]
	checked = subprocess.run(command + ['--check-config'], capture_output=True, text=True, timeout=10)
	assert checked.returncode == 0, checked.stderr
	process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
	output = b''
	try:
		deadline = time.monotonic() + 10
		while b'server: ready;' not in output and time.monotonic() < deadline:
			if select.select([process.stdout], [], [], 0.1)[0]:
				chunk = os.read(process.stdout.fileno(), 4096)
				if not chunk:
					break
				output += chunk
		assert b'server: ready;' in output, output.decode()
		process.send_signal(signal.SIGINT)
		output += process.communicate(timeout=10)[0]
		assert process.returncode == 0, output.decode()
		assert b'server: stopped' in output
		assert b'Traceback' not in output
	finally:
		if process.poll() is None:
			process.kill()
		process.communicate()
