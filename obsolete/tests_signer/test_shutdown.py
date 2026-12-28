from __future__ import annotations

import json
import multiprocessing
import os
import signal
import socket
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from sdv.org.signer.local_protocol import LocalRequestGenCertificate
from sdv.org.signer.signing import service as entrypoint
from sdv.org.signer.signing.artifact_spool import ArtifactSpool
from sdv.org.signer.signing.config import parse_signer_config
from sdv.org.signer.signing.local_service import LocalSignerService
from sdv.org.signer.signing.order_store import SignerOrderStore
from sdv.org.signer.signing.policy import parse_entitlement_policy
from sdv.org.signer.signing.unix_transport import UnixSignerServer, authorize_peer_uids


EXAMPLES = Path(__file__).parents[1] / 'examples'
ORDER_ID = 'Jc0P_lYlmnR4w05N56nYQw'


def _worker(directory, ready, accepted, signing, release, closed):
	"""Run the real foreground loop/transport/store with a controllable backend."""
	config_value = json.loads((EXAMPLES / 'signer.json').read_text())
	config_value.update(state_dir=str(directory), socket_path=str(directory / 's.sock'))
	config = parse_signer_config(config_value)
	store = SignerOrderStore(directory / 'orders.sqlite3')
	spool = ArtifactSpool(directory / 'artifacts')

	class Backend:
		def sign_to_spool(self, request, authorization, artifact_id):
			signing.set()
			assert release.wait(5), 'parent did not release signing backend'
			return spool.publish(artifact_id, b'test certificate')

	class Server(UnixSignerServer):
		def start(self):
			super().start()
			ready.set()

		def _wait_for_packet(self, connection, stop_requested):
			if connection is not self._listener:
				accepted.set()
			return super()._wait_for_packet(connection, stop_requested)

	service = LocalSignerService(
		parse_entitlement_policy(json.loads((EXAMPLES / 'entitled_for_certificate.json').read_text())),
		store, Backend(), order_retention_sec=3600,
	)
	runtime = entrypoint.SignerRuntime(
		Server(config.socket_path, service, authorize_peer_uids(frozenset({os.getuid()}))),
		service,
	)
	previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
	with patch.object(entrypoint, 'build_runtime', return_value=runtime):
		entrypoint.run_foreground(config)
	assert all(signal.getsignal(sig) == handler for sig, handler in previous.items())
	try:
		store.get(ORDER_ID)
	except sqlite3.ProgrammingError:
		closed.set()
	else:
		raise AssertionError('order database was not closed')


@pytest.mark.parametrize('stop_signal', [signal.SIGTERM, signal.SIGINT])
@pytest.mark.parametrize('phase', ['idle', 'silent_peer', 'signing'])
def test_shutdown(tmp_path, stop_signal, phase):
	ctx = multiprocessing.get_context('fork')
	ready, accepted, signing, release, closed = [ctx.Event() for _ in range(5)]
	process = ctx.Process(target=_worker, args=(tmp_path, ready, accepted, signing, release, closed))
	client = None
	process.start()
	try:
		assert ready.wait(5), 'signer did not start'
		if phase != 'idle':
			client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
			client.settimeout(5)
			client.connect(str(tmp_path / 's.sock'))
			assert accepted.wait(5)
		if phase == 'signing':
			request = LocalRequestGenCertificate(
				order_id=ORDER_ID, account='uwe', profile='interactive-login',
				public_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample',
				principal='uwe', validity_sec=3600,
			)
			client.sendall(json.dumps(request.to_json_object()).encode())
			assert signing.wait(5)
		os.kill(process.pid, stop_signal)
		if phase == 'signing':
			# Stop must not interrupt the active backend or its persistence.
			process.join(0.1)
			assert process.is_alive()
			release.set()
			assert json.loads(client.recv(65536))['status'] == 'ready'
		process.join(5)
		assert process.exitcode == 0
		assert closed.is_set()
		assert not (tmp_path / 's.sock').exists()
		if phase == 'signing':
			with SignerOrderStore(tmp_path / 'orders.sqlite3') as store:
				assert store.get(ORDER_ID).status.value == 'ready'
	finally:
		release.set()
		if client is not None:
			client.close()
		if process.is_alive():
			process.kill()
		process.join(5)
