from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path

import pytest

from sdv.org.signer.signing.artifact_spool import ArtifactSpool, PublishedArtifact
from sdv.org.signer.local_protocol import LocalRequestGenCertificate
from sdv.org.signer.signing.local_service import LocalSignerService
from sdv.org.signer.signing.order_store import SignerOrderStore
from sdv.org.signer.signing.policy import CertificateAuthorization, EntitlementPolicy, parse_entitlement_policy
from sdv.org.signer.delivery.common.messages import RequestSubmitSshCertificate
from sdv.org.signer.signing.unix_transport import UnixSignerServer, authorize_peer_uids


EXAMPLE_POLICY_PATH = Path(__file__).parents[1] / "examples/entitled_for_certificate.json"


def _policy() -> EntitlementPolicy:
	return parse_entitlement_policy(json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8")))


def _request() -> LocalRequestGenCertificate:
	return LocalRequestGenCertificate(
		order_id="Jc0P_lYlmnR4w05N56nYQw",
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		principal="uwe",
		validity_sec=3600,
	)


def _exchange(server: UnixSignerServer, socket_path: Path, packet: bytes) -> dict[str, object]:
	exception: list[BaseException] = []
	response_data: list[bytes] = []

	def client_request() -> None:
		try:
			with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
				client.connect(str(socket_path))
				client.sendall(packet)
				response_data.append(client.recv(65536))
		except BaseException as exc:  # Thread boundary: surface test failures.
			exception.append(exc)

	thread = threading.Thread(target=client_request)
	thread.start()
	server.serve_one()
	thread.join(timeout=2.0)
	assert not thread.is_alive()
	if exception:
		raise exception[0]
	assert len(response_data) == 1
	response = json.loads(response_data[0].decode("utf-8"))
	assert isinstance(response, dict)
	return response


class _Backend:
	def __init__(self, spool: ArtifactSpool) -> None:
		self._spool = spool
		self.calls = 0

	def sign_to_spool(
		self,
		request: LocalRequestGenCertificate,
		authorization: CertificateAuthorization,
		artifact_id: str,
	) -> PublishedArtifact:
		self.calls += 1
		assert authorization.account == request.account
		return self._spool.publish(artifact_id, b"test certificate")


def _service(tmp_path: Path) -> tuple[LocalSignerService, _Backend]:
	backend = _Backend(ArtifactSpool(tmp_path / "artifacts"))
	service = LocalSignerService(
		_policy(),
		SignerOrderStore(tmp_path / "state.sqlite"),
		backend,
		order_retention_sec=3600,
	)
	return service, backend


def test_unix_transport_dispatches_one_authorized_packet(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	service, backend = _service(tmp_path)
	with UnixSignerServer(
		socket_path,
		service,
		authorize_peer_uids(frozenset({os.getuid()})),
	) as server:
		response = _exchange(server, socket_path, json.dumps(_request().to_json_object()).encode())
		assert response["status"] == "ready"
		assert backend.calls == 1
		assert socket_path.stat().st_mode & 0o777 == 0o660
	assert not socket_path.exists()
	service.close()


def test_unix_transport_rejects_unauthorized_peer_before_dispatch(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	service, backend = _service(tmp_path)
	with UnixSignerServer(
		socket_path,
		service,
		authorize_peer_uids(frozenset()),
	) as server:
		response = _exchange(server, socket_path, json.dumps(_request().to_json_object()).encode())
		assert response["error_code"] == "UNAUTHORIZED_PEER"
		assert backend.calls == 0
	service.close()


@pytest.mark.parametrize("packet", [b"\xff", b"{not-json"])
def test_unix_transport_rejects_invalid_utf8_or_json(tmp_path: Path, packet: bytes) -> None:
	socket_path = tmp_path / "signer.sock"
	service, _backend = _service(tmp_path)
	with UnixSignerServer(
		socket_path,
		service,
		authorize_peer_uids(frozenset({os.getuid()})),
	) as server:
		response = _exchange(server, socket_path, packet)
		assert response["error_code"] == "INVALID_REQUEST"
	service.close()


def test_unix_transport_rejects_oversized_packet(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	service, _backend = _service(tmp_path)
	with UnixSignerServer(
		socket_path,
		service,
		authorize_peer_uids(frozenset({os.getuid()})),
		max_packet_bytes=16,
	) as server:
		response = _exchange(server, socket_path, b"x" * 17)
		assert response["error_code"] == "INVALID_REQUEST"
	service.close()


def test_unix_transport_rejects_public_request_at_local_boundary(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	service, backend = _service(tmp_path)
	public_request = RequestSubmitSshCertificate(
		request_id="r0K4rlgs_NLw2kwqYBPw",
		client_key_id="uwe_laptop_2026",
		timestamp=1_797_248_400,
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		principal="uwe",
		validity_sec=3600,
		signature="base64-signature-placeholder",
	)
	with UnixSignerServer(
		socket_path,
		service,
		authorize_peer_uids(frozenset({os.getuid()})),
	) as server:
		response = _exchange(server, socket_path, json.dumps(public_request.to_json_object()).encode())
		assert response["error_code"] == "INVALID_REQUEST"
		assert backend.calls == 0
	service.close()
