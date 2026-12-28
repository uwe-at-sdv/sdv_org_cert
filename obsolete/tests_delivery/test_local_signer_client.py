from __future__ import annotations

import json
import socket
import threading
from pathlib import Path

import pytest

from sdv.org.signer.delivery.local_signer_client import LocalSignerClient, LocalSignerClientError
from sdv.org.signer.delivery.order import AuthorizedCertificateOrder
from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import (
	LocalResponseCertificateContentReady,
	LocalResponseCertificateReady,
	LocalResponseError,
)


ORDER_ID = "VFxJdn_kdPml2pREsASttB6RjvfcGPcL"


def _order() -> AuthorizedCertificateOrder:
	return AuthorizedCertificateOrder(
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@delivery",
		principal="uwe",
		validity_sec=300,
	)


def _serve_once(
	socket_path: Path,
	response: dict[str, object],
	received: list[dict[str, object]],
) -> threading.Thread:
	listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
	listener.bind(str(socket_path))
	listener.listen()

	def serve() -> None:
		try:
			connection, _address = listener.accept()
			with connection:
				packet = connection.recv(65536)
				value = json.loads(packet.decode("utf-8"))
				assert isinstance(value, dict)
				received.append(value)
				connection.sendall(json.dumps(response).encode("utf-8"))
		finally:
			listener.close()

	thread = threading.Thread(target=serve)
	thread.start()
	return thread


def test_client_submits_only_signer_local_fields_and_parses_ready_response(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	received: list[dict[str, object]] = []
	response = LocalResponseCertificateReady(
		ORDER_ID, "cM2H9UhE7rYtSxN1wQ8zAbCdEfGhIjKl", "SHA256:example"
	).to_json_object()
	thread = _serve_once(socket_path, response, received)
	try:
		result = LocalSignerClient(socket_path).submit(_order(), order_id=ORDER_ID)
	finally:
		thread.join(timeout=2.0)
	assert not thread.is_alive()
	assert result.to_json_object() == response
	assert len(received) == 1
	assert received[0]["order_id"] == ORDER_ID
	assert set(received[0]).isdisjoint({"signature", "client_key_id", "timestamp", "request_id"})


def test_client_rejects_response_for_a_different_order(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	received: list[dict[str, object]] = []
	response = LocalResponseError(
		"U6gtuMaQpXyZkJvCr8oLhNfD3sWbEeRt",
		ErrorCode.POLICY_DENIED,
		"policy denied",
	).to_json_object()
	thread = _serve_once(socket_path, response, received)
	with pytest.raises(LocalSignerClientError, match="order_id"):
		LocalSignerClient(socket_path).submit(_order(), order_id=ORDER_ID)
	thread.join(timeout=2.0)
	assert not thread.is_alive()


def test_client_fetches_certificate_content_without_an_artifact_id(tmp_path: Path) -> None:
	socket_path = tmp_path / "signer.sock"
	received: list[dict[str, object]] = []
	response = LocalResponseCertificateContentReady(
		ORDER_ID, "ssh-ed25519-cert-v01@openssh.com example", "SHA256:example"
	).to_json_object()
	thread = _serve_once(socket_path, response, received)
	try:
		result = LocalSignerClient(socket_path).fetch_certificate(order_id=ORDER_ID)
	finally:
		thread.join(timeout=2.0)
	assert not thread.is_alive()
	assert result.to_json_object() == response
	assert received[0]["operation"] == "fetch_certificate"
	assert set(received[0]) == {"protocol", "version", "operation", "order_id"}


def test_authorized_order_rejects_malformed_local_value_before_transport(tmp_path: Path) -> None:
	bad_order = AuthorizedCertificateOrder(
		account="not a valid identifier",
		profile="interactive-login",
		public_key="ssh-ed25519 example",
		principal="uwe",
		validity_sec=300,
	)
	with pytest.raises(LocalSignerClientError, match="invalid local signer request"):
		LocalSignerClient(tmp_path / "signer.sock").submit(bad_order, order_id=ORDER_ID)
