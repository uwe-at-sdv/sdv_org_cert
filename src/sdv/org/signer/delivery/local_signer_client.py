"""Delivery-side client for the narrowly scoped local signer protocol.

This module assumes its caller has already authenticated and authorized the
remote client.  It neither accepts nor verifies remote signatures; it submits
the resulting order to the local signer over its Unix-domain socket.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Final

from sdv.org.signer.delivery.order import AuthorizedCertificateOrder
from sdv.org.signer.local_protocol import (
	LocalProtocolError,
	LocalRequest,
	LocalRequestFetchCertificate,
	LocalRequestGenCertificate,
	LocalResponse,
	LocalResponseCertificateContentReady,
	LocalResponseCertificateReady,
	LocalResponseFetchCertificate,
	LocalResponseGenCertificate,
	LocalResponseError,
	LocalResponseProcessing,
	parse_local_response_object,
)


DEFAULT_MAX_PACKET_BYTES: Final = 64 * 1024


class LocalSignerClientError(RuntimeError):
	"""The local signer transport or its response violated the client contract."""


class LocalSignerClient:
	"""Submit pre-authorized Delivery-Service orders to one fixed Unix socket."""

	def __init__(
		self,
		socket_path: Path,
		*,
		max_packet_bytes: int = DEFAULT_MAX_PACKET_BYTES,
		timeout_sec: float = 10.0,
	) -> None:
		if not socket_path.is_absolute():
			raise ValueError("socket_path must be absolute")
		if max_packet_bytes < 1:
			raise ValueError("max_packet_bytes must be positive")
		if timeout_sec <= 0:
			raise ValueError("timeout_sec must be positive")
		self._socket_path = socket_path
		self._max_packet_bytes = max_packet_bytes
		self._timeout_sec = timeout_sec

	def _exchange(self, request: LocalRequest) -> LocalResponse:
		"""Exchange one validated local request and check its correlation ID."""
		try:
			packet = json.dumps(
				request.to_json_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
			).encode("utf-8")
			if len(packet) > self._max_packet_bytes:
				raise LocalSignerClientError("local signer request exceeds packet limit")
			with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
				connection.settimeout(self._timeout_sec)
				connection.connect(str(self._socket_path))
				connection.sendall(packet)
				response_data, _ancillary, flags, _address = connection.recvmsg(
					self._max_packet_bytes + 1
				)
			if flags & socket.MSG_TRUNC or len(response_data) > self._max_packet_bytes:
				raise LocalSignerClientError("local signer response exceeds packet limit")
			response_value = json.loads(response_data.decode("utf-8"))
			response = parse_local_response_object(response_value)
		except (OSError, UnicodeDecodeError, json.JSONDecodeError, LocalProtocolError) as exc:
			raise LocalSignerClientError(f"local signer exchange failed: {exc}") from exc
		if response.order_id != request.order_id:
			raise LocalSignerClientError("local signer response order_id does not match request")
		return response

	def submit(
		self,
		order: AuthorizedCertificateOrder,
		*,
		order_id: str,
	) -> LocalResponseGenCertificate:
		"""Submit one authorized order and return its validated signer response."""
		try:
			request = LocalRequestGenCertificate.from_json_object({
				"protocol": "sdv-signer-local",
				"version": "1.0.0",
				"operation": "sign_ssh_user_certificate",
				"order_id": order_id,
				"account": order.account,
				"profile": order.profile,
				"public_key": order.public_key,
				"principal": order.principal,
				"validity_sec": order.validity_sec,
			})
		except LocalProtocolError as exc:
			raise LocalSignerClientError(f"invalid local signer request: {exc}") from exc
		response = self._exchange(request)
		if not isinstance(response, (LocalResponseProcessing, LocalResponseCertificateReady, LocalResponseError)):
			raise LocalSignerClientError("unexpected local signer response to certificate submission")
		return response

	def fetch_certificate(self, *, order_id: str) -> LocalResponseFetchCertificate:
		"""Retrieve one ready certificate through the signer-owned spool boundary."""
		try:
			request = LocalRequestFetchCertificate.from_json_object({
				"protocol": "sdv-signer-local",
				"version": "1.0.0",
				"operation": "fetch_certificate",
				"order_id": order_id,
			})
		except LocalProtocolError as exc:
			raise LocalSignerClientError(f"invalid local signer request: {exc}") from exc
		response = self._exchange(request)
		if not isinstance(response, (LocalResponseProcessing, LocalResponseCertificateContentReady, LocalResponseError)):
			raise LocalSignerClientError("unexpected local signer response to certificate fetch")
		return response
