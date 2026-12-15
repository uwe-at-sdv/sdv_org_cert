"""Linux Unix-domain transport for the local SDV signing service.

Each ``SOCK_SEQPACKET`` connection carries exactly one UTF-8 JSON request and
receives exactly one UTF-8 JSON response.  The service authenticates its local
peer with ``SO_PEERCRED`` before dispatching to the request handler.
"""

from __future__ import annotations

import json
import os
import select
import socket
import stat
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import LocalResponseError
from sdv.org.signer.signing.local_service import INVALID_ORDER_ID, LocalSignerService


DEFAULT_MAX_PACKET_BYTES: Final = 64 * 1024
_PEER_CREDENTIALS_STRUCT: Final = struct.Struct("3i")


@dataclass(frozen=True)
class PeerCredentials:
	"""Credentials supplied by the Linux kernel for one Unix-socket peer."""

	pid: int
	uid: int
	gid: int


PeerAuthorizer = Callable[[PeerCredentials], bool]
StopRequested = Callable[[], bool]


class _ShutdownRequested(Exception):
	"""Stop waiting for socket I/O without interrupting order processing."""


class _Response(Protocol):
	"""Minimal common interface of all protocol response variants."""

	def to_json_object(self) -> dict[str, object]:
		"""Return the JSON-compatible response object."""


def authorize_peer_uids(allowed_uids: frozenset[int]) -> PeerAuthorizer:
	"""Create a peer authorizer which permits exactly the configured UIDs."""
	return lambda credentials: credentials.uid in allowed_uids


def peer_credentials(connection: socket.socket) -> PeerCredentials:
	"""Read Linux ``SO_PEERCRED`` credentials for one accepted connection."""
	data = connection.getsockopt(
		socket.SOL_SOCKET,
		socket.SO_PEERCRED,
		_PEER_CREDENTIALS_STRUCT.size,
	)
	pid, uid, gid = _PEER_CREDENTIALS_STRUCT.unpack(data)
	return PeerCredentials(pid=pid, uid=uid, gid=gid)


class UnixSignerServer:
	"""One-request-per-connection Unix-socket server for a signer handler."""

	def __init__(
		self,
		socket_path: Path,
		service: LocalSignerService,
		peer_authorizer: PeerAuthorizer,
		max_packet_bytes: int = DEFAULT_MAX_PACKET_BYTES,
		socket_gid: int | None = None,
	) -> None:
		if max_packet_bytes < 1:
			raise ValueError("max_packet_bytes must be positive")
		self._socket_path = socket_path
		self._service = service
		self._peer_authorizer = peer_authorizer
		self._max_packet_bytes = max_packet_bytes
		self._socket_gid = socket_gid
		self._listener: socket.socket | None = None

	def start(self) -> None:
		"""Bind and listen; refuse to replace an existing filesystem entry."""
		if self._listener is not None:
			raise RuntimeError("UnixSignerServer is already started")
		if self._socket_path.exists() or self._socket_path.is_symlink():
			raise FileExistsError(self._socket_path)
		listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
		try:
			try:
				listener.bind(str(self._socket_path))
			except OSError as exc:
				raise OSError(
					exc.errno,
					f"cannot bind Unix socket: {exc.strerror}; "
					f"parent directory must exist and be accessible: {self._socket_path.parent}",
					str(self._socket_path),
				) from exc
			if self._socket_gid is not None:
				os.chown(self._socket_path, -1, self._socket_gid)
			os.chmod(self._socket_path, 0o660)
			listener.listen()
		except Exception:
			listener.close()
			if self._socket_path.exists() and stat.S_ISSOCK(self._socket_path.stat().st_mode):
				self._socket_path.unlink()
			raise
		self._listener = listener

	def close(self) -> None:
		"""Close the listener and remove only the socket this object created."""
		if self._listener is None:
			return
		self._listener.close()
		self._listener = None
		try:
			mode = self._socket_path.lstat().st_mode
		except FileNotFoundError:
			return
		if stat.S_ISSOCK(mode):
			self._socket_path.unlink()

	def __enter__(self) -> UnixSignerServer:
		self.start()
		return self

	def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
		self.close()

	def _wait_for_packet(self, connection: socket.socket, stop_requested: StopRequested) -> None:
		"""Wait in bounded intervals so silent peers cannot block shutdown."""
		while not stop_requested():
			readable, _, _ = select.select([connection], [], [], 0.2)
			if readable:
				if stop_requested():
					break
				return
		raise _ShutdownRequested

	def _send_response(self, connection: socket.socket, response: _Response) -> None:
		response_object = response.to_json_object()
		connection.sendall(
			json.dumps(response_object, sort_keys=True, separators=(",", ":")).encode("utf-8")
		)

	def _receive_packet(self, connection: socket.socket) -> bytes | None:
		data, _ancillary, flags, _address = connection.recvmsg(self._max_packet_bytes + 1)
		if flags & socket.MSG_TRUNC or len(data) > self._max_packet_bytes:
			self._send_response(
				connection,
				LocalResponseError(
					order_id=INVALID_ORDER_ID,
					error_code=ErrorCode.INVALID_REQUEST,
					message="request packet exceeds the configured size limit",
				),
			)
			return None
		return data

	def _discard_one_packet(self, connection: socket.socket) -> None:
		"""Consume one unauthorized packet without parsing or dispatching it."""
		connection.recvmsg(self._max_packet_bytes + 1)

	def serve_one(self, stop_requested: StopRequested | None = None) -> None:
		"""Serve one connection; optionally stop while waiting for socket I/O."""
		if self._listener is None:
			raise RuntimeError("UnixSignerServer is not started")
		try:
			if stop_requested is not None:
				self._wait_for_packet(self._listener, stop_requested)
			connection, _address = self._listener.accept()
			with connection:
				if stop_requested is not None:
					self._wait_for_packet(connection, stop_requested)
					connection.settimeout(0.2)
				self._serve_connection(connection)
		except _ShutdownRequested:
			return
		except (TimeoutError, BrokenPipeError, ConnectionResetError):
			# An unresponsive/disconnected peer must not keep the service alive
			# or discard an already persisted signing result.
			return

	def _serve_connection(self, connection: socket.socket) -> None:
		"""Process a readable request; finish persistence before returning."""
		credentials = peer_credentials(connection)
		if not self._peer_authorizer(credentials):
			# Closing a SOCK_SEQPACKET connection with unread peer data may turn
			# the intended error response into ECONNRESET for the client.
			self._discard_one_packet(connection)
			self._send_response(
				connection,
				LocalResponseError(
					order_id=INVALID_ORDER_ID,
					error_code=ErrorCode.UNAUTHORIZED_PEER,
					message="Unix-socket peer is not authorized",
				),
			)
			return
		data = self._receive_packet(connection)
		if data is None:
			return
		try:
			value = json.loads(data.decode("utf-8"))
		except (UnicodeDecodeError, json.JSONDecodeError):
			self._send_response(
				connection,
				LocalResponseError(
					order_id=INVALID_ORDER_ID,
					error_code=ErrorCode.INVALID_REQUEST,
					message="request is not valid UTF-8 JSON",
				),
			)
			return
		self._send_response(
			connection,
			self._service.handle_request_object(value),
		)
