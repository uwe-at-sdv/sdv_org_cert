"""Persistent Delivery-Service order state, independent of transport and signing."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from sdv.org.signer.delivery.order import AuthorizedCertificateOrder
from sdv.org.signer.delivery.common.messages import RequestSubmitSshCertificate


SCHEMA_VERSION: Final = "1"


class DeliveryOrderStatus(StrEnum):
	"""Persistent lifecycle states of one externally submitted certificate order."""

	ACCEPTED = "accepted"
	SIGNING = "signing"
	READY = "ready"
	FAILED = "failed"
	PICKED_UP = "picked_up"
	EXPIRED = "expired"


class RegistrationDisposition(StrEnum):
	"""Result of registering a verified public request under its retry identity."""

	NEW = "new"
	EXISTING = "existing"
	CONFLICT = "conflict"


class SigningDispatchDisposition(StrEnum):
	"""Result of starting an at-least-once signer dispatch for one Delivery order."""

	DISPATCH = "dispatch"
	READY = "ready"
	FAILED = "failed"
	PICKED_UP = "picked_up"
	EXPIRED = "expired"
	NOT_FOUND = "not_found"


class DeliveryOrderStoreError(RuntimeError):
	"""A caller attempted an invalid Delivery-order state transition."""


@dataclass(frozen=True)
class DeliveryOrder:
	"""One stored public request, its authorized fields and lifecycle state."""

	order_id: str
	client_key_id: str
	request_id: str
	request_fingerprint: bytes
	authorized_order: AuthorizedCertificateOrder
	status: DeliveryOrderStatus
	artifact_id: str | None
	certificate_fingerprint: str | None
	error_code: str | None
	error_message: str | None
	created_at: int
	completed_at: int | None
	expires_at: int


@dataclass(frozen=True)
class RegistrationResult:
	"""An existing order or a newly accepted public request."""

	disposition: RegistrationDisposition
	order: DeliveryOrder


@dataclass(frozen=True)
class SigningDispatchResult:
	"""The order to dispatch, or the reason no signer submission is appropriate."""

	disposition: SigningDispatchDisposition
	order: DeliveryOrder | None


OrderIdFactory = Callable[[], str]


def _new_order_id() -> str:
	return secrets.token_urlsafe(24)


def request_fingerprint(request: RequestSubmitSshCertificate) -> bytes:
	"""Fingerprint all signed public request fields except the signature bytes."""
	return hashlib.sha256(request.canonical_unsigned_bytes()).digest()


class DeliveryOrderStore:
	"""SQLite-backed idempotency and lifecycle state for verified Delivery requests."""

	def __init__(
		self,
		database_path: Path,
		*,
		order_id_factory: OrderIdFactory = _new_order_id,
	) -> None:
		database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
		self._connection = sqlite3.connect(database_path, isolation_level=None)
		self._connection.row_factory = sqlite3.Row
		self._order_id_factory = order_id_factory
		os.chmod(database_path, 0o600)
		self._create_schema()

	def close(self) -> None:
		"""Close the SQLite connection owned by this store."""
		self._connection.close()

	def __enter__(self) -> DeliveryOrderStore:
		return self

	def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
		self.close()

	def _create_schema(self) -> None:
		self._connection.executescript(
			"""
			CREATE TABLE IF NOT EXISTS delivery_metadata (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL
			);

			CREATE TABLE IF NOT EXISTS delivery_orders (
				order_id TEXT PRIMARY KEY,
				client_key_id TEXT NOT NULL,
				request_id TEXT NOT NULL,
				request_fingerprint BLOB NOT NULL,
				account TEXT NOT NULL,
				profile TEXT NOT NULL,
				public_key TEXT NOT NULL,
				principal TEXT NOT NULL,
				validity_sec INTEGER NOT NULL,
				status TEXT NOT NULL,
				artifact_id TEXT,
				certificate_fingerprint TEXT,
				error_code TEXT,
				error_message TEXT,
				created_at INTEGER NOT NULL,
				completed_at INTEGER,
				expires_at INTEGER NOT NULL,
				UNIQUE(client_key_id, request_id),
				CHECK (status IN ('accepted', 'signing', 'ready', 'failed', 'picked_up', 'expired'))
			);
			"""
		)
		self._connection.execute(
			"INSERT OR IGNORE INTO delivery_metadata(key, value) VALUES ('schema_version', ?)",
			(SCHEMA_VERSION,),
		)
		version = self._connection.execute(
			"SELECT value FROM delivery_metadata WHERE key = 'schema_version'"
		).fetchone()[0]
		if version != SCHEMA_VERSION:
			raise DeliveryOrderStoreError(
				f"unsupported delivery database schema version {version!r}"
			)

	@contextmanager
	def _transaction(self) -> Iterator[None]:
		self._connection.execute("BEGIN IMMEDIATE")
		try:
			yield
		except BaseException:
			self._connection.rollback()
			raise
		else:
			self._connection.commit()

	@staticmethod
	def _row_to_order(row: sqlite3.Row) -> DeliveryOrder:
		return DeliveryOrder(
			order_id=row["order_id"],
			client_key_id=row["client_key_id"],
			request_id=row["request_id"],
			request_fingerprint=row["request_fingerprint"],
			authorized_order=AuthorizedCertificateOrder(
				account=row["account"],
				profile=row["profile"],
				public_key=row["public_key"],
				principal=row["principal"],
				validity_sec=row["validity_sec"],
			),
			status=DeliveryOrderStatus(row["status"]),
			artifact_id=row["artifact_id"],
			certificate_fingerprint=row["certificate_fingerprint"],
			error_code=row["error_code"],
			error_message=row["error_message"],
			created_at=row["created_at"],
			completed_at=row["completed_at"],
			expires_at=row["expires_at"],
		)

	def get(self, order_id: str) -> DeliveryOrder | None:
		"""Return one Delivery-issued order ID, or ``None`` when it is unknown."""
		row = self._connection.execute(
			"SELECT * FROM delivery_orders WHERE order_id = ?", (order_id,)
		).fetchone()
		return None if row is None else self._row_to_order(row)

	def find_by_retry_identity(
		self,
		client_key_id: str,
		request_id: str,
	) -> DeliveryOrder | None:
		"""Return a prior public request for one authenticated client retry identity."""
		row = self._connection.execute(
			"SELECT * FROM delivery_orders WHERE client_key_id = ? AND request_id = ?",
			(client_key_id, request_id),
		).fetchone()
		return None if row is None else self._row_to_order(row)

	def register_verified_request(
		self,
		request: RequestSubmitSshCertificate,
		*,
		retention_sec: int,
		now: int | None = None,
	) -> RegistrationResult:
		"""Persist one authenticated public request or return its retry result."""
		if retention_sec < 1:
			raise ValueError("retention_sec must be positive")
		created_at = int(time.time()) if now is None else now
		fingerprint = request_fingerprint(request)
		with self._transaction():
			existing = self.find_by_retry_identity(request.client_key_id, request.request_id)
			if existing is not None:
				disposition = (
					RegistrationDisposition.EXISTING
					if existing.request_fingerprint == fingerprint
					else RegistrationDisposition.CONFLICT
				)
				return RegistrationResult(disposition, existing)

			order_id = self._order_id_factory()
			self._connection.execute(
				"""
				INSERT INTO delivery_orders(
					order_id, client_key_id, request_id, request_fingerprint,
					account, profile, public_key, principal, validity_sec, status,
					created_at, expires_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'accepted', ?, ?)
				""",
				(
					order_id, request.client_key_id, request.request_id, fingerprint,
					request.account, request.profile, request.public_key, request.principal,
					request.validity_sec, created_at, created_at + retention_sec,
				),
			)
			order = self.get(order_id)
			assert order is not None
			return RegistrationResult(RegistrationDisposition.NEW, order)

	def begin_signing_dispatch(self, order_id: str) -> SigningDispatchResult:
		"""Begin a signer dispatch, allowing safe retry while an order is ``signing``.

		The signer owns the final idempotency boundary.  Re-dispatching the same
		order ID after a Delivery-Service crash is therefore safe and prevents a
		stale local ``signing`` marker from becoming a permanent availability bug.
		"""
		with self._transaction():
			order = self.get(order_id)
			if order is None:
				return SigningDispatchResult(SigningDispatchDisposition.NOT_FOUND, None)
			disposition = {
				DeliveryOrderStatus.READY: SigningDispatchDisposition.READY,
				DeliveryOrderStatus.FAILED: SigningDispatchDisposition.FAILED,
				DeliveryOrderStatus.PICKED_UP: SigningDispatchDisposition.PICKED_UP,
				DeliveryOrderStatus.EXPIRED: SigningDispatchDisposition.EXPIRED,
			}.get(order.status)
			if disposition is not None:
				return SigningDispatchResult(disposition, order)
			if order.status is DeliveryOrderStatus.ACCEPTED:
				self._connection.execute(
					"UPDATE delivery_orders SET status = 'signing' WHERE order_id = ?", (order_id,)
				)
				order = self.get(order_id)
				assert order is not None
			assert order.status is DeliveryOrderStatus.SIGNING
			return SigningDispatchResult(SigningDispatchDisposition.DISPATCH, order)

	def mark_ready(
		self,
		order_id: str,
		artifact_id: str,
		certificate_fingerprint: str,
		*,
		now: int | None = None,
	) -> DeliveryOrder:
		"""Record the signer result for one previously claimed signing order."""
		if not artifact_id or not certificate_fingerprint:
			raise ValueError("artifact_id and certificate_fingerprint must not be empty")
		completed_at = int(time.time()) if now is None else now
		with self._transaction():
			order = self.get(order_id)
			if order is None or order.status is not DeliveryOrderStatus.SIGNING:
				raise DeliveryOrderStoreError("only a signing order may become ready")
			self._connection.execute(
				"""
				UPDATE delivery_orders
				SET status = 'ready', artifact_id = ?, certificate_fingerprint = ?, completed_at = ?
				WHERE order_id = ?
				""",
				(artifact_id, certificate_fingerprint, completed_at, order_id),
			)
			ready = self.get(order_id)
			assert ready is not None
			return ready

	def mark_failed(
		self,
		order_id: str,
		error_code: str,
		error_message: str,
		*,
		now: int | None = None,
	) -> DeliveryOrder:
		"""Record one terminal signing failure for a previously claimed order."""
		if not error_code or not error_message:
			raise ValueError("error_code and error_message must not be empty")
		completed_at = int(time.time()) if now is None else now
		with self._transaction():
			order = self.get(order_id)
			if order is None or order.status is not DeliveryOrderStatus.SIGNING:
				raise DeliveryOrderStoreError("only a signing order may become failed")
			self._connection.execute(
				"""
				UPDATE delivery_orders
				SET status = 'failed', error_code = ?, error_message = ?, completed_at = ?
				WHERE order_id = ?
				""",
				(error_code, error_message, completed_at, order_id),
			)
			failed = self.get(order_id)
			assert failed is not None
			return failed
