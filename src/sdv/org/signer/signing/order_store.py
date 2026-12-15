"""Short-lived SQLite state for idempotent signer orders.

The store is not an archive.  It remembers enough state to make retries and
service restarts safe while an artifact is waiting for later delivery.
"""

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

from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import LocalRequestGenCertificate


SCHEMA_VERSION: Final = "2"


class OrderStatus(StrEnum):
	"""Persistent lifecycle states of one signer order."""

	PROCESSING = "processing"
	READY = "ready"
	FAILED = "failed"
	EXPIRED = "expired"


class BeginDisposition(StrEnum):
	"""Result of trying to register a Delivery-Service order ID."""

	NEW = "new"
	EXISTING_PROCESSING = "existing_processing"
	EXISTING_READY = "existing_ready"
	EXISTING_FAILED = "existing_failed"
	CONFLICT = "conflict"


class OrderStoreError(RuntimeError):
	"""The caller attempted an invalid order-state transition."""


@dataclass(frozen=True)
class SignerOrder:
	"""One persistent order record, without certificate contents."""

	order_id: str
	request_fingerprint: bytes
	account: str
	profile: str
	principal: str
	validity_sec: int
	status: OrderStatus
	artifact_id: str | None
	certificate_fingerprint: str | None
	error_code: ErrorCode | None
	error_message: str | None
	created_at: int
	completed_at: int | None
	expires_at: int


@dataclass(frozen=True)
class BeginOrderResult:
	"""An existing order or a newly reserved order slot."""

	disposition: BeginDisposition
	order: SignerOrder


ArtifactIdFactory = Callable[[], str]
ArtifactFingerprintReader = Callable[[str], str | None]


def request_fingerprint(request: LocalRequestGenCertificate) -> bytes:
	"""Hash the Delivery-Service-authorized local request."""
	return hashlib.sha256(request.canonical_bytes()).digest()


def _new_artifact_id() -> str:
	return secrets.token_urlsafe(24)


class SignerOrderStore:
	"""SQLite-backed state transitions for one signer spool."""

	def __init__(
		self,
		database_path: Path,
		*,
		artifact_id_factory: ArtifactIdFactory = _new_artifact_id,
	) -> None:
		database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
		self._connection = sqlite3.connect(database_path, isolation_level=None)
		self._connection.row_factory = sqlite3.Row
		self._artifact_id_factory = artifact_id_factory
		os.chmod(database_path, 0o600)
		self._connection.execute("PRAGMA foreign_keys = ON")
		self._create_schema()

	def close(self) -> None:
		"""Close the SQLite connection."""
		self._connection.close()

	def __enter__(self) -> SignerOrderStore:
		return self

	def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
		self.close()

	def _create_schema(self) -> None:
		self._connection.executescript(
			"""
			CREATE TABLE IF NOT EXISTS signer_metadata (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL
			);

			CREATE TABLE IF NOT EXISTS signer_orders (
				order_id TEXT PRIMARY KEY,
				request_fingerprint BLOB NOT NULL,
				account TEXT NOT NULL,
				profile TEXT NOT NULL,
				principal TEXT NOT NULL,
				validity_sec INTEGER NOT NULL,
				status TEXT NOT NULL,
				artifact_id TEXT UNIQUE,
				certificate_fingerprint TEXT,
				error_code TEXT,
				error_message TEXT,
				created_at INTEGER NOT NULL,
				completed_at INTEGER,
				expires_at INTEGER NOT NULL,
				CHECK (status IN ('processing', 'ready', 'failed', 'expired')),
				CHECK (
					(status = 'ready' AND artifact_id IS NOT NULL
					 AND certificate_fingerprint IS NOT NULL AND error_code IS NULL)
					OR (status = 'failed' AND artifact_id IS NULL AND error_code IS NOT NULL)
					OR status IN ('processing', 'expired')
				)
			);
			"""
		)
		self._connection.execute(
			"INSERT OR IGNORE INTO signer_metadata(key, value) VALUES ('schema_version', ?)",
			(SCHEMA_VERSION,),
		)
		version = self._connection.execute(
			"SELECT value FROM signer_metadata WHERE key = 'schema_version'"
		).fetchone()[0]
		if version != SCHEMA_VERSION:
			raise OrderStoreError(f"unsupported signer database schema version {version!r}")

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
	def _row_to_order(row: sqlite3.Row) -> SignerOrder:
		error_code_value = row["error_code"]
		return SignerOrder(
			order_id=row["order_id"],
			request_fingerprint=row["request_fingerprint"],
			account=row["account"],
			profile=row["profile"],
			principal=row["principal"],
			validity_sec=row["validity_sec"],
			status=OrderStatus(row["status"]),
			artifact_id=row["artifact_id"],
			certificate_fingerprint=row["certificate_fingerprint"],
			error_code=ErrorCode(error_code_value) if error_code_value is not None else None,
			error_message=row["error_message"],
			created_at=row["created_at"],
			completed_at=row["completed_at"],
			expires_at=row["expires_at"],
		)

	def get(self, order_id: str) -> SignerOrder | None:
		"""Return a stored order by its Delivery-Service-issued opaque identifier."""
		row = self._connection.execute(
			"SELECT * FROM signer_orders WHERE order_id = ?", (order_id,)
		).fetchone()
		return None if row is None else self._row_to_order(row)

	def begin_order(
		self,
		request: LocalRequestGenCertificate,
		*,
		now: int | None = None,
		retention_sec: int = 24 * 60 * 60,
	) -> BeginOrderResult:
		"""Reserve a local order or return the result of a safe retry."""
		if retention_sec < 1:
			raise ValueError("retention_sec must be positive")
		created_at = int(time.time()) if now is None else now
		fingerprint = request_fingerprint(request)
		with self._transaction():
			existing = self.get(request.order_id)
			if existing is not None:
				if existing.request_fingerprint != fingerprint:
					return BeginOrderResult(BeginDisposition.CONFLICT, existing)
				disposition = {
					OrderStatus.PROCESSING: BeginDisposition.EXISTING_PROCESSING,
					OrderStatus.READY: BeginDisposition.EXISTING_READY,
					OrderStatus.FAILED: BeginDisposition.EXISTING_FAILED,
					OrderStatus.EXPIRED: BeginDisposition.CONFLICT,
				}[existing.status]
				return BeginOrderResult(disposition, existing)

			artifact_id = self._artifact_id_factory()
			expires_at = created_at + retention_sec
			self._connection.execute(
				"""
				INSERT INTO signer_orders(
					order_id, request_fingerprint,
					account, profile, principal, validity_sec, status, artifact_id, created_at, expires_at
				) VALUES (?, ?, ?, ?, ?, ?, 'processing', ?, ?, ?)
				""",
				(
					request.order_id, fingerprint, request.account, request.profile,
					request.principal, request.validity_sec,
					artifact_id, created_at, expires_at,
				),
			)
			order = self.get(request.order_id)
			assert order is not None
			return BeginOrderResult(BeginDisposition.NEW, order)

	def mark_ready(
		self,
		order_id: str,
		certificate_fingerprint: str,
		*,
		now: int | None = None,
	) -> SignerOrder:
		"""Commit a published artifact as the successful result of one order."""
		if not certificate_fingerprint:
			raise ValueError("certificate_fingerprint must not be empty")
		completed_at = int(time.time()) if now is None else now
		with self._transaction():
			order = self.get(order_id)
			if order is None:
				raise OrderStoreError("cannot complete an unknown order")
			if order.status is not OrderStatus.PROCESSING:
				raise OrderStoreError("only a processing order may become ready")
			if order.artifact_id is None:
				raise OrderStoreError("processing order does not reserve an artifact ID")
			self._connection.execute(
				"""
				UPDATE signer_orders
				SET status = 'ready', certificate_fingerprint = ?,
					completed_at = ?
				WHERE order_id = ?
				""",
				(certificate_fingerprint, completed_at, order_id),
			)
			ready_order = self.get(order_id)
			assert ready_order is not None
			return ready_order

	def mark_failed(
		self,
		order_id: str,
		error_code: ErrorCode,
		error_message: str,
		*,
		now: int | None = None,
	) -> SignerOrder:
		"""Commit one expected signing failure as a retryable terminal result."""
		if not error_message:
			raise ValueError("error_message must not be empty")
		completed_at = int(time.time()) if now is None else now
		with self._transaction():
			order = self.get(order_id)
			if order is None:
				raise OrderStoreError("cannot fail an unknown order")
			if order.status is not OrderStatus.PROCESSING:
				raise OrderStoreError("only a processing order may become failed")
			self._connection.execute(
				"""
				UPDATE signer_orders
				SET status = 'failed', artifact_id = NULL, error_code = ?, error_message = ?, completed_at = ?
				WHERE order_id = ?
				""",
				(error_code.value, error_message, completed_at, order_id),
			)
			failed_order = self.get(order_id)
			assert failed_order is not None
			return failed_order

	def recover_interrupted_orders(
		self,
		read_artifact_fingerprint: ArtifactFingerprintReader,
		*,
		now: int | None = None,
	) -> tuple[SignerOrder, ...]:
		"""Recover orders left ``processing`` when a previous service stopped.

		The artifact ID is reserved before signing.  Therefore an existing spool
		artifact is sufficient evidence to finalize the matching order after a
		crash between artifact publication and the database update.  A missing
		artifact becomes a persistent ``SIGNING_FAILED`` result instead of an
		indefinitely stuck retry key.
		"""
		rows = self._connection.execute(
			"SELECT order_id, artifact_id FROM signer_orders WHERE status = 'processing'"
		).fetchall()
		recovered: list[SignerOrder] = []
		for row in rows:
			order_id = row["order_id"]
			artifact_id = row["artifact_id"]
			if artifact_id is None:
				recovered.append(
					self.mark_failed(
						order_id,
						ErrorCode.SIGNING_FAILED,
						"interrupted order has no reserved artifact ID",
						now=now,
					)
				)
				continue
			fingerprint = read_artifact_fingerprint(artifact_id)
			if fingerprint is None:
				recovered.append(
					self.mark_failed(
						order_id,
						ErrorCode.SIGNING_FAILED,
						"signing did not publish an artifact before service interruption",
						now=now,
					)
				)
			else:
				recovered.append(self.mark_ready(order_id, fingerprint, now=now))
		return tuple(recovered)
