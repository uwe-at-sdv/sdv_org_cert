from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from sdv.org.signer.signing.artifact_spool import ArtifactSpool, PublishedArtifact
from sdv.org.signer.errors import ErrorCode, SigningBackendError
from sdv.org.signer.local_protocol import LocalRequestFetchCertificate, LocalRequestGenCertificate
from sdv.org.signer.signing.local_service import LocalSignerService, LocalSigningBackend
from sdv.org.signer.signing.order_store import SignerOrderStore
from sdv.org.signer.signing.policy import CertificateAuthorization, EntitlementPolicy, parse_entitlement_policy


EXAMPLE_POLICY_PATH = Path(__file__).parents[1] / "examples/entitled_for_certificate.json"


def _policy() -> EntitlementPolicy:
	return parse_entitlement_policy(json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8")))


def _request(**changes: object) -> LocalRequestGenCertificate:
	values: dict[str, object] = {
		"order_id": "Jc0P_lYlmnR4w05N56nYQw",
		"account": "uwe",
		"profile": "interactive-login",
		"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		"principal": "uwe",
		"validity_sec": 3600,
	}
	values.update(changes)
	return LocalRequestGenCertificate(**values)  # type: ignore[arg-type]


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


class _FailingBackend:
	def sign_to_spool(
		self,
		request: LocalRequestGenCertificate,
		authorization: CertificateAuthorization,
		artifact_id: str,
	) -> PublishedArtifact:
		raise SigningBackendError("test signer failure")


def _service(
	tmp_path: Path,
	backend: LocalSigningBackend,
	artifact_reader: Callable[[str], bytes] | None = None,
) -> LocalSignerService:
	store = SignerOrderStore(tmp_path / "state.sqlite")
	return LocalSignerService(
		_policy(), store, backend, order_retention_sec=3600, artifact_reader=artifact_reader
	)


def test_new_local_order_is_signed_and_safe_retry_uses_stored_result(tmp_path: Path) -> None:
	backend = _Backend(ArtifactSpool(tmp_path / "artifacts"))
	service = _service(tmp_path, backend)
	try:
		first = service.handle_request_object(_request().to_json_object())
		second = service.handle_request_object(_request().to_json_object())
		assert first.to_json_object()["status"] == "ready"
		assert second.to_json_object() == first.to_json_object()
		assert backend.calls == 1
	finally:
		service._order_store.close()


def test_same_order_id_with_changed_local_request_is_conflict(tmp_path: Path) -> None:
	backend = _Backend(ArtifactSpool(tmp_path / "artifacts"))
	service = _service(tmp_path, backend)
	try:
		service.handle_request_object(_request().to_json_object())
		response = service.handle_request_object(_request(validity_sec=7200).to_json_object())
		assert response.to_json_object()["error_code"] == ErrorCode.ORDER_ID_CONFLICT.value
	finally:
		service._order_store.close()


def test_existing_processing_order_returns_processing_without_backend_call(tmp_path: Path) -> None:
	backend = _Backend(ArtifactSpool(tmp_path / "artifacts"))
	service = _service(tmp_path, backend)
	try:
		service._order_store.begin_order(_request())
		response = service.handle_request_object(_request().to_json_object())
		assert response.to_json_object()["status"] == "processing"
		assert backend.calls == 0
	finally:
		service._order_store.close()


def test_signing_failure_becomes_stable_error_result(tmp_path: Path) -> None:
	service = _service(tmp_path, _FailingBackend())
	try:
		first = service.handle_request_object(_request().to_json_object())
		second = service.handle_request_object(_request().to_json_object())
		assert first.to_json_object()["error_code"] == ErrorCode.SIGNING_FAILED.value
		assert second.to_json_object() == first.to_json_object()
	finally:
		service._order_store.close()


def test_policy_denied_does_not_create_order(tmp_path: Path) -> None:
	backend = _Backend(ArtifactSpool(tmp_path / "artifacts"))
	service = _service(tmp_path, backend)
	try:
		response = service.handle_request_object(_request(profile="restricted-login").to_json_object())
		assert response.to_json_object()["error_code"] == ErrorCode.POLICY_DENIED.value
		assert backend.calls == 0
	finally:
		service._order_store.close()


def test_fetch_ready_certificate_returns_content_not_artifact_path(tmp_path: Path) -> None:
	spool = ArtifactSpool(tmp_path / "artifacts")
	backend = _Backend(spool)
	service = _service(tmp_path, backend, spool.read)
	try:
		service.handle_request_object(_request().to_json_object())
		response = service.handle_request_object(
			LocalRequestFetchCertificate(_request().order_id).to_json_object()
		)
		body = response.to_json_object()
		assert body["status"] == "ready"
		assert body["certificate"] == "test certificate"
		assert "artifact_id" not in body
	finally:
		service.close()


def test_fetch_unknown_certificate_is_a_stable_not_found_error(tmp_path: Path) -> None:
	spool = ArtifactSpool(tmp_path / "artifacts")
	service = _service(tmp_path, _Backend(spool), spool.read)
	try:
		response = service.handle_request_object(
			LocalRequestFetchCertificate("Jc0P_lYlmnR4w05N56nYQw").to_json_object()
		)
		assert response.to_json_object()["error_code"] == ErrorCode.ORDER_NOT_FOUND.value
	finally:
		service.close()
