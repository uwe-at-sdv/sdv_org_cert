from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from sdv.org.signer.delivery.common.messages import (
	Operation,
	ProtocolError,
	RequestPickupSshCertificate,
	RequestSubmitSshCertificate,
	ResponsePickupProcessing,
	ResponsePickupReady,
	ResponseSubmitAccepted,
	request_from_json_object,
)


SCHEMA_DIR = Path(__file__).parents[1] / "src/sdv/org/signer/delivery/common/schema"


def _schema(file_name: str) -> dict[str, object]:
	return json.loads((SCHEMA_DIR / file_name).read_text(encoding="utf-8"))


def test_submit_and_pickup_use_distinct_signed_operations() -> None:
	submit = RequestSubmitSshCertificate(
		request_id="request-identifier-0001",
		client_key_id="uwe_laptop",
		timestamp=100,
		signature="placeholder",
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 example",
		principal="uwe",
		validity_sec=300,
	)
	pickup = RequestPickupSshCertificate(
		request_id="request-identifier-0002",
		client_key_id="uwe_laptop",
		timestamp=101,
		signature="placeholder",
		order_id="order-identifier-0001",
	)
	assert submit.to_json_object()["operation"] == Operation.SUBMIT_SSH_CERTIFICATE.value
	assert pickup.to_json_object()["operation"] == Operation.PICKUP_SSH_CERTIFICATE.value
	assert submit.canonical_unsigned_bytes() != pickup.canonical_unsigned_bytes()


def test_submit_and_pickup_responses_carry_expected_correlation_fields() -> None:
	accepted = ResponseSubmitAccepted("request-identifier-0001", "order-identifier-0001")
	processing = ResponsePickupProcessing("request-identifier-0002", "order-identifier-0001")
	ready = ResponsePickupReady(
		"request-identifier-0002",
		"order-identifier-0001",
		"ssh-ed25519-cert-v01@openssh.com certificate",
		"SHA256:example",
	)
	assert accepted.to_json_object()["status"] == "accepted"
	assert processing.to_json_object()["status"] == "processing"
	assert ready.to_json_object()["certificate"].startswith("ssh-ed25519-cert")


def test_request_parser_round_trips_and_rejects_cross_operation_fields() -> None:
	request = RequestPickupSshCertificate(
		request_id="request-identifier-0002",
		client_key_id="uwe_laptop",
		timestamp=101,
		signature="placeholder",
		order_id="order-identifier-0001",
	)
	assert request_from_json_object(request.to_json_object()) == request
	value = request.to_json_object()
	value["account"] = "uwe"
	try:
		request_from_json_object(value)
	except ProtocolError as exc:
		assert "unknown" in str(exc)
	else:
		raise AssertionError("unexpected field was accepted")


def test_common_schemas_accept_their_respective_message_variants() -> None:
	submit = RequestSubmitSshCertificate(
		request_id="request-identifier-0001",
		client_key_id="uwe_laptop",
		timestamp=100,
		signature="placeholder",
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 example",
		principal="uwe",
		validity_sec=300,
	)
	pickup = RequestPickupSshCertificate(
		request_id="request-identifier-0002",
		client_key_id="uwe_laptop",
		timestamp=101,
		signature="placeholder",
		order_id="order-identifier-0001",
	)
	responses = [
		ResponseSubmitAccepted(submit.request_id, pickup.order_id),
		ResponsePickupProcessing(pickup.request_id, pickup.order_id),
		ResponsePickupReady(pickup.request_id, pickup.order_id, "certificate", "SHA256:example"),
	]
	for file_name in (
		"sdv-delivery-request-submit-ssh-certificate-1.0.0.schema.json",
		"sdv-delivery-request-pickup-ssh-certificate-1.0.0.schema.json",
		"sdv-delivery-response-1.0.0.schema.json",
	):
		Draft202012Validator.check_schema(_schema(file_name))
	Draft202012Validator(_schema("sdv-delivery-request-submit-ssh-certificate-1.0.0.schema.json")).validate(
		submit.to_json_object()
	)
	Draft202012Validator(_schema("sdv-delivery-request-pickup-ssh-certificate-1.0.0.schema.json")).validate(
		pickup.to_json_object()
	)
	response_validator = Draft202012Validator(_schema("sdv-delivery-response-1.0.0.schema.json"))
	for response in responses:
		response_validator.validate(response.to_json_object())
