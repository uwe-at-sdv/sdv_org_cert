from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest
from jsonschema import Draft202012Validator, ValidationError

from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import (
	LocalProtocolError,
	LocalRequestFetchCertificate,
	LocalRequestGenCertificate,
	LocalResponseCertificateContentReady,
	LocalResponseCertificateReady,
	LocalResponseError,
	LocalResponseProcessing,
	parse_local_response_object,
	parse_local_request_object,
)
from sdv.org.signer.signing.policy import (
	PolicyDenied,
	authorize_local_certificate_request,
	parse_entitlement_policy,
)


SCHEMA_DIR = Path(__file__).parents[1] / "src/sdv/org/signer/schema"
EXAMPLE_POLICY_PATH = Path(__file__).parents[1] / "examples/entitled_for_certificate.json"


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


def _schema(file_name: str) -> dict[str, object]:
	return cast(dict[str, object], json.loads((SCHEMA_DIR / file_name).read_text(encoding="utf-8")))


def test_local_request_round_trip_has_no_remote_client_authentication_fields() -> None:
	request = _request()
	assert LocalRequestGenCertificate.from_json_object(request.to_json_object()) == request
	assert set(request.to_json_object()).isdisjoint({"signature", "client_key_id", "timestamp", "request_id"})


def test_local_request_rejects_remote_client_authentication_field() -> None:
	value = _request().to_json_object()
	value["signature"] = "must-not-cross-the-local-boundary"
	with pytest.raises(LocalProtocolError, match="unknown"):
		LocalRequestGenCertificate.from_json_object(value)


def test_local_fetch_request_round_trip() -> None:
	request = LocalRequestFetchCertificate("Jc0P_lYlmnR4w05N56nYQw")
	assert parse_local_request_object(request.to_json_object()) == request


def test_local_schemas_accept_all_response_states() -> None:
	request_validator = Draft202012Validator(
		_schema("sdv-signer-local-request-gen-certificate-1.0.0.schema.json")
	)
	response_validator = Draft202012Validator(_schema("sdv-signer-local-response-1.0.0.schema.json"))
	request_validator.validate(_request().to_json_object())
	for response in (
		LocalResponseProcessing("Jc0P_lYlmnR4w05N56nYQw"),
		LocalResponseCertificateReady(
			"Jc0P_lYlmnR4w05N56nYQw", "a0K4rlgs_NLw2kwqYBPw", "SHA256:example"
		),
		LocalResponseCertificateContentReady(
			"Jc0P_lYlmnR4w05N56nYQw", "ssh-ed25519-cert-v01@openssh.com example", "SHA256:example"
		),
		LocalResponseError(
			"Jc0P_lYlmnR4w05N56nYQw", ErrorCode.POLICY_DENIED, "profile is denied"
		),
	):
		response_validator.validate(response.to_json_object())
	Draft202012Validator(
		_schema("sdv-signer-local-request-fetch-certificate-1.0.0.schema.json")
	).validate(LocalRequestFetchCertificate("Jc0P_lYlmnR4w05N56nYQw").to_json_object())


def test_local_response_schema_rejects_remote_signature_field() -> None:
	response = LocalResponseProcessing("Jc0P_lYlmnR4w05N56nYQw").to_json_object()
	response["signature"] = "not-a-local-response-field"
	with pytest.raises(ValidationError):
		Draft202012Validator(_schema("sdv-signer-local-response-1.0.0.schema.json")).validate(response)


def test_local_response_parser_rejects_wrong_protocol() -> None:
	value = LocalResponseProcessing("Jc0P_lYlmnR4w05N56nYQw").to_json_object()
	value["protocol"] = "other"
	with pytest.raises(LocalProtocolError, match="protocol"):
		parse_local_response_object(value)


def test_local_policy_does_not_need_remote_client_key_id() -> None:
	policy = parse_entitlement_policy(json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8")))
	authorization = authorize_local_certificate_request(policy, _request())
	assert authorization.account == "uwe"


def test_local_policy_still_enforces_profile_and_duration() -> None:
	policy = parse_entitlement_policy(json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8")))
	with pytest.raises(PolicyDenied):
		authorize_local_certificate_request(policy, _request(profile="restricted-login"))
	with pytest.raises(PolicyDenied):
		authorize_local_certificate_request(policy, _request(validity_sec=86401))
