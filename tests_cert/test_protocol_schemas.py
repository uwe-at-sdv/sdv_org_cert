import base64
import struct

import pytest
from jsonschema import Draft202012Validator

from sdv.org.cert.common.protocol import (
    request_gen_certificate, response_certificate,
    schema_request_gen_certificate_1, schema_response_certificate_1,
    schema_request_gen_certificate_by_major_version,
    schema_response_certificate_by_major_version,
)


@pytest.fixture
def request_payload():
    return request_gen_certificate(
        account="uwe", profile="full",
        public_key="ssh-ed25519 " + base64.b64encode(struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes(range(32))).decode() + " test\n", principal="admin", validity_sec=43200,
    ).to_json_object()


def test_schemas_are_valid_and_registered():
    for schema in (schema_request_gen_certificate_1, schema_response_certificate_1):
        Draft202012Validator.check_schema(schema)
    assert schema_request_gen_certificate_by_major_version["1"] is schema_request_gen_certificate_1
    assert schema_response_certificate_by_major_version["1"] is schema_response_certificate_1


@pytest.mark.parametrize("seconds", [10, 43200, 31536000])
def test_valid_request(request_payload, seconds):
    request_payload["validity_sec"] = seconds
    Draft202012Validator(schema_request_gen_certificate_1).validate(request_payload)


@pytest.mark.parametrize("field,value", [
    ("account", "uwe\n"), ("account", ""), ("account", "a" * 65),
    ("account", 42), ("profile", "1profile"),
    ("principal", "admin,office"), ("public_key", None), ("public_key", ""),
    ("validity_sec", True), ("validity_sec", "60"), ("validity_sec", 10.5),
    ("validity_sec", 9), ("validity_sec", 31536001), ("signer", "uwe"),
])
def test_invalid_request(request_payload, field, value):
    request_payload[field] = value
    assert not Draft202012Validator(schema_request_gen_certificate_1).is_valid(request_payload)


@pytest.mark.parametrize("field", ["account", "profile", "public_key", "principal", "validity_sec"])
def test_required_request_fields(request_payload, field):
    del request_payload[field]
    assert not Draft202012Validator(schema_request_gen_certificate_1).is_valid(request_payload)


@pytest.mark.parametrize("certificate,status,details,valid", [
    ("ssh-ed25519-cert-v01@openssh.com AAAA\n", "OK", "", True),
    ("", "ERROR", "unauthorized", True),
    ("", "ERROR", "", True),
    ("", "OK", "", False),
    ("certificate", "ERROR", "failed", False),
    ("certificate", "OK", "failed", False),
    ("certificate", "ready", "", False),
    (None, "ERROR", "failed", False),
    ("", "ERROR", 42, False),
])
def test_response_contract(certificate, status, details, valid):
    payload = response_certificate(certificate, status, details).to_json_object()
    assert Draft202012Validator(schema_response_certificate_1).is_valid(payload) == valid


@pytest.mark.parametrize("field", ["certificate", "status", "details"])
def test_required_response_fields(field):
    payload = response_certificate("", "ERROR", "failed").to_json_object()
    del payload[field]
    assert not Draft202012Validator(schema_response_certificate_1).is_valid(payload)


def test_unknown_response_fields():
    payload = response_certificate("", "ERROR", "failed").to_json_object()
    payload["extra"] = True
    assert not Draft202012Validator(schema_response_certificate_1).is_valid(payload)


@pytest.mark.parametrize("payload", [None, [], "text", 42])
def test_non_objects_rejected(payload):
    for schema in (schema_request_gen_certificate_1, schema_response_certificate_1):
        assert not Draft202012Validator(schema).is_valid(payload)


@pytest.mark.parametrize("version", [0x01000000, 0x01023456, 0x01FFFFFF])
def test_request_decoding_uses_major_version(request_payload, version):
    req = request_gen_certificate.from_json_object(request_payload)
    req.validate()
    assert request_gen_certificate.from_bytes(req.to_bytes(), version) == req


@pytest.mark.parametrize("version", [0, 0x02000000, 0xFF000001])
def test_request_rejects_unsupported_versions(request_payload, version):
    from sdv.org.cert.common.exceptions import error_version_not_supported
    req = request_gen_certificate.from_json_object(request_payload)
    with pytest.raises(error_version_not_supported):
        request_gen_certificate.from_bytes(req.to_bytes(), version)


@pytest.mark.parametrize("field,value", [("validity_sec", True), ("validity_sec", 9), ("principal", "admin\n")])
def test_request_decoding_applies_schema(request_payload, field, value):
    from jsonschema import ValidationError
    request_payload[field] = value
    req = request_gen_certificate(**request_payload)
    with pytest.raises(ValidationError):
        request_gen_certificate.from_bytes(req.to_bytes(), 0x01000000)


@pytest.mark.parametrize("payload", [[], None, {"extra": True}])
def test_wire_payload_validated_before_construction(payload):
    import json
    from jsonschema import ValidationError
    with pytest.raises(ValidationError):
        request_gen_certificate.from_bytes(json.dumps(payload).encode(), 0x01000000)


def test_wire_unknown_field_is_not_lost(request_payload):
    import json
    from jsonschema import ValidationError
    request_payload["extra"] = True
    with pytest.raises(ValidationError, match="Additional properties"):
        request_gen_certificate.from_bytes(json.dumps(request_payload).encode(), 0x01000000)


def test_public_key_validation_is_still_required(request_payload):
    from sdv.org.cert.common.exceptions import error_bad_public_key
    request_payload["public_key"] = "not an SSH key"
    req = request_gen_certificate.from_json_object(request_payload)
    with pytest.raises(error_bad_public_key):
        req.validate()


def test_request_has_no_target_host_and_rejects_old_field(request_payload):
    import json
    from jsonschema import ValidationError
    from sdv.org.cert.common.protocol import build_sdv_cert_id

    req = request_gen_certificate.from_bytes(json.dumps(request_payload).encode(), 0x01000000)
    assert set(req.to_json_object()) == {'account', 'profile', 'public_key', 'principal', 'validity_sec'}
    assert request_gen_certificate.from_bytes(req.to_bytes()) == req
    assert build_sdv_cert_id(req) == 'uwe_admin'
    request_payload['target_host'] = 'neoguul'
    with pytest.raises(ValidationError, match='target_host'):
        request_gen_certificate.from_bytes(json.dumps(request_payload).encode(), 0x01000000)
