from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

SIGNER_SCHEMA_DIR = Path(__file__).parents[1] / "src/sdv/org/signer/signing/schema"


def _schema(file_name: str) -> dict[str, object]:
	return json.loads((SIGNER_SCHEMA_DIR / file_name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("file_name", [
	"sdv-signer-entitled-for-certificate-1.0.0.schema.json",
	"sdv-signer-config-1.0.0.schema.json",
])
def test_schemas_are_valid_json_schemas(file_name: str) -> None:
	Draft202012Validator.check_schema(_schema(file_name))


def test_entitlement_schema_rejects_request_controlled_extensions() -> None:
	policy = {
		"schema_version": "1.0.0",
		"users": {
			"uwe": {
				"allowed_client_key_ids": ["uwe_laptop_2026"],
				"allowed_profiles": ["interactive-login"],
				"allowed_principals": ["uwe"],
				"max_validity_sec": 86400,
			}
		},
		"profiles": {
			"interactive-login": {
				"certificate_extensions": {
					"permit-pty": True,
					"permit-port-forwarding": False,
				},
			}
		},
	}
	validator = Draft202012Validator(
		_schema("sdv-signer-entitled-for-certificate-1.0.0.schema.json")
	)
	validator.validate(policy)
	policy["profiles"]["interactive-login"]["certificate_extensions"]["clear"] = True
	with pytest.raises(ValidationError):
		validator.validate(policy)
