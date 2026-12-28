from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sdv.org.signer.signing.policy import (
	PolicyConfigurationError,
	PolicyDenied,
	authorize_local_certificate_request,
	load_entitlement_policy,
	parse_entitlement_policy,
)
from sdv.org.signer.local_protocol import LocalRequestGenCertificate


EXAMPLE_POLICY_PATH = Path(__file__).parents[1] / "examples/entitled_for_certificate.json"


def _policy_value() -> dict[str, object]:
	return json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8"))


def _request(**changes: object) -> LocalRequestGenCertificate:
	values: dict[str, object] = {
		"order_id": "r0K4rlgs_NLw2kwqYBPw",
		"account": "uwe",
		"profile": "interactive-login",
		"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		"principal": "uwe",
		"validity_sec": 3600,
	}
	values.update(changes)
	return LocalRequestGenCertificate(**values)  # type: ignore[arg-type]


def test_uwe_is_authorized_for_interactive_profile() -> None:
	authorization = authorize_local_certificate_request(
		parse_entitlement_policy(_policy_value()),
		_request(),
	)
	assert authorization.account == "uwe"
	assert authorization.profile.permitted_extensions == frozenset({
		"permit-X11-forwarding",
		"permit-pty",
		"permit-agent-forwarding",
		"permit-port-forwarding",
		"permit-user-rc",
	})


def test_ldpk_is_limited_to_restricted_profile() -> None:
	request = _request(
		account="ldpk",
		profile="restricted-login",
		principal="ldpk",
		validity_sec=900,
	)
	authorization = authorize_local_certificate_request(parse_entitlement_policy(_policy_value()), request)
	assert authorization.profile.permitted_extensions == frozenset()


@pytest.mark.parametrize("changes", [
	{"account": "unknown_account"},
	{"profile": "restricted-login"},
	{"principal": "ldpk"},
	{"validity_sec": 86401},
])
def test_uwe_policy_rejects_unauthorized_request(changes: dict[str, object]) -> None:
	with pytest.raises(PolicyDenied):
		authorize_local_certificate_request(parse_entitlement_policy(_policy_value()), _request(**changes))


def test_policy_rejects_user_reference_to_unknown_profile() -> None:
	value = _policy_value()
	users = value["users"]
	assert isinstance(users, dict)
	user = users["uwe"]
	assert isinstance(user, dict)
	user["allowed_profiles"] = ["missing-profile"]
	with pytest.raises(PolicyConfigurationError, match="unknown profiles"):
		parse_entitlement_policy(value)


def test_loader_accepts_a_safe_file_owned_by_the_expected_test_user(tmp_path: Path) -> None:
	policy_path = tmp_path / "entitled.json"
	policy_path.write_text(json.dumps(_policy_value()), encoding="utf-8")
	policy_path.chmod(0o644)
	policy = load_entitlement_policy(
		policy_path,
		expected_uid=os.getuid(),
		expected_gid=os.getgid(),
	)
	assert set(policy.users) == {"uwe", "ldpk"}


def test_loader_rejects_group_writable_policy_file(tmp_path: Path) -> None:
	policy_path = tmp_path / "entitled.json"
	policy_path.write_text(json.dumps(_policy_value()), encoding="utf-8")
	policy_path.chmod(0o664)
	with pytest.raises(PolicyConfigurationError, match="writable by group"):
		load_entitlement_policy(
			policy_path,
			expected_uid=os.getuid(),
			expected_gid=os.getgid(),
		)
