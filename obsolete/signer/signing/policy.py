"""Loading and evaluating the local SSH-certificate entitlement policy."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, cast

from jsonschema import Draft202012Validator, ValidationError

from sdv.org.signer.trusted_file import TrustedFileError, read_trusted_text

if TYPE_CHECKING:
	from sdv.org.signer.local_protocol import LocalRequestGenCertificate


DEFAULT_ENTITLEMENT_POLICY_PATH: Final = Path(
	"/etc/sdv/signer/entitled_for_certificate.json"
)
_SCHEMA_PATH: Final = Path(__file__).with_name("schema") / (
	"sdv-signer-entitled-for-certificate-1.0.0.schema.json"
)


class PolicyConfigurationError(ValueError):
	"""The local entitlement policy is malformed or has unsafe file metadata."""


class PolicyDenied(ValueError):
	"""A syntactically valid certificate request is not entitled by policy."""


@dataclass(frozen=True)
class CertificateProfile:
	"""One named certificate profile and its explicitly permitted extensions."""

	name: str
	permitted_extensions: frozenset[str]


@dataclass(frozen=True)
class EntitledUser:
	"""Certificate capabilities granted to one authenticated account."""

	name: str
	allowed_client_key_ids: frozenset[str]
	allowed_profiles: frozenset[str]
	allowed_principals: frozenset[str]
	max_validity_sec: int


@dataclass(frozen=True)
class EntitlementPolicy:
	"""The complete, parsed local entitlement policy."""

	users: dict[str, EntitledUser]
	profiles: dict[str, CertificateProfile]


@dataclass(frozen=True)
class CertificateAuthorization:
	"""Policy decision used by a later signing adapter."""

	account: str
	profile: CertificateProfile


def _load_schema() -> dict[str, object]:
	try:
		value = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError) as exc:
		raise PolicyConfigurationError("could not load entitlement policy schema") from exc
	if not isinstance(value, dict):
		raise PolicyConfigurationError("entitlement policy schema must be an object")
	return cast(dict[str, object], value)


def parse_entitlement_policy(value: object) -> EntitlementPolicy:
	"""Validate and convert one decoded entitlement-policy JSON object."""
	try:
		Draft202012Validator(_load_schema()).validate(value)
	except ValidationError as exc:
		raise PolicyConfigurationError(f"entitlement policy violates schema: {exc.message}") from exc
	if not isinstance(value, dict):  # Kept for type narrowing after jsonschema.
		raise PolicyConfigurationError("entitlement policy must be an object")

	users_value = cast(dict[str, object], value["users"])
	profiles_value = cast(dict[str, object], value["profiles"])
	profiles: dict[str, CertificateProfile] = {}
	for profile_name, profile_value in profiles_value.items():
		profile = cast(dict[str, object], profile_value)
		extensions = cast(dict[str, bool], profile["certificate_extensions"])
		profiles[profile_name] = CertificateProfile(
			name=profile_name,
			permitted_extensions=frozenset(
				extension_name
				for extension_name, is_permitted in extensions.items()
				if is_permitted
			),
		)

	users: dict[str, EntitledUser] = {}
	for user_name, user_value in users_value.items():
		user = cast(dict[str, object], user_value)
		allowed_profiles = frozenset(cast(list[str], user["allowed_profiles"]))
		unknown_profiles = allowed_profiles - profiles.keys()
		if unknown_profiles:
			raise PolicyConfigurationError(
				f"user {user_name!r} refers to unknown profiles: {sorted(unknown_profiles)}"
			)
		users[user_name] = EntitledUser(
			name=user_name,
			allowed_client_key_ids=frozenset(cast(list[str], user["allowed_client_key_ids"])),
			allowed_profiles=allowed_profiles,
			allowed_principals=frozenset(cast(list[str], user["allowed_principals"])),
			max_validity_sec=cast(int, user["max_validity_sec"]),
		)
	return EntitlementPolicy(users=users, profiles=profiles)


def load_entitlement_policy(
	path: Path = DEFAULT_ENTITLEMENT_POLICY_PATH,
	*,
	expected_uid: int = 0,
	expected_gid: int = 0,
) -> EntitlementPolicy:
	"""Securely load the configured policy file and convert it to typed data."""
	try:
		value = json.loads(
			read_trusted_text(path, expected_uid=expected_uid, expected_gid=expected_gid)
		)
	except TrustedFileError as exc:
		raise PolicyConfigurationError(str(exc)) from exc
	except json.JSONDecodeError as exc:
		raise PolicyConfigurationError(f"{path} is not valid JSON") from exc
	return parse_entitlement_policy(value)


def authorize_local_certificate_request(
	policy: EntitlementPolicy,
	request: LocalRequestGenCertificate,
) -> CertificateAuthorization:
	"""Authorize a local request after Unix peer authentication."""
	user = policy.users.get(request.account)
	if user is None:
		raise PolicyDenied("account is not entitled for certificate generation")
	if request.profile not in user.allowed_profiles:
		raise PolicyDenied("profile is not entitled for this account")
	if request.principal not in user.allowed_principals:
		raise PolicyDenied("principal is not entitled for this account")
	if request.validity_sec > user.max_validity_sec:
		raise PolicyDenied("requested validity exceeds the account maximum")
	return CertificateAuthorization(
		account=user.name,
		profile=policy.profiles[request.profile],
	)
