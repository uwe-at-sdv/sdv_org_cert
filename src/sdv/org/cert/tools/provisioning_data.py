"""Derive public provisioning data from validated server configuration.

These classes belong to the generator only. The standalone script receives JSON,
never Python class instances or the server configuration itself. This snapshot
helps clients choose requests; the server still authorizes every request.
"""
from __future__ import annotations

import json
import base64
import hashlib
from dataclasses import asdict, dataclass
from datetime import datetime

from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.common.types import host_entry
from sdv.org.cert.common.validation import validate_hostname, validate_public_key
from sdv.org.cert.client.config import comments as client_config_comments
from sdv.org.cert.server.config import provisioning_config
from sdv.org.cert.server.hosts import host_config
from sdv.org.cert.server.profiles import profile_config


class error_provisioning_data(error_base):
	pass


@dataclass(frozen=True)
class provisioning_role:
	profile: str
	hosts: dict[str, host_entry]
	default_validity_sec: int
	max_validity_sec: int


@dataclass(frozen=True)
class provisioning_account:
	recommended_principal: str
	roles: dict[str, provisioning_role]


@dataclass(frozen=True)
class provisioning_snapshot:
	format_version: int
	generated_at: str
	cert_service_hostname: str
	cert_service_hostalias: str | None
	cert_service_port: int
	ssh_ca_fingerprint_prefix: str
	namespace: str
	trusted_ca_certificate: str
	admin_name: str
	admin_email: str
	accounts: dict[str, provisioning_account]
	client_instructions: str
	client_instructions_keygen: str
	client_config_comments: dict[str, str]

	def to_json(self) -> str:
		# Explicit public fields above form the export boundary. In particular,
		# never serialize provisioning_config or the complete profile objects.
		return json.dumps(asdict(self), ensure_ascii=True, allow_nan=False, sort_keys=True)


def build_provisioning_snapshot(
	cfg: provisioning_config,
	policy: profile_config,
	hosts: host_config,
	trusted_ca_certificate: str,
	client_instructions: str,
	*,
	generated_at: datetime,
	ssh_ca_public_key: str,
	client_instructions_keygen: str = "",
) -> provisioning_snapshot:
	"""Build a deterministic snapshot; callers load files and provide the clock."""
	if generated_at.utcoffset() is None:
		raise error_provisioning_data('Generation time must include a timezone')
	validate_hostname(cfg.cert_service_hostname)
	if not 1 <= cfg.port <= 65535:
		raise error_provisioning_data('Certificate service port must be in 1..65535')
	if not cfg.namespace:
		raise error_provisioning_data('SSHSIG namespace must not be empty')
	validate_public_key(ssh_ca_public_key)
	key_parts = ssh_ca_public_key.strip().split(maxsplit=2)
	# SHA-256 over the SSH public-key wire blob, as in ssh-keygen's fingerprint.
	ssh_ca_fingerprint = hashlib.sha256(base64.b64decode(key_parts[1])).hexdigest()

	principal_profiles = {}
	resolved_hosts = {}
	for name, profile in sorted(policy.profiles.items()):
		# Check explicit names even when '*' is also present. A wildcard must
		# not hide a typo. Check all profiles, including currently unused ones.
		unknown = profile.allowed_hosts - {'*'} - hosts.host_entries.keys()
		if unknown:
			raise error_provisioning_data(
				f"Profile '{name}' references unknown hosts: {', '.join(sorted(unknown))}")
		names = hosts.host_entries.keys() if '*' in profile.allowed_hosts else profile.allowed_hosts
		resolved_hosts[name] = {host: hosts.host_entries[host] for host in sorted(names)}
		for principal in profile.allowed_principals:
			if principal in principal_profiles:
				raise error_provisioning_data(f"Principal '{principal}' belongs to multiple profiles")
			principal_profiles[principal] = profile

	accounts = {}
	for name, account in sorted(policy.accounts.items()):
		if not account.allowed_principals:
			continue
		roles = {}
		for principal in sorted(account.allowed_principals):
			role_profile = principal_profiles.get(principal)
			if role_profile is None:
				raise error_provisioning_data(f"Account '{name}' references unknown principal '{principal}'")
			if '*' not in role_profile.allowed_accounts and name not in role_profile.allowed_accounts:
				continue
			targets = resolved_hosts[role_profile.name]
			if not targets:
				continue
			roles[principal] = provisioning_role(
				role_profile.name, dict(targets), role_profile.max_validity_sec, role_profile.max_validity_sec)
		recommended = account.recommended_principal
		if recommended is None or recommended not in roles:
			raise error_provisioning_data(
				f"Account '{name}': recommended principal {recommended!r} is not usable; "
				'check profile account permissions and available hosts')
		accounts[name] = provisioning_account(recommended, roles)

	return provisioning_snapshot(
		format_version=1,
		generated_at=generated_at.isoformat(timespec='seconds'),
		cert_service_hostname=cfg.cert_service_hostname,
		cert_service_hostalias=cfg.cert_service_hostalias,
		cert_service_port=cfg.port,
		ssh_ca_fingerprint_prefix=ssh_ca_fingerprint[:16],
		namespace=cfg.namespace,
		trusted_ca_certificate=trusted_ca_certificate,
		admin_name=cfg.admin_name,
		admin_email=cfg.admin_email,
		accounts=accounts,
		client_instructions=client_instructions,
		client_instructions_keygen=client_instructions_keygen,
		client_config_comments=dict(client_config_comments),
	)
