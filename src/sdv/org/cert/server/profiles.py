from __future__ import annotations

from sdv.org.cert.common.file_access import open_input

import tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.exceptions import (
	error_integer_out_of_bounds,
	error_missing_section_in_config,
	error_unauthorized,
	error_type_mismatch_in_config,
	error_unknown_extension_in_config,
	error_unknown_node_in_config,
	error_no_such_profile,
	error_invalid_profile_config,
	)
from sdv.org.cert.common.validation import (
	accessor,
	validate_identifier,
	)
from typing import Any, Final

KNOWN_EXTENSIONS: Final = (
	"permit-X11-forwarding",
	"permit-agent-forwarding",
	"permit-port-forwarding",
	"permit-pty",
	"permit-user-rc",
	)

@dataclass(frozen=True)
class profile:
	name: str
	allowed_accounts: frozenset[str]
	allowed_principals: frozenset[str]
	# Provisioning connection hints only; not an authorization restriction.
	allowed_hosts: frozenset[str]
	max_validity_sec: int
	enabled_extensions: tuple[str, ...]
	force_command: str

	def authorize(self, req: Any) -> None:
		if "*" not in self.allowed_accounts and req.account not in self.allowed_accounts:
			raise error_unauthorized(f"Account '{req.account}' not allowed for profile '{self.name}'")

		if req.principal not in self.allowed_principals:
			raise error_unauthorized(f"Principal '{req.principal}' not allowed for profile '{self.name}'")

		if req.validity_sec > self.max_validity_sec:
			raise error_integer_out_of_bounds("validity_sec", 10, self.max_validity_sec)

@dataclass(frozen=True)
class account_entry:
	allowed_principals: frozenset[str]
	recommended_principal: str | None

@dataclass(frozen=True)
class profile_config:
	profiles: dict[str, profile]
	accounts: dict[str, account_entry]

	def authorize(self, req: Any) -> profile:
		"""Both account permissions and profile permissions must allow the request."""
		prf = self.profiles.get(req.profile)
		if prf is None:
			raise error_no_such_profile(req.profile)
		account = self.accounts.get(req.account)
		if account is None or req.principal not in account.allowed_principals:
			raise error_unauthorized(f"Principal '{req.principal}' not allowed for account '{req.account}'")
		prf.authorize(req)
		return prf

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "profile_config":
		a = accessor(path_to_toml)
		with open_input(path_to_toml) as fin:
			data = tomllib.load(fin)
			for node in data:
				if node not in {"accounts", "profiles"}:
					raise error_unknown_node_in_config(path_to_toml, node)
# Account rights are explicit, without wildcards. Empty lists deny all roles.
			if "accounts" not in data:
				raise error_missing_section_in_config(path_to_toml, "accounts")
			section_accounts = a.require_dict(data, "accounts")
			account_entries: dict[str, account_entry] = {}
			for name in section_accounts:
				validate_identifier(name)
# node account
				node_account = a.require_dict(section_accounts, name)
				for node in node_account:
					if node not in ("allowed_principals", "recommended_principal"):
						raise error_unknown_node_in_config(path_to_toml, f"accounts.{name}.{node}")
# node allowed principals
				node_allowed_principals = a.require_list_of_str(node_account, "allowed_principals")
				for principal in node_allowed_principals:
					validate_identifier(principal)
					if principal in ('perm', 'perm_sdv_org_cert'):
						raise error_invalid_profile_config(path_to_toml,
							f"accounts.{name}.allowed_principals: {principal!r} is reserved for authentication keys")
				allowed_principals = frozenset(node_allowed_principals)
				recommended_principal: str | None
				if "recommended_principal" in node_account:
					recommended_principal = a.require_str(node_account, "recommended_principal")
					validate_identifier(recommended_principal)
					if recommended_principal not in allowed_principals:
						raise error_invalid_profile_config(path_to_toml,
							f"accounts.{name}.recommended_principal must belong to allowed_principals")
				elif len(allowed_principals) > 1:
					raise error_invalid_profile_config(path_to_toml,
						f"accounts.{name}.recommended_principal is required for multiple allowed_principals")
				else:
# A single role is the implicit recommendation; disabled accounts have none.
					recommended_principal = next(iter(allowed_principals), None)
				account_entries[name] = account_entry(allowed_principals, recommended_principal)

# Mandatory section "[profiles]"
			section_profiles = data.get("profiles")
			if section_profiles is None:
				raise error_missing_section_in_config(path_to_toml,"profiles")
			section_profiles = a.require_dict(data, "profiles")
# Collect profiles here.
			parsed: dict[str, profile] = {}
			principal_profiles: dict[str, str] = {}
			
			for name in section_profiles:
				validate_identifier(name)
				node_profile = a.require_dict(section_profiles, name)

# Make sure no other sections are present in the configuration.
				for node in node_profile:
					if node not in {"allowed_accounts", "allowed_principals", "allowed_hosts",
						"max_validity_sec", "extensions", "force-command"}:
						raise error_unknown_node_in_config(path_to_toml, f"profiles.{name}.{node}")

				accounts = frozenset(a.require_list_of_str(node_profile,"allowed_accounts"))
				principals = frozenset(a.require_list_of_str(node_profile,"allowed_principals"))
				if not principals:
					raise error_invalid_profile_config(path_to_toml,
						f"profiles.{name}.allowed_principals must contain at least one principal")
				for principal in sorted(principals):
					if principal in ('perm', 'perm_sdv_org_cert'):
						raise error_invalid_profile_config(path_to_toml,
							f"profiles.{name}.allowed_principals: {principal!r} is reserved for authentication keys")
					if principal == "*":
						raise error_invalid_profile_config(path_to_toml,
							f"profiles.{name}.allowed_principals does not allow wildcards")
					validate_identifier(principal)
					if principal in principal_profiles:
						raise error_invalid_profile_config(path_to_toml,
							f"Principal '{principal}' belongs to both profiles "
							f"'{principal_profiles[principal]}' and '{name}'")
					principal_profiles[principal] = name
				hosts = frozenset(a.require_list_of_str(node_profile,"allowed_hosts"))

				max_validity_sec = int(a.require_int_in_range(node_profile,"max_validity_sec",10,365 * 24 * 60 * 60))

				subsection_extensions = a.require_dict(node_profile,"extensions")

				enabled: list[str] = []
				for ext_name in subsection_extensions:
					is_enabled = a.require_bool(subsection_extensions,ext_name)
					if ext_name not in KNOWN_EXTENSIONS:
						raise error_unknown_extension_in_config(path_to_toml,ext_name)
					if is_enabled:
						enabled.append(ext_name)

				force_cmd = a.require_str(node_profile,"force-command")

				parsed[name] = profile(
					name=name,
					allowed_accounts=accounts,
					allowed_principals=principals,
					allowed_hosts=hosts,
					max_validity_sec=max_validity_sec,
					enabled_extensions=tuple(sorted(enabled)),
					force_command=force_cmd,
					)

# Resolve references only after all profiles are known; TOML order is irrelevant.
			for account_name, entry in account_entries.items():
				for principal in sorted(entry.allowed_principals):
					if principal not in principal_profiles:
						raise error_invalid_profile_config(path_to_toml,
							f"accounts.{account_name}.allowed_principals references "
							f"undefined principal '{principal}'")
			return cls(profiles=parsed, accounts=account_entries)

the_profile_config: profile_config | None = None

def load_profile_config(path_to_profiles: str) -> None:
	global the_profile_config
	the_profile_config = profile_config.from_toml(path_to_profiles)

def get_profile_config() -> profile_config:
# load_profile_config is called early in executables; so we can assert this.
	assert the_profile_config is not None
	return the_profile_config
