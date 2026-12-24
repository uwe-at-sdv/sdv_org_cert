from __future__ import annotations

import tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.exceptions import (
	error_path_is_not_regular_file,
	error_integer_out_of_bounds,
	error_missing_section_in_config,
	error_unauthorized,
	error_type_mismatch_in_config,
	error_unknown_extension_in_config,
	error_unknown_node_in_config,
	error_no_such_profile,
	)
from sdv.org.cert.common.validation import (
	require_list_of_str_in_config,
	require_bool_in_config,
	require_int_in_config,
	require_str_in_config,
	require_dict_in_config,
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
	allowed_hosts: frozenset[str]
	max_validity_sec: int
	enabled_extensions: tuple[str, ...]
	force_command: str

	def authorize(self, req: Any) -> None:
		if "*" not in self.allowed_accounts and req.account not in self.allowed_accounts:
			raise error_unauthorized(f"Account '{req.account}' not allowed for profile '{self.name}'")

		if "*" not in self.allowed_principals and req.principal not in self.allowed_principals:
			raise error_unauthorized(f"Principal '{req.principal}' not allowed for profile '{self.name}'")

		if "*" not in self.allowed_hosts and req.target_host not in self.allowed_hosts:
			raise error_unauthorized(f"Target host '{req.target_host}' not allowed for profile '{self.name}'")

		if req.validity_sec > self.max_validity_sec:
			raise error_integer_out_of_bounds("validity_sec", 10, self.max_validity_sec)


@dataclass(frozen=True)
class profile_config:
	profiles: dict[str, profile]
	accounts: dict[str, frozenset[str]]

	def authorize(self, req: Any) -> profile:
		"""Both account permissions and profile permissions must allow the request."""
		prf = self.profiles.get(req.profile)
		if prf is None:
			raise error_no_such_profile(req.profile)
		principals = self.accounts.get(req.account)
		if principals is None or req.principal not in principals:
			raise error_unauthorized(f"Principal '{req.principal}' not allowed for account '{req.account}'")
		prf.authorize(req)
		return prf

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "profile_config":
		with open(path_to_toml,"rb") as fin:
			data = tomllib.load(fin)
			for node in data:
				if node not in {"accounts", "profiles"}:
					raise error_unknown_node_in_config(path_to_toml, node)
# Account rights are explicit, without wildcards. Empty lists deny all roles.
			if "accounts" not in data:
				raise error_missing_section_in_config(path_to_toml, "accounts")
			section_accounts = require_dict_in_config(path_to_toml, data, "accounts")
			account_permissions: dict[str, frozenset[str]] = {}
			for name in section_accounts:
				validate_identifier(name)
				account = require_dict_in_config(path_to_toml, section_accounts, name)
				for node in account:
					if node != "allowed_principals":
						raise error_unknown_node_in_config(path_to_toml, f"accounts.{name}.{node}")
				values = require_list_of_str_in_config(path_to_toml, account, "allowed_principals")
				for principal in values:
					validate_identifier(principal)
				account_permissions[name] = frozenset(values)
# Mandatory section "[profiles]"
			section_profiles = data.get("profiles")
			if section_profiles is None:
				raise error_missing_section_in_config(path_to_toml,"profiles")
			section_profiles = require_dict_in_config(path_to_toml, data, "profiles")
# Collect profiles here.
			parsed: dict[str, profile] = {}
			
			for name, prf in section_profiles.items():
				validate_identifier(name)
				prf = require_dict_in_config(path_to_toml, section_profiles, name)

# Make sure no other sections are present in the configuration.
				for node in prf:
					if node not in {"allowed_accounts", "allowed_principals", "allowed_hosts",
						"max_validity_sec", "extensions", "force-command"}:
						raise error_unknown_node_in_config(path_to_toml, f"profiles.{name}.{node}")

				accounts = frozenset(require_list_of_str_in_config(path_to_toml,prf,"allowed_accounts"))
				principals = frozenset(require_list_of_str_in_config(path_to_toml,prf,"allowed_principals"))
				hosts = frozenset(require_list_of_str_in_config(path_to_toml,prf,"allowed_hosts"))

				max_validity_sec = int(require_int_in_config(path_to_toml,prf,"max_validity_sec"))
				if not 10 <= max_validity_sec <= 365 * 24 * 60 * 60:
					raise error_integer_out_of_bounds("validity_sec",10,365 * 24 * 60 * 60)

				subsection_extensions = require_dict_in_config(path_to_toml,prf,"extensions")

				enabled: list[str] = []
				for ext_name in subsection_extensions:
					is_enabled = require_bool_in_config(path_to_toml,subsection_extensions,ext_name)
					if ext_name not in KNOWN_EXTENSIONS:
						raise error_unknown_extension_in_config(path_to_toml,ext_name)
					if is_enabled:
						enabled.append(ext_name)

				force_cmd = require_str_in_config(path_to_toml,prf,"force-command")

				parsed[name] = profile(
					name=name,
					allowed_accounts=accounts,
					allowed_principals=principals,
					allowed_hosts=hosts,
					max_validity_sec=max_validity_sec,
					enabled_extensions=tuple(sorted(enabled)),
					force_command=force_cmd,
					)

			return cls(profiles=parsed, accounts=account_permissions)

the_profile_config: profile_config | None = None

def load_profile_config(path_to_profiles: str) -> None:
	global the_profile_config
	the_profile_config = profile_config.from_toml(path_to_profiles)

def get_profile_config() -> profile_config:
# load_profile_config is called early in executables; so we can assert this.
	assert the_profile_config is not None
	return the_profile_config
