from __future__ import annotations

import os, stat, tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.types import (
	host_entry
	)
from sdv.org.cert.common.exceptions import (
	error_integer_out_of_bounds,
	error_unknown_node_in_config,
	)
from sdv.org.cert.common.validation import (
	accessor,
	validate_identifier,
	validate_hostname,
	)
from sdv.org.cert.common.files import (
	ensure_regular_files
	)
from typing import TypeAlias

@dataclass(frozen=True)
class host_config:
# We adopt the symbol names from SST-configs, where Host
# is a userdefined identifier and Hostname the explicit
# address. In the provisioning process these are written
# to the client-side SSH-config, so this dict maps from
# "host" to "hostname".
	host_entries: dict[str, host_entry]

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "host_config":
		a = accessor(path_to_toml)
		with open(path_to_toml,"rb") as fin:
			data = tomllib.load(fin)
			for node in data:
				if node not in {"hosts",}:
					raise error_unknown_node_in_config(path_to_toml, node)
			section_hosts = a.require_dict(data, "hosts")
			host_entries: dict[str, host_entry] = {}
# Host ids are identifiers.
			for host in section_hosts:
				validate_identifier(host)
				node_host_entry = a.require_dict(section_hosts, host)
				for node in node_host_entry:
					if node not in {"hostname", "port"}:
						raise error_unknown_node_in_config(path_to_toml, f"hosts.{host}.{node}")

				hostname = a.require_str(node_host_entry,"hostname")
				validate_hostname(hostname)
				port = a.require_int(node_host_entry,"port")
				if not 1 <= port <= 65535:
					raise error_integer_out_of_bounds("port",1,65535)

				host_entries[host] = host_entry(hostname,port)
		return host_config(host_entries)

the_host_config: host_config | None = None

def load_host_config(path_to_hosts: str) -> None:
	global the_host_config
	the_host_config = host_config.from_toml(path_to_hosts)

def get_host_config() -> host_config:
# load_host_config is called early in executables; so we can assert this.
	assert the_host_config is not None
	return the_host_config
