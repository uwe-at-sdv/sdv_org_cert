#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import re
from datetime import datetime

from sdv.org.cert.server.config import DEFAULT_CONFIG_PATH, provisioning_config
from sdv.org.cert.server.profiles import profile_config
from sdv.org.cert.server.hosts import host_config
from sdv.org.cert.tools.provisioning_data import build_provisioning_snapshot

def build_recommended_principals(policy: profile_config) -> dict[str, str]:
	return {
		name: entry.recommended_principal
		for name, entry in policy.accounts.items()
		if entry.recommended_principal is not None
	}


def main() -> None:
	cfg = provisioning_config.from_toml(DEFAULT_CONFIG_PATH)
	cfg.ensure_paths()
	with open(cfg.path_to_trusted_ca_certificate, encoding="utf-8") as fin:
		trusted_ca_certificate = fin.read()
	with open(cfg.path_to_client_instructions, encoding="utf-8") as fin:
		instructions = fin.read()
	# Substitute admin fields once. Local placeholders stay for the client.
	admin_fields = {":ADMIN_NAME:": cfg.admin_name, ":ADMIN_EMAIL:": cfg.admin_email}
	instructions = re.sub(r":ADMIN_(?:NAME|EMAIL):",
						  lambda match: admin_fields[match.group()], instructions)
	snapshot = build_provisioning_snapshot(
		cfg, profile_config.from_toml(cfg.path_to_profiles),
		host_config.from_toml(cfg.path_to_hosts), trusted_ca_certificate, instructions,
		generated_at=datetime.now().astimezone(),
	)
	spec = importlib.util.find_spec("sdv.org.cert.tools.provisioning_script_template")
	if spec is None or spec.origin is None:
		raise RuntimeError("Provisioning script template is unavailable")
	with open(spec.origin, encoding="utf-8") as fin:
		template = fin.read()
	# A single Python string literal containing JSON; inserted text is never
	# treated as another template. No sdv imports are needed by the result.
	template = template.replace("__PROVISIONING_JSON__", repr(snapshot.to_json()))
	print(template)
	# Output/CLI handling is still the prototype; P2 replaces this fixed path.
	with open("/tmp/provisioning_script.py", "w", encoding="utf-8") as fout:
		fout.write(template)


if __name__ == "__main__":
	main()
