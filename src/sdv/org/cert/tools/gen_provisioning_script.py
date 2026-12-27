#!/usr/bin/env python3
"""Generate a standalone provisioning script from public server configuration."""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from datetime import datetime
from importlib.resources import files
from pathlib import Path

from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.server.config import DEFAULT_CONFIG_PATH, provisioning_config
from sdv.org.cert.server.profiles import profile_config
from sdv.org.cert.server.hosts import host_config
from sdv.org.cert.tools.provisioning_data import (
	build_provisioning_snapshot, provisioning_snapshot,
	)
from sdv.org.cert.common.util import (
	print_info,
	print_note,
	print_warn,
	print_error,
	csi_path
	)


def build_recommended_principals(policy: profile_config) -> dict[str, str]:
	return {
		name: entry.recommended_principal
		for name, entry in policy.accounts.items()
		if entry.recommended_principal is not None
	}


def read_resource(name: str) -> str:
	return files('sdv.org.cert.tools').joinpath('static', name).read_text(encoding='utf-8')


def expand_admin_instructions(instructions: str, admin_name: str, admin_email: str) -> str:
	"""Expand admin fields once; local placeholders belong to client installation."""
	values = {':ADMIN_NAME:': admin_name, ':ADMIN_EMAIL:': admin_email}
	return re.sub(r':ADMIN_(?:NAME|EMAIL):', lambda match: values[match.group()], instructions)


def load_snapshot(cfg: provisioning_config) -> provisioning_snapshot:
	cfg.ensure_paths()
	trusted_ca_certificate = Path(cfg.path_to_trusted_ca_certificate).read_text(encoding='utf-8')
	instructions = (Path(cfg.path_to_client_instructions).read_text(encoding='utf-8')
					if cfg.path_to_client_instructions is not None
					else read_resource('client_instructions'))

	print_info(f"parsing {csi_path(cfg.path_to_profiles)}")
	profiles = profile_config.from_toml(cfg.path_to_profiles)

	print_info(f"parsing {csi_path(cfg.path_to_hosts)}")
	hosts = host_config.from_toml(cfg.path_to_hosts)

	return build_provisioning_snapshot(
		cfg, profiles, hosts,
		trusted_ca_certificate,
		expand_admin_instructions(instructions, cfg.admin_name, cfg.admin_email),
		generated_at=datetime.now().astimezone(),
	)


def render_script(template: str, snapshot: provisioning_snapshot) -> str:
	"""Pure renderer: escape data, substitute once and compile without executing."""
	placeholder = '__PROVISIONING_JSON__'
	if template.count(placeholder) != 1:
		raise ValueError('Provisioning template must contain exactly one JSON placeholder')
	script = template.replace(placeholder, repr(snapshot.to_json()))
	compile(script, '<provisioning-script>', 'exec')
	return script


def write_script(path: Path, script: str, *, force: bool = False) -> None:
	"""Publish a complete file, with an atomic no-clobber operation by default.

	The temporary file lives in the destination directory (same filesystem).
	link() fails if any entry already occupies the destination, including a
	dangling symlink. With --force, replace() replaces the directory entry;
	it does not follow a destination symlink. Permissions stay private (0600).
	"""
	compile(script, str(path), 'exec')
	fd, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
	try:
		with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
			stream.write(script)
			stream.flush()
			os.fsync(stream.fileno())
		if force:
			os.replace(temporary, path)
		else:
			os.link(temporary, path)
	finally:
		Path(temporary).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('--config', default=DEFAULT_CONFIG_PATH, metavar='PATH',
						help='Server configuration (default: %(default)s)')
	parser.add_argument('--output', metavar='PATH',
						help='Output file; overrides configuration. Use - for stdout')
	parser.add_argument('--force', action='store_true', help='Replace an existing output file')
	args = parser.parse_args(argv)
	try:
		print_info(f"reading config from {csi_path(args.config)}")
		cfg = provisioning_config.from_toml(args.config)
		print_info(f"building config snapshot")
		snapshot = load_snapshot(cfg)
		print_info(f"rendering provisioning script from template")
		script = render_script(read_resource('provisioning_script.py.in'), snapshot)
		print_info(f"writing provisioning script to {csi_path(cfg.path_to_provisioning_script)}")
		output = args.output if args.output is not None else cfg.path_to_provisioning_script
		if output is None or output == '-':
			sys.stdout.write(script)
		else:
			if not output:
				raise ValueError('Output path must not be empty')
			path = Path(output).absolute()
			write_script(path, script, force=args.force)
			print_note(f'Provisioning script written to {csi_path(str(path))}')
	except (OSError, ValueError, SyntaxError, error_base) as exc:
		print_error(f'Provisioning failed: {str(exc.__class__.__name__)}, {exc}')
		return 1
	except Exception as exc:
		print_error(f'Provisioning failed: {str(exc.__class__.__name__)} {exc}')
		return 1
	return 0


if __name__ == '__main__':
	raise SystemExit(main())
