"""Command line entry point for requesting and installing an SSH certificate."""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import re

from sdv.org.cert.client.client import certificate_client
from sdv.org.cert.client.config import DEFAULT_CONFIG_PATH, config
from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.common.util import (
	print_info,
	print_note,
	print_warn,
	print_error,
	csi_path,
	csi_value,
	)


def build_parser() -> argparse.ArgumentParser:
	parser = argparse.ArgumentParser(
		description='Request and install an SSH user certificate from the configured SDV certificate service.'
	)
	selection = parser.add_mutually_exclusive_group()
	selection.add_argument('--signer', metavar='NAME',
		help='select the unique generated configuration for this signer alias or hostname')
	selection.add_argument('--config', default=DEFAULT_CONFIG_PATH,
		help=f'client configuration file (default: {DEFAULT_CONFIG_PATH})')
	parser.add_argument('--principal', help='principal to certify (default: configured default_principal)')
	parser.add_argument('--validity-sec', type=int,
		help='requested certificate lifetime in seconds (default: configured per-principal value)')
	return parser


def config_for_signer(name: str) -> Path:
	directory = Path(DEFAULT_CONFIG_PATH).expanduser().parent
	pattern = re.compile(r'config_signed_by_' + re.escape(name) + r'_[0-9a-f]{16}\.toml')
	try:
		matches = sorted(path for path in directory.iterdir() if pattern.fullmatch(path.name))
	except FileNotFoundError:
		matches = []
	if not matches:
		raise ValueError(f'No generated configuration for signer {name!r} in {directory}')
	if len(matches) > 1:
		options = ', '.join(path.name for path in matches)
		raise ValueError(f'Ambiguous signer {name!r} in {directory}: {options}. Select one with --config.')
	return matches[0]


def main(argv: list[str] | None = None) -> int:
	args = build_parser().parse_args(argv)
	try:
		path_to_config = str(config_for_signer(args.signer)) if args.signer is not None else args.config
		cfg = config.from_toml(path_to_config)
		principal = cfg.default_principal if args.principal is None else args.principal
		client = certificate_client(cfg)
		path = asyncio.run(client.fetch_certificate(principal, validity_sec=args.validity_sec))
	except (TimeoutError, ) as exc:
		print_error(f'Certificate retrieval failed: {str(exc.__class__.__name__)}')
		return 1
	except (error_base, OSError, ValueError) as exc:
		print_error(f'Certificate retrieval failed: {str(exc.__class__.__name__)},\n{exc}')
		return 1
	print_info(f'Installed certificate for principal {csi_value(principal)}: {csi_path(str(path))}')
	return 0


if __name__ == '__main__':
	raise SystemExit(main())
