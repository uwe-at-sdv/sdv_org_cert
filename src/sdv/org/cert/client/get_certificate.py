"""Command line entry point for requesting and installing an SSH certificate."""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import sys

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
	parser.add_argument('--config', default=DEFAULT_CONFIG_PATH,
		help=f'client configuration file (default: {DEFAULT_CONFIG_PATH})')
	parser.add_argument('--principal', help='principal to certify (default: configured default_principal)')
	parser.add_argument('--validity-sec', type=int,
		help='requested certificate lifetime in seconds (default: configured per-principal value)')
	return parser


def main(argv: list[str] | None = None) -> int:
	args = build_parser().parse_args(argv)
	try:
		cfg = config.from_toml(args.config)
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
