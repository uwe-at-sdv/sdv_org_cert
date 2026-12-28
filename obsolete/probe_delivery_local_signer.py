#!/usr/bin/env python3
"""Exercise the Delivery-Service local-signer adapter during service bring-up."""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path
from typing import Sequence

from sdv.org.signer.delivery.local_signer_client import LocalSignerClient, LocalSignerClientError
from sdv.org.signer.delivery.order import AuthorizedCertificateOrder


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
	parser = argparse.ArgumentParser(description="Submit one test order through the Delivery adapter")
	parser.add_argument("--socket", type=Path, required=True, help="local signer SOCK_SEQPACKET path")
	parser.add_argument("--public-key", type=Path, required=True, help="SSH public key to certify")
	parser.add_argument("--account", default="uwe")
	parser.add_argument("--profile", default="interactive-login")
	parser.add_argument("--principal", default="uwe")
	parser.add_argument("--validity-sec", type=int, default=300)
	parser.add_argument(
		"--order-id",
		help="optional Delivery-issued order ID; reuse it to test idempotency",
	)
	return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
	"""Submit one already-authorized test order through ``LocalSignerClient``."""
	args = _parse_args(argv)
	try:
		order = AuthorizedCertificateOrder(
			account=args.account,
			profile=args.profile,
			public_key=args.public_key.read_text(encoding="utf-8").strip(),
			principal=args.principal,
			validity_sec=args.validity_sec,
		)
		response = LocalSignerClient(args.socket).submit(
			order,
			order_id=args.order_id or secrets.token_urlsafe(24),
		)
	except (OSError, LocalSignerClientError, ValueError) as exc:
		print(f"probe_delivery_local_signer: {exc}", file=sys.stderr)
		return 2
	print(json.dumps(response.to_json_object(), indent=2, sort_keys=True))
	return 0 if response.to_json_object()["status"] in {"ready", "processing"} else 1


if __name__ == "__main__":
	raise SystemExit(main())
