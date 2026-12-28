#!/usr/bin/env python3
"""Send one explicitly local diagnostic order to an SDV signer socket.

This is not a Delivery-Service implementation.  It exists only to exercise
the signer-local protocol during service bring-up on the same host.
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import sys
from pathlib import Path
from typing import Sequence

from sdv.org.signer.local_protocol import LocalRequestGenCertificate


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
	parser = argparse.ArgumentParser(description="Send one local SDV signer test order")
	parser.add_argument("--socket", type=Path, required=True, help="signer SOCK_SEQPACKET path")
	parser.add_argument("--public-key", type=Path, required=True, help="SSH public key to certify")
	parser.add_argument("--account", default="uwe")
	parser.add_argument("--profile", default="interactive-login")
	parser.add_argument("--principal", default="uwe")
	parser.add_argument("--validity-sec", type=int, default=300)
	parser.add_argument(
		"--order-id",
		help="optional order ID; reuse it with identical arguments to test idempotency",
	)
	return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
	"""Send one local request and print the signer JSON response."""
	args = _parse_args(argv)
	try:
		public_key = args.public_key.read_text(encoding="utf-8").strip()
		request = LocalRequestGenCertificate(
			order_id=args.order_id or secrets.token_urlsafe(24),
			account=args.account,
			profile=args.profile,
			public_key=public_key,
			principal=args.principal,
			validity_sec=args.validity_sec,
		)
		packet = json.dumps(
			request.to_json_object(), sort_keys=True, separators=(",", ":")
		).encode("utf-8")
		with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
			connection.connect(str(args.socket))
			connection.sendall(packet)
			response_data = connection.recv(65536)
		response = json.loads(response_data.decode("utf-8"))
		if not isinstance(response, dict):
			raise ValueError("signer response is not a JSON object")
	except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
		print(f"probe_signer_local: {exc}", file=sys.stderr)
		return 2
	print(json.dumps(response, indent=2, sort_keys=True))
	return 0 if response.get("status") in {"ready", "processing"} else 1


if __name__ == "__main__":
	raise SystemExit(main())
