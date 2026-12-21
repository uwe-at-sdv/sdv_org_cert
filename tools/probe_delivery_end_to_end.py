#!/usr/bin/env python3
"""Exercise signed Delivery submit, local signing and signed certificate pickup.

This diagnostic program is intended for service bring-up.  It talks to an
already running local signer, but creates its Delivery SQLite state in a
temporary directory and removes it afterwards.  It therefore does not replace
the future network-facing Delivery listener.
"""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Sequence

from sdv.org.signer.delivery.auth import (
	DEFAULT_ALLOWED_SIGNERS_PATH,
	SSHSIG_NAMESPACE,
	RequestAuthenticationError,
	SshSignatureVerifier,
)
from sdv.org.signer.delivery.common.messages import (
	RequestPickupSshCertificate,
	RequestSubmitSshCertificate,
	ResponseSubmitAccepted,
)
from sdv.org.signer.delivery.local_signer_client import LocalSignerClient, LocalSignerClientError
from sdv.org.signer.delivery.order_store import DeliveryOrderStore, RegistrationDisposition
from sdv.org.signer.delivery.service import DeliveryService


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
	parser = argparse.ArgumentParser(
		description="exercise signed SDV Delivery submit/sign/pickup against a local signer"
	)
	parser.add_argument(
		"--socket", type=Path, default=Path("/run/sdv-signer/signer.sock"),
		help="running signer SOCK_SEQPACKET path (default: %(default)s)",
	)
	parser.add_argument("--public-key", type=Path, required=True, help="SSH public key to certify")
	parser.add_argument("--signing-key", type=Path, required=True, help="private key authorized to sign requests")
	parser.add_argument(
		"--allowed-signers", type=Path, default=DEFAULT_ALLOWED_SIGNERS_PATH,
		help="trusted SSHSIG allowed-signers file (default: %(default)s)",
	)
	parser.add_argument("--ssh-keygen", type=Path, default=Path("/usr/bin/ssh-keygen"))
	parser.add_argument("--client-key-id", required=True, help="principal in the allowed-signers file")
	parser.add_argument("--account", default="uwe")
	parser.add_argument("--profile", default="interactive-login")
	parser.add_argument("--principal", default="uwe")
	parser.add_argument("--validity-sec", type=int, default=300)
	parser.add_argument("--max-request-drift-sec", type=int, default=30)
	return parser.parse_args(argv)


def _sign_request(
	ssh_keygen_path: Path,
	private_key_path: Path,
	canonical_bytes: bytes,
) -> str:
	"""Create one SSHSIG envelope over canonical Delivery request bytes."""
	with tempfile.TemporaryDirectory(prefix="sdv-delivery-probe-") as temporary_dir_name:
		request_path = Path(temporary_dir_name) / "request.json"
		request_path.write_bytes(canonical_bytes)
		result = subprocess.run(
			[
				str(ssh_keygen_path),
				"-Y", "sign",
				"-f", str(private_key_path),
				"-n", SSHSIG_NAMESPACE,
				str(request_path),
			],
			check=False,
		)
		if result.returncode != 0:
			raise RuntimeError("ssh-keygen could not create the request signature")
		try:
			return request_path.with_suffix(".json.sig").read_text(encoding="ascii")
		except OSError as exc:
			raise RuntimeError("ssh-keygen did not create an SSHSIG file") from exc


def make_submit_request(args: argparse.Namespace, *, timestamp: int) -> RequestSubmitSshCertificate:
	unsigned = RequestSubmitSshCertificate(
		request_id=secrets.token_urlsafe(24),
		client_key_id=args.client_key_id,
		timestamp=timestamp,
		account=args.account,
		profile=args.profile,
		public_key=args.public_key.read_text(encoding="utf-8").strip(),
		principal=args.principal,
		validity_sec=args.validity_sec,
		signature="pending",
	)
	return replace(
		unsigned,
		signature=_sign_request(args.ssh_keygen, args.signing_key, unsigned.canonical_unsigned_bytes()),
	)


def make_pickup_request(
	args: argparse.Namespace,
	*,
	order_id: str,
	timestamp: int,
) -> RequestPickupSshCertificate:
	unsigned = RequestPickupSshCertificate(
		request_id=secrets.token_urlsafe(24),
		client_key_id=args.client_key_id,
		timestamp=timestamp,
		order_id=order_id,
		signature="pending",
	)
	return replace(
		unsigned,
		signature=_sign_request(args.ssh_keygen, args.signing_key, unsigned.canonical_unsigned_bytes()),
	)


def main(argv: Sequence[str] | None = None) -> int:
	"""Run one signed submit → sign → pickup flow and print public responses."""
	args = _parse_args(argv)
	if not args.socket.is_absolute() or not args.public_key.is_absolute():
		print("probe_delivery_end_to_end: --socket and --public-key must be absolute paths", file=sys.stderr)
		return 2
	current_time = int(time.time())
	try:
		verifier = SshSignatureVerifier(args.ssh_keygen, args.allowed_signers)
		with tempfile.TemporaryDirectory(prefix="sdv-delivery-probe-state-") as state_dir_name:
			with DeliveryOrderStore(Path(state_dir_name) / "delivery.sqlite") as store:
				service = DeliveryService(
					store,
					LocalSignerClient(args.socket),
					order_retention_sec=3600,
					signature_verifier=verifier,
					max_request_drift_sec=args.max_request_drift_sec,
				)
# submit request
				submit = make_submit_request(args, timestamp=current_time)
				registered = service.submit_request(submit, now=current_time)
				if registered.disposition is RegistrationDisposition.CONFLICT:
					raise RuntimeError("unexpected retry-identity conflict for a fresh request")
				print(json.dumps(
					ResponseSubmitAccepted(submit.request_id, registered.order.order_id).to_json_object(),
					indent=2, sort_keys=True,
				))
				print(json.dumps(
					{
						"process_disposition": service.process_order(registered.order.order_id).disposition.value,
						"order_id": registered.order.order_id,
					},
					indent=2, sort_keys=True,
				))
# pickup request
				pickup = make_pickup_request(args, order_id=registered.order.order_id, timestamp=current_time)
				print(json.dumps(service.pickup_request(pickup, now=current_time).to_json_object(), indent=2, sort_keys=True))
	except (OSError, RuntimeError, RequestAuthenticationError, LocalSignerClientError, ValueError) as exc:
		print(f"probe_delivery_end_to_end: {exc}", file=sys.stderr)
		return 2
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
