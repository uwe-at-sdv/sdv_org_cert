"""Foreground composition and entrypoint for the local SDV signer service."""

from __future__ import annotations

import argparse
import grp
import logging
import pwd
import signal
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Sequence

from sdv.org.signer.signing.artifact_spool import ArtifactSpool
from sdv.org.signer.signing.config import (
	DEFAULT_SIGNER_CONFIG_PATH,
	SignerConfig,
	SignerConfigurationError,
	load_signer_config,
)
from sdv.org.signer.signing.local_service import LocalSignerService
from sdv.org.signer.signing.order_store import SignerOrderStore
from sdv.org.signer.signing.policy import load_entitlement_policy
from sdv.org.signer.signing.ssh_keygen_backend import SshKeygenBackend
from sdv.org.signer.trusted_file import TrustedFileError, validate_trusted_private_file
from sdv.org.signer.signing.unix_transport import UnixSignerServer, authorize_peer_uids


logger = logging.getLogger(__name__)


class SignerStartupError(RuntimeError):
	"""The configured signer service cannot be safely composed or started."""


@dataclass
class SignerRuntime:
	"""Owned runtime components whose shutdown order removes the Unix socket first."""

	server: UnixSignerServer
	service: LocalSignerService

	def close(self) -> None:
		"""Stop accepting requests before closing persistent signer state."""
		try:
			self.server.close()
		finally:
			self.service.close()


def _resolve_peer_uids(user_names: frozenset[str]) -> frozenset[int]:
	"""Resolve configured Unix-account names before accepting local requests."""
	try:
		return frozenset(pwd.getpwnam(user_name).pw_uid for user_name in user_names)
	except KeyError as exc:
		raise SignerStartupError(f"configured peer user {exc.args[0]!r} does not exist") from exc


def _resolve_socket_gid(group_name: str) -> int:
	"""Resolve the group which may open the Unix-socket filesystem entry."""
	try:
		return grp.getgrnam(group_name).gr_gid
	except KeyError as exc:
		raise SignerStartupError(f"configured socket group {group_name!r} does not exist") from exc


def build_runtime(config: SignerConfig) -> SignerRuntime:
	"""Compose the fixed signer backend, state and authenticated local transport."""
	spool_dir = config.state_dir / "artifacts"
	database_path = config.state_dir / "orders.sqlite3"
	work_dir = config.state_dir / "work"
	logger.info("Policy file: %s", config.policy_path)
	logger.info("State directory: %s", config.state_dir)
	logger.info("Order database: %s", database_path)
	logger.info("Artifact spool directory: %s", spool_dir)
	logger.info("Signing work directory: %s", work_dir)
	logger.info("CA key file: %s", config.backend.ca_key_path)
	logger.info("ssh-keygen executable: %s", config.backend.ssh_keygen_path)
	logger.info("Unix socket: %s (group: %s)", config.socket_path, config.socket_group)
	logger.info("Allowed peer users: %s", ", ".join(sorted(config.allowed_peer_users)))
	try:
		validate_trusted_private_file(config.backend.ca_key_path)
	except TrustedFileError as exc:
		raise SignerStartupError(f"configured CA key is unsafe: {exc}") from exc
	policy = load_entitlement_policy(config.policy_path)
	spool = ArtifactSpool(spool_dir)
	order_store = SignerOrderStore(database_path)
	try:
		backend = SshKeygenBackend(
			config.backend.ssh_keygen_path,
			config.backend.ca_key_path,
			work_dir,
			spool,
		)
		service = LocalSignerService(
			policy,
			order_store,
			backend,
			order_retention_sec=config.order_retention_sec,
			artifact_reader=spool.read,
		)
		server = UnixSignerServer(
			config.socket_path,
			service,
			authorize_peer_uids(_resolve_peer_uids(config.allowed_peer_users)),
			max_packet_bytes=config.max_packet_bytes,
			socket_gid=_resolve_socket_gid(config.socket_group),
		)
	except BaseException:
		order_store.close()
		raise
	return SignerRuntime(server=server, service=service)


def run_foreground(config: SignerConfig) -> None:
	"""Finish the current order and close resources on SIGTERM or SIGINT."""
	stop_signal: int | None = None

	def request_stop(signum: int, frame: FrameType | None) -> None:
		# Signal handlers only set state: no logging, database I/O or exceptions
		# which could interrupt signing or a transaction.
		nonlocal stop_signal
		if stop_signal is None:
			stop_signal = signum

	previous_handlers = {}
	runtime: SignerRuntime | None = None
	started = False
	try:
		for signum in (signal.SIGTERM, signal.SIGINT):
			previous_handlers[signum] = signal.signal(signum, request_stop)
		runtime = build_runtime(config)
		if stop_signal is None:
			runtime.server.start()
			started = True
			logger.info("Signer ready; listening on %s", config.socket_path)
		while stop_signal is None:
			runtime.server.serve_one(lambda: stop_signal is not None)
	finally:
		try:
			if stop_signal is not None:
				logger.info("Signer shutdown requested by %s", signal.Signals(stop_signal).name)
			if runtime is not None:
				runtime.close()
			if started:
				logger.info("Signer stopped")
		finally:
			for signum, handler in previous_handlers.items():
				signal.signal(signum, handler)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
	parser = argparse.ArgumentParser(description="Run the local SDV SSH-certificate signer")
	parser.add_argument(
		"--config",
		type=Path,
		default=DEFAULT_SIGNER_CONFIG_PATH,
		help="trusted root-owned signer JSON configuration",
	)
	parser.add_argument(
		"--log-level",
		choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
		default="INFO",
		help="logging verbosity on stderr (default: INFO)",
	)
	parser.add_argument(
		"--check-config",
		action="store_true",
		help="validate the configuration and exit without accessing state or the CA key",
	)
	return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
	"""Run the service CLI and return a conventional process exit status."""
	args = _parse_args(argv)
	logging.basicConfig(
		level=args.log_level,
		format="%(asctime)s %(levelname)s %(name)s: %(message)s",
	)
	try:
		logger.info("Configuration file: %s", args.config.absolute())
		config = load_signer_config(args.config)
		if args.check_config:
			print(f"signer configuration is valid: {args.config}")
			return 0
		run_foreground(config)
		return 0
	except (OSError, SignerConfigurationError, SignerStartupError, ValueError) as exc:
		logger.error("Signer failed: %s", exc)
		return 2


if __name__ == "__main__":
	raise SystemExit(main())
