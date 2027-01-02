"""Certificate request API using only explicit client configuration."""
from __future__ import annotations

from sdv.sec.util.signed_frame import BinaryHeader, HEADER_SIZE, build_frame, signing_bytes
from sdv.org.cert.common.file_access import open_input

import asyncio
import dataclasses
import errno
import os
import math
from pathlib import Path
import ssl
import subprocess
import tempfile

from sdv.sec.util.sshsig import ExecutionPolicy, SshSigError, sign_data_async
from jsonschema import Draft202012Validator, ValidationError

from sdv.org.cert.client.config import config
from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.common.protocol import (
	DEFAULT_NETWORK_TIMEOUT_SEC, DEFAULT_SIGNING_TIMEOUT_SEC,
	MAX_REQUEST_FRAME_LENGTH, MAX_SIGNATURE_LENGTH,
	create_header, decode_json, request_gen_certificate, response_certificate,
	schema_response_certificate_by_major_version,
	)
from sdv.org.cert.common.validation import validate_int
from sdv.org.cert.common.util import (
	print_info,
	print_note,
	print_warn,
	print_error,
	csi_path,
	csi_value,
	)

PROTOCOL_VERSION = 0x01000000
# Client-side transport budget, independent of server configuration.
MAX_RESPONSE_LENGTH = 65536


class error_client(error_base):
	pass


def _has_foreground_terminal() -> bool:
	# stdin can be redirected while OpenSSH can still prompt on /dev/tty.
	try:
		with open('/dev/tty', 'rb', buffering=0) as tty:
			return os.tcgetpgrp(tty.fileno()) == os.getpgrp()
	except OSError as exc:
		if exc.errno in (errno.ENXIO, errno.ENODEV, errno.ENOENT, errno.ENOTTY):
			return False
		raise


class certificate_client:
	def __init__(self, cfg: config, *, ssh_keygen: str = 'ssh-keygen',
				 timeout_sec: float = DEFAULT_NETWORK_TIMEOUT_SEC,
				 signing_timeout_sec: float = DEFAULT_SIGNING_TIMEOUT_SEC) -> None:
		if any(not math.isfinite(value) or value <= 0 for value in (timeout_sec, signing_timeout_sec)):
			raise ValueError('Client timeouts must be finite and positive')
		# Revalidate and detach mutable mappings from the caller's object.
		self.config = config.from_dict(cfg._to_dict())
		self.ssh_keygen = ssh_keygen
		self.timeout_sec = timeout_sec
		self.signing_timeout_sec = signing_timeout_sec

	def make_client_context(self) -> ssl.SSLContext:
		with open_input(self.config.path_to_root_certificate) as stream:
			context = ssl.create_default_context(cadata=stream.read().decode('ascii'))
		context.minimum_version = ssl.TLSVersion.TLSv1_2
		context.check_hostname = True
		context.verify_mode = ssl.CERT_REQUIRED
		return context

	def make_request(self, principal: str | None = None, *, validity_sec: int | None = None) -> request_gen_certificate:
		selected = self.config.default_principal if principal is None else principal
		entry = self.config.principals.get(selected)
		if entry is None:
			raise error_client(f'Principal {selected!r} is not configured')
		seconds = entry.default_validity_sec if validity_sec is None else validate_int(validity_sec)
		if not 10 <= seconds <= entry.max_validity_sec:
			raise error_client(f'Validity must be between 10 and {entry.max_validity_sec} seconds')
		with open_input(entry.path_to_public_key) as stream:
			public_key = stream.read().decode('utf-8')
		request = request_gen_certificate(
			account=self.config.account, profile=entry.profile,
			public_key=public_key,
			principal=selected, validity_sec=seconds,
		)
		request.validate()
		return request

	async def sign_request(self, data: bytes) -> bytes:
		terminal = _has_foreground_terminal()
		policy = ExecutionPolicy(self.ssh_keygen, timeout_sec=self.signing_timeout_sec,
			allow_interaction=terminal, terminal_only=terminal)
		print_info(f"Signing request with key {csi_path(self.config.path_to_sign_key)}")
		try:
			signature: bytes = await sign_data_async(data, self.config.path_to_sign_key,
				self.config.namespace, execution_policy=policy)
			return signature
		except SshSigError as exc:
			raise error_client(f'Request signing failed: {exc}') from exc

	async def _packet(self, request: request_gen_certificate) -> bytes:
		payload = request.to_bytes()
		if HEADER_SIZE + len(payload) + 1 > MAX_REQUEST_FRAME_LENGTH:
			raise error_client('Request payload exceeds the transport budget')
		header = create_header('REQ_CERT', PROTOCOL_VERSION, len(payload), 0)
		# Server verification signs the same header with signature_length set to zero.
		signature = await self.sign_request(signing_bytes(header, payload))
		if not 1 <= len(signature) <= MAX_SIGNATURE_LENGTH:
			raise error_client('Request signature length is outside the permitted range')
		packet: bytes = build_frame(dataclasses.replace(header, signature_length=len(signature)), payload, signature)
		if len(packet) > MAX_REQUEST_FRAME_LENGTH:
			raise error_client('Request frame exceeds the transport budget')
		return packet

	async def request_certificate(self, principal: str | None = None, *,
								  validity_sec: int | None = None) -> response_certificate:
		"""Request a certificate; validate the wire response, but do not save it.

		Local principal/validity checks aid selection; the server authorizes anew.
		"""
		request = self.make_request(principal, validity_sec=validity_sec)
		context = self.make_client_context()
		packet = await self._packet(request)
		writer: asyncio.StreamWriter | None = None
		try:
			async with asyncio.timeout(self.timeout_sec):
				host=self.config.cert_service_hostname
				port=self.config.cert_service_port
				print_note(f"Connecting {host}:{port}...")
				reader, writer = await asyncio.open_connection(
					host=host,port=port,
					ssl=context, server_hostname=self.config.tls_server_name,
				)
				writer.write(packet)
				await writer.drain()
				header = BinaryHeader.from_bytes(await reader.readexactly(HEADER_SIZE))
				if header.magic != 'RSP_CERT' or header.signature_length != 0:
					raise error_client('Invalid certificate response header')
				schema = schema_response_certificate_by_major_version.get(str(header.version_triple()[0]))
				if schema is None:
					raise error_client('Unsupported certificate response version')
				if not 1 <= header.payload_length <= MAX_RESPONSE_LENGTH:
					raise error_client('Certificate response length is outside the permitted range')
				payload = decode_json(await reader.readexactly(header.payload_length))
				try:
					Draft202012Validator(schema).validate(payload)
				except ValidationError as exc:
					raise error_client(f'Invalid certificate response payload: {exc.message}') from exc
				response = response_certificate.from_json_object(payload)
				if response.status == 'ERROR':
					raise error_client(f'Certificate request rejected: {response.details}')
				return response
		finally:
			if writer is not None:
				writer.close()
				try:
					await asyncio.wait_for(writer.wait_closed(), timeout=5)
				except (OSError, TimeoutError):
					pass

	def validate_certificate(self, certificate: str, principal: str) -> None:
		"""Check that OpenSSH accepts the certificate for this key and principal."""
		entry = self.config.principals.get(principal)
		if entry is None:
			raise error_client(f'Principal {principal!r} is not configured')
		cert_bytes = certificate.encode('utf-8')
		if not cert_bytes.endswith(b'\n'):
			cert_bytes += b'\n'
		if not cert_bytes.strip() or b'\n' in cert_bytes.strip(b'\n'):
			raise error_client('Server returned an invalid SSH certificate text file')
		try:
			with tempfile.TemporaryDirectory(prefix='sdv-org-cert-') as temp_dir:
				candidate = Path(temp_dir) / 'candidate-cert.pub'
				candidate.write_bytes(cert_bytes)
				env = {**os.environ, 'LC_ALL': 'C'}
				cert_info = subprocess.run(
					[self.ssh_keygen, '-l', '-f', str(candidate)],
					check=True, capture_output=True, text=True, timeout=10, env=env,
				).stdout
				key_info = subprocess.run(
					[self.ssh_keygen, '-l', '-f', entry.path_to_public_key],
					check=True, capture_output=True, text=True, timeout=10, env=env,
				).stdout
				details = subprocess.run(
					[self.ssh_keygen, '-L', '-f', str(candidate)],
					check=True, capture_output=True, text=True, timeout=10, env=env,
				).stdout
		except (OSError, subprocess.SubprocessError) as exc:
			raise error_client(f'Could not inspect the returned SSH certificate: {exc}') from exc

		cert_fields = cert_info.split()
		key_fields = key_info.split()
		if len(cert_fields) < 3 or len(key_fields) < 3 or cert_fields[1] != key_fields[1]:
			raise error_client('Returned certificate does not match the configured public key')
		if 'user certificate' not in details:
			raise error_client('Server returned an SSH certificate that is not a user certificate')
		lines = details.splitlines()
		try:
			start = next(index for index, line in enumerate(lines) if line.strip() == 'Principals:') + 1
			end = next(index for index in range(start, len(lines))
					   if lines[index].strip().startswith(('Critical Options:', 'Extensions:')))
		except StopIteration as exc:
			raise error_client('Returned SSH certificate has no readable principal list') from exc
		principals = [line.strip() for line in lines[start:end] if line.strip()]
		if principals != [principal]:
			raise error_client('Returned certificate principal does not match the requested principal')

	def install_certificate(self, certificate: str, principal: str) -> Path:
		"""Validate and atomically install one certificate without partial writes."""
		entry = self.config.principals.get(principal)
		if entry is None:
			raise error_client(f'Principal {principal!r} is not configured')
		self.validate_certificate(certificate, principal)
		destination = Path(entry.path_to_certificate)
		parent = destination.parent
		try:
			parent.lstat()
		except OSError as exc:
			raise error_client(f'Certificate directory is unavailable: {parent}: {exc}') from exc
		if not parent.is_dir() or parent.is_symlink():
			raise error_client(f'Certificate parent must be a real directory: {parent}')
		try:
			old_info = destination.lstat()
		except FileNotFoundError:
			old_info = None
		except OSError as exc:
			raise error_client(f'Could not inspect existing certificate {destination}: {exc}') from exc
		if old_info is not None and (not destination.is_file() or destination.is_symlink() or old_info.st_nlink != 1):
			raise error_client(f'Existing certificate is not a private regular file: {destination}')

		content = certificate.rstrip('\n').encode('utf-8') + b'\n'
		fd, temporary_name = tempfile.mkstemp(prefix=f'.{destination.name}.', suffix='.tmp', dir=parent)
		temporary = Path(temporary_name)
		try:
			with os.fdopen(fd, 'wb') as stream:
				os.fchmod(stream.fileno(), 0o600)
				stream.write(content)
				stream.flush()
				os.fsync(stream.fileno())
			if old_info is None:
				# link() fails if another process created the destination after preflight.
				os.link(temporary, destination)
			else:
				current = destination.lstat()
				if (current.st_dev, current.st_ino) != (old_info.st_dev, old_info.st_ino):
					raise error_client(f'Certificate changed during installation: {destination}')
				os.replace(temporary, destination)
			directory_fd = os.open(parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
			try:
				os.fsync(directory_fd)
			finally:
				os.close(directory_fd)
		except OSError as exc:
			raise error_client(f'Could not install certificate at {destination}: {exc}') from exc
		finally:
			temporary.unlink(missing_ok=True)
		return destination

	async def fetch_certificate(self, principal: str | None = None, *,
								validity_sec: int | None = None) -> Path:
		"""Request, verify and atomically install the selected principal certificate."""
		selected = self.config.default_principal if principal is None else principal
		response = await self.request_certificate(selected, validity_sec=validity_sec)
		return self.install_certificate(response.certificate, selected)
