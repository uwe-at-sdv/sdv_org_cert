#!/usr/bin/env python3

from __future__ import annotations

import sys, asyncio, ssl, json, subprocess, dataclasses, time
import argparse
import sqlite3
from pathlib import Path

from sdv.org.cert.common.protocol import (
	DEFAULT_NETWORK_TIMEOUT_SEC, DEFAULT_SIGNING_TIMEOUT_SEC,
	binary_header,
	MAX_SIGNATURE_LENGTH,
	MAX_REQUEST_FRAME_LENGTH,
	request_gen_certificate,
	response_certificate,
	schema_request_gen_certificate_by_major_version,
	status
	)
from sdv.org.cert.common.exceptions import (
	error_timestamp_out_of_bounds,
	error_nonce_already_used,
	error_invalid_signature,
	error_bad_magic_string,
	error_version_not_supported,
	)
from sdv.org.cert.server.sign import (
	sign,
	verify_data,
	)
from sdv.org.cert.server.nonce import (
	nonce_cache,
	)
from sdv.org.cert.server.config import (
	DEFAULT_CONFIG_PATH,
	load_config,
	get_config
	)
from sdv.org.cert.server.profiles import (
	load_profile_config,
	get_profile_config
	)
from typing import (
	cast,
	)

the_nonce_cache: nonce_cache | None = None
def build_nonce_cache() -> None:
	global the_nonce_cache
	the_nonce_cache = nonce_cache(get_config().path_to_nonce_cache, max_clock_skew_sec=get_config().max_clock_skew_sec,
		request_delay_sec=DEFAULT_SIGNING_TIMEOUT_SEC + DEFAULT_NETWORK_TIMEOUT_SEC)
def get_nonce_cache() -> nonce_cache:
	assert the_nonce_cache is not None
	return the_nonce_cache

def make_server_context() -> ssl.SSLContext:
	context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
	context.minimum_version = ssl.TLSVersion.TLSv1_2
	context.load_cert_chain(
		get_config().path_to_server_certificate_chain,
		get_config().path_to_server_private_key
		)
	return context

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
	peer = writer.get_extra_info("peername")
	ssl_object = writer.get_extra_info("ssl_object")
	cipher = ssl_object.cipher() if ssl_object is not None else None
	print(f"server: TLS client connected from {peer}; cipher={cipher}")

	rsp: response_certificate | None = None
	try:
# Receive header
		hdr_bytes = await reader.readexactly(binary_header.SIZE)
		hdr = binary_header.from_bytes(hdr_bytes)
# i. Check magic string
		if hdr.magic != "REQ_CERT":
			raise error_bad_magic_string(("REQ_CERT",), hdr.magic)
# ii. Check version
		major, minor, patch = hdr.get_version_triple()
		if str(major) not in schema_request_gen_certificate_by_major_version:
			raise error_version_not_supported(major, minor, patch)
# Validate ALL lengths before reading either payload or signature.
		if not 1 <= hdr.length <= get_config().max_length_of_request:
			raise ValueError("Request payload length is outside the permitted range")
		if not 1 <= hdr.sig_length <= MAX_SIGNATURE_LENGTH:
			raise ValueError("Request signature length is outside the permitted range")
		if binary_header.SIZE + hdr.length + hdr.sig_length > MAX_REQUEST_FRAME_LENGTH:
			raise ValueError("Request frame exceeds the total byte budget")
		req_bytes = await reader.readexactly(hdr.length)
		req = request_gen_certificate.from_bytes(req_bytes, hdr.version)
		req.validate()
		sig_bytes = await reader.readexactly(hdr.sig_length)
# iii. Check timestamp
		cache = get_nonce_cache()
		if not cache.is_timestamp_valid(hdr.timestamp):
			raise error_timestamp_out_of_bounds(cache.max_clock_skew_sec, time.time(), cache.max_request_age_sec)

# iv. Verify signature for header with sig_length 0.
		hdr = dataclasses.replace(hdr, sig_length=0)
		ok = False
		try:
			ok = await asyncio.to_thread(verify_data,hdr.to_bytes() + req_bytes, sig_bytes, req.account, get_config().namespace)
		except subprocess.CalledProcessError as e:
			msg = e.stderr.decode()
			raise error_invalid_signature("sdv.org.cert.server.sign.verify_data:", msg if msg else "undisclosed (1)")
		except Exception as e:
			raise error_invalid_signature("sdv.org.cert.server.sign.verify_data:", str(e.__class__), str(e))
		if not ok:
			raise error_invalid_signature("Invalid signature")

# v. Nonce check and update - AFTER verification!
		if not await asyncio.to_thread(get_nonce_cache().check_and_store, hdr.nonce, hdr.timestamp):
      			raise error_nonce_already_used()

# Authorize request and generate certificate
		cert = await asyncio.to_thread(sign,req)
# Build response
		rsp = response_certificate(
			certificate=cert,
			status=status.OK,
			details=""
			)
# Build header
		hdr = binary_header.create("RSP_CERT",0x01000000,len(rsp.to_bytes()),0)
	except Exception as e:
# Build response
		rsp = response_certificate(
			certificate="",
			status=status.ERROR,
# We need to know the exception class name for debugging.
			details=(f"server.main.handle_client: {str(e.__class__.__name__)}, {str(e)}" if get_config().debug else "undisclosed")
			)
# Build header
		hdr = binary_header.create("RSP_CERT",0x01000000,len(rsp.to_bytes()),0)
	finally:
		try:
# Client might have closed the connection.
			if rsp is not None and not writer.is_closing():
# Send header
				writer.write(hdr.to_bytes())
# Send response
				writer.write(rsp.to_bytes())
				await writer.drain()
		except Exception as e:
# We cannot send any response so just log.
			print(str(e))
		finally:
			writer.close()
			try:
				await asyncio.wait_for(writer.wait_closed(), timeout=5)
			except (OSError, TimeoutError):
				pass
			print("server: connection closed")

async def main_async() -> None:
# Server
	server = await asyncio.start_server(
		handle_client,
		host=get_config().host,
		port=get_config().port,
		ssl=make_server_context(),
		)
	async with server:
		print(f"server: ready; listening with TLS on {get_config().host}:{get_config().port}", flush=True)
		await server.serve_forever()

# Check config and run mainloop.
def main(argv: list[str] | None = None) -> int:
	global the_nonce_cache
	parser = argparse.ArgumentParser(description="Run the SDV SSH certificate TLS server")
	parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="server TOML configuration (default: %(default)s)")
	parser.add_argument("--check-config", action="store_true", help="check configuration, files, profiles and TLS credentials without listening")
	args = parser.parse_args(argv)
	try:
		print(f"server: configuration {args.config}", flush=True)
# Config
		load_config(args.config)
		get_config().ensure_paths()
# Profiles
		load_profile_config(get_config().path_to_profiles)
# Nonce cache
		build_nonce_cache()
		print(f"server: nonce database {get_config().path_to_nonce_cache}", flush=True)
		if args.check_config:
			make_server_context()
			print("server: configuration is valid", flush=True)
			return 0
		asyncio.run(main_async())
	except KeyboardInterrupt:
		# systemd uses SIGINT so asyncio.Runner cancels and cleans up its tasks.
		print("server: stopped", flush=True)
	except (OSError, ValueError, KeyError, TypeError, RuntimeError, sqlite3.Error) as exc:
		print(f"server: failed: {exc}", file=sys.stderr, flush=True)
		return 2
	finally:
		# asyncio.run() has waited for executor threads before we close SQLite.
		if the_nonce_cache is not None:
			the_nonce_cache.close()
			the_nonce_cache = None
	return 0

if __name__ == "__main__":
	raise SystemExit(main())
