#!/usr/bin/env python3

from __future__ import annotations

import sys, asyncio, ssl, json, subprocess, dataclasses
from pathlib import Path

from ..common.protocol import (
	binary_header,
	request_gen_certificate,
	response_certificate
	)
from ..common.exceptions import (
	error_timestamp_out_of_bounds,
	error_nonce_already_used,
	error_request_too_long,
	error_signature_too_long,
	error_invalid_signature,
	error_bad_magic_string,
	)
from ..server.sign import (
	sign,
	verify_data,
	)
from ..server.nonce import (
	nonce_cache,
	)
from ..server.config import (
	load_config,
	get_config
	)

the_nonce_cache = nonce_cache(max_clock_skew_sec=30)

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

	try:
# Receive header
		hdr_bytes = await reader.readexactly(binary_header.SIZE)
		hdr = binary_header.from_bytes(hdr_bytes)
# Receive request
		if hdr.length > get_config().max_length_of_request:
			raise error_request_too_long()
		req_bytes = await reader.readexactly(hdr.length)
		req = request_gen_certificate.from_bytes(req_bytes)
# Receive signature
		if hdr.sig_length > get_config().max_length_of_request:
			raise error_signature_too_long()
		sig_bytes = await reader.readexactly(hdr.sig_length)
# i. Check magic string
		if hdr.magic != "REQ_CERT":
			raise error_bad_magic_string()
# ii. Check timestamp
		if not the_nonce_cache.is_timestamp_valid(hdr.timestamp):
			raise error_timestamp_out_of_bounds()

# iii. Verify signature for header with sig_length 0.
		hdr = dataclasses.replace(hdr, sig_length=0)
		ok = False
		try:
			print(hdr)
			ok = await asyncio.to_thread(verify_data,hdr.to_bytes() + req_bytes, sig_bytes, req.account, get_config().namespace)
		except subprocess.CalledProcessError as e:
			print("sdv.org.cert.server.sign.verify_data: ", e.stderr.decode())
		except Exception as e:
			print("sdv.org.cert.server.sign.verify_data: ", e.__class__, str(e))
		if not ok:
			raise error_invalid_signature()
		print(f"Signature ok? {ok}")

# iv. Nonce check and update - AFTER verification!
		if not the_nonce_cache.check_and_store(hdr.nonce, hdr.timestamp):
      			raise error_nonce_already_used()

# Genereate certificate
		cert = sign(req)

# Build response
		rsp = response_certificate(
			certificate=cert
			)
# Build header
		hdr = binary_header.create("RSP_CERT",0x00000000,len(rsp.to_bytes()),0)

# Send header
		writer.write(hdr.to_bytes())
# Send response
		writer.write(rsp.to_bytes())

		await writer.drain()
	except Exception as e:
		print(e)
	finally:
		writer.close()
		await writer.wait_closed()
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
		await server.serve_forever()

# Check config and run mainloop.
def main() -> None:
	load_config()
	get_config().ensure_paths()
	asyncio.run(main_async())

if __name__ == "__main__":
	main()
