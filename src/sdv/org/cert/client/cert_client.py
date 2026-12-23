#!/usr/bin/env python3

from __future__ import annotations

import os, sys, asyncio, ssl, json, subprocess, dataclasses
from pathlib import Path

from sdv.org.cert.common.protocol import (
	binary_header,
	request_gen_certificate,
	response_certificate,
	build_sdv_cert_id,
	bytes_to_hex,
	)
from sdv.org.cert.server.sign import (
	sign_data,
	)
from sdv.org.cert.server.config import (
	load_config,
	get_config,
	)
from sdv.org.cert.client.config import (
	load_client_config,
	get_client_config,
	)


USER = "uwe"
TARGET_HOST = "localhost"
PUBLIC_KEY_NAME = "id_ed25519"
PRINCIPAL = "admin"
VALID_SEC = 600

def make_client_context() -> ssl.SSLContext:
	"""Build a client context that verifies the Spiel Root CA and hostname."""
	context = ssl.create_default_context(cafile=get_client_config().path_to_root_certificate)
	context.minimum_version = ssl.TLSVersion.TLSv1_2
	context.check_hostname = True
	context.verify_mode = ssl.CERT_REQUIRED
	return context

# Client
async def main_async() -> None:
	reader, writer = await asyncio.open_connection(
		host="localhost",port=get_config().port,ssl=make_client_context(),
#		host="4mv89345cvs.dyndns.org",port=get_config().port,ssl=make_client_context(),

		# The TCP destination is 127.0.0.1, but hostname validation must
		# check the DNS SAN `localhost`, not the IP-address SAN.
		server_hostname="localhost",
		)

	ssl_object = writer.get_extra_info("ssl_object")
	print(f"client: connected; cipher={ssl_object.cipher()}")

# Build cert-request
	with open((Path(get_client_config().dir_public_keys) / (PUBLIC_KEY_NAME + ".pub")).expanduser(),"r") as fin:
		public_key_str = fin.read()
	
# Build request
	req = request_gen_certificate(
		USER,
		TARGET_HOST,
		"full",
		public_key_str,
		PRINCIPAL,
		VALID_SEC
		)
	req_bytes = req.to_bytes()
# Build header with sig_length 0.
	hdr = binary_header.create("REQ_CERT",0x00000000,len(req_bytes),0)
# Build signature and update header.
	with open("/tmp/data","wb") as fout:
		fout.write(req_bytes)
	try:
		sig_bytes = sign_data(hdr.to_bytes() + req_bytes, str(Path(get_client_config().path_to_sign_key).expanduser()), get_config().namespace)
	except subprocess.CalledProcessError as e:
		print(e.stderr.decode())
	hdr = dataclasses.replace(hdr, sig_length=len(sig_bytes))
	hdr_bytes = hdr.to_bytes()

# Send header, request, and signature.
	writer.write(hdr_bytes + req_bytes + sig_bytes)
	await writer.drain()

# Receive header
	hdr_bytes = await reader.readexactly(binary_header.SIZE)
	hdr = binary_header.from_bytes(hdr_bytes)
	if hdr.length > get_config().max_length_of_request:
		print("Fatal: response too long, server dysfunctional.")
		exit(1)
	print(hdr)
# Receive response
	req_bytes = await reader.readexactly(hdr.length)
	rsp = response_certificate.from_bytes(req_bytes)
	print(json.dumps(rsp.to_json_object()))

	writer.close()
	await writer.wait_closed()

	print(f"Will write to {PUBLIC_KEY_NAME}_{build_sdv_cert_id(req)}.pub in directory {get_client_config().dir_public_keys}.")

def main() -> None:
# Server and common configuration.
# Paths are generally not for the client (and often inaccessible),
# so we skip ensure_paths().
	load_config()
# Client configuration.
	load_client_config()
	get_client_config().ensure_paths()
	asyncio.run(main_async())

if __name__ == "__main__":
	main()
