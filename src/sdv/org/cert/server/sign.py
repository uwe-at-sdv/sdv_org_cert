from __future__ import annotations

import sys, tempfile, subprocess
from pathlib import Path

from typing import Final

from sdv.org.cert.common.protocol import (
	request_gen_certificate,
	build_sdv_cert_id,
	bytes_to_hex
	)
from sdv.org.cert.common.exceptions import (
	error_bad_public_key,
	error_no_such_profile,
	)
from sdv.org.cert.server.config import (
	get_config
	)
from sdv.org.cert.server.profiles import (
	get_profile_config
	)

def sign_data(data: bytes, path_to_sig_key: str, namespace: str) -> bytes:
	cmd = [
		get_config().path_to_ssh_keygen,
		"-Y", "sign",
		"-f", str(Path(path_to_sig_key).expanduser()),
		"-n", namespace,
       		]
	result = subprocess.run(cmd,input=data,capture_output=True,check=True)
	return result.stdout

def verify_data(data: bytes, signature: bytes, account: str, namespace: str) -> bool:
	with tempfile.TemporaryDirectory(prefix="sdv-org-cert-") as tmp_dir_str:
		tmp_dir_path = Path(tmp_dir_str)
		path_to_sig = tmp_dir_path / "signature"
		path_to_sig.write_bytes(signature)
		cmd = [
			get_config().path_to_ssh_keygen,
			"-v","-Y", "verify",
			"-f", get_config().path_to_allowed_signers,
			"-I", account,
			"-n", namespace,
			"-s", str(path_to_sig),
		        ]

		if get_config().debug:
			print(f"server: invoking {' '.join(cmd)}")
		try:
			result = subprocess.run(cmd,input=data,capture_output=True,check=True)
		except Exception as e:
			if get_config().debug:
				print(f"{e}")
			raise

# In case we get no exception from subprocess:
		if result.returncode != 0:
			msg = result.stderr.decode()
			raise RuntimeError(msg if msg else "undisclosed")
		return True

# Returns the certificate as string
def sign(req: request_gen_certificate) -> str:
	prf = get_profile_config().authorize(req)
	# Also protect direct callers that did not come through the wire decoder.
	req.validate()

# 1. Write key to be certified to temporary file.
	with tempfile.TemporaryDirectory(prefix="sdv-org-cert-") as tmp_dir_str:
		tmp_dir_path = Path(tmp_dir_str)
		path_to_public_key = tmp_dir_path / "key.pub"
		path_to_public_key.write_text(req.public_key + "\n", encoding="utf-8")
# 2. Check key
		result = subprocess.run([get_config().path_to_ssh_keygen,"-l","-f",str(path_to_public_key)],capture_output=True)
# The result contains multiple lines? Then the key was not ok...
		if result.returncode != 0 or (isinstance(result.stdout,bytes) and len(result.stdout.strip().splitlines()) != 1):
			raise error_bad_public_key()
# 3.1. Build command for signing
# Allow clock skew.
		cmd = [get_config().path_to_ssh_keygen,
			"-q",
			"-s", get_config().path_to_ssh_ca,
			"-I", f"sdv_{build_sdv_cert_id(req)}",
			"-V", f"-{get_config().max_clock_skew_sec}s:+{req.validity_sec}s",
			"-n", req.principal,
			"-O", "clear",
			]

		for ext in prf.enabled_extensions:
			cmd += ["-O",ext]

# Empty string means no command enforced.
		if prf.force_command != "":
			cmd += ["-O", f"force-command={prf.force_command}"]

		cmd.append(str(path_to_public_key))
# 3.2 Sign key and read certificate
		result = subprocess.run(cmd,capture_output=True)
		path_to_cert = tmp_dir_path / "key-cert.pub"
		cert = path_to_cert.read_text(encoding="utf-8")
		return cert
		
