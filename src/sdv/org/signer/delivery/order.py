"""Delivery-owned order values after remote authentication succeeds."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AuthorizedCertificateOrder:
	"""Certificate fields authorized by the Delivery Service for one signer order.

	Remote client identity, signature and request ID were consumed at the public
	Delivery-Service boundary.  They cannot cross into the signer-local request.
	"""

	account: str
	profile: str
	public_key: str
	principal: str
	validity_sec: int
