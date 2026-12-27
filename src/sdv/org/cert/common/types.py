from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class host_entry:
	hostname: str
	port: int

