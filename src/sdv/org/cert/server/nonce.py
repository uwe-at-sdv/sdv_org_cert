import threading
import time
from collections import OrderedDict

class nonce_cache:
	def __init__(self, max_clock_skew_sec: int = 30, max_entries: int = 100000):
		self.max_clock_skew_sec = max_clock_skew_sec
		self.max_entries = max_entries
# Maps nonce (bytes) to expires_at (float)
		self._cache: OrderedDict[bytes, float] = OrderedDict()
		self._lock = threading.Lock()

	def is_timestamp_valid(self, req_timestamp: int) -> bool:
		"""Schneller Vorab-Check ohne Lock (vor der Signaturpruefung)."""
		now = time.time()
		return abs(now - req_timestamp) <= self.max_clock_skew_sec

	def check_and_store(self, nonce: bytes, req_timestamp: int) -> bool:
		now = time.time()
		if abs(now - req_timestamp) > self.max_clock_skew_sec:
			return False

# Nonce muss mindestens so lange gespeichert bleiben, wie das Zeitfenster
# offen ist (plus kleine Sicherheitsreserve, z. B. 2x Toleranz + 5s).
		expires_at = now + (self.max_clock_skew_sec * 2) + 5

		with self._lock:
			self.evict_expired(now)

			if nonce in self._cache:
				return False  # Replay erkannt!

# Schutz gegen Speicher-Exhaustion (falls doch extrem viele valide Requests kommen)
			if len(self._cache) >= self.max_entries:
				self._cache.popitem(last=False)

			self._cache[nonce] = expires_at
			return True

	def evict_expired(self, now: float) -> None:
		"""Entfernt abgelaufene Nonces vom Anfang des OrderedDict."""
		while self._cache:
# Aeltestes Element ansehen, ohne es direkt zu loeschen
			oldest_nonce, expires_at = next(iter(self._cache.items()))
			if expires_at <= now:
				self._cache.popitem(last=False)
			else:
# Da alle folgenden Elemente spaeter eingefuegt wurden,
# sind sie ebenfalls noch nicht abgelaufen -> Abbruch!
				break
