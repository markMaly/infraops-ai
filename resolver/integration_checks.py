"""Connection checks use enrolled adapters, never arbitrary user-supplied URLs."""
import time
from threading import Lock

class ConnectionChecks:
    def __init__(self, service, adapters):
        self.service = service
        self.adapters = dict(adapters)
        self._lock = Lock()
        self._active = set()
        self._results = {}

    def check(self, integration, device):
        identity = (integration, device)
        with self._lock:
            if identity in self._active:
                return {"status": "busy"}
            previous = self._results.get(identity)
            if previous and time.time() - previous["checked_at"] < 15:
                return dict(previous)
            self._active.add(identity)
        try:
            adapter = self.adapters.get(identity)
            if adapter is None:
                status = "not_enrolled"
            else:
                profile = self.service.resolve_for_adapter(*identity)
                # Adapter must pin the enrolled endpoint, verify TLS/SSH identity,
                # enforce a finite timeout and perform only an authenticated read.
                status = "ok" if adapter(profile) is True else "failed"
        except KeyError:
            status = "not_configured"
        except Exception:
            status = "failed"
        finally:
            with self._lock:
                self._active.discard(identity)
                result = {"status": status, "checked_at": time.time()}
                self._results[identity] = result
        return dict(result)

    def status(self, integration, device):
        with self._lock:
            return dict(self._results.get((integration, device), {"status": "unverified"}))
