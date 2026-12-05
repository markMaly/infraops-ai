"""Read-only checks with durable status and credential-change invalidation."""
import sqlite3
import time
from contextlib import closing
from threading import Lock, Thread, Event

class ConnectionChecks:
    def __init__(self, service, adapters, probe_timeout=20):
        if type(probe_timeout) not in (int,float) or not 0 < probe_timeout <= 300:
            raise ValueError('Invalid probe timeout')
        self.probe_timeout=probe_timeout
        self._running=set()
        self.service = service
        self.adapters = dict(adapters)
        self.database = service.store.database
        self._lock = Lock()
        self._active = set()
        self._generation = {}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS integration_check_status (integration TEXT, device TEXT, status TEXT, checked_at REAL, PRIMARY KEY(integration,device))")

    def status(self, integration, device):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT status,checked_at FROM integration_check_status WHERE integration=? AND device=?", (integration,device)).fetchone()
        return dict(zip(("status","checked_at"),row)) if row else {"status":"unverified"}

    def invalidate(self, integration, device):
        identity = (integration,device)
        with self._lock:
            self._generation[identity] = self._generation.get(identity,0)+1
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("DELETE FROM integration_check_status WHERE integration=? AND device=?",identity)

    @staticmethod
    def _credential_revision(db, identity):
        return db.execute("SELECT ciphertext FROM integration_credentials WHERE integration=? AND device=?", identity).fetchone()

    def _bounded_probe(self, identity, adapter, profile):
        done=Event()
        result=[]
        with self._lock:
            if identity in self._running or len(self._running)>=8:
                return 'busy'
            self._running.add(identity)
        def run():
            try:
                result.append('ok' if adapter(profile) is True else 'failed')
            except BaseException:
                result.append('failed')
            finally:
                with self._lock:
                    self._running.discard(identity)
                done.set()
        try:
            Thread(target=run,daemon=True,name='integration-probe').start()
        except Exception:
            with self._lock:
                self._running.discard(identity)
            raise
        if not done.wait(self.probe_timeout):
            return 'failed'
        return result[0]

    def check(self, integration, device):
        identity = self.service.store._identity(integration,device)
        with self._lock:
            if identity in self._active or identity in self._running:
                return {"status":"busy"}
            previous = self.status(*identity)
            if 0 <= time.time()-previous.get("checked_at",0)<15:
                return previous
            with closing(sqlite3.connect(self.database)) as db:
                revision = self._credential_revision(db, identity)
            self._active.add(identity)
            generation = self._generation.get(identity,0)
        status = "failed"
        try:
            profile = self.service.resolve_for_adapter(*identity)
            adapter = self.adapters.get(identity)
            status = "not_enrolled" if adapter is None else self._bounded_probe(identity, adapter, profile)
        except KeyError:
            status = "not_configured"
        except Exception:
            status = "failed"
        finally:
            with self._lock:
                self._active.discard(identity)
                result = {"status":status,"checked_at":time.time()}
                if status == "busy":
                    result={"status":"busy"}
                elif self._generation.get(identity,0)==generation:
                    with closing(sqlite3.connect(self.database)) as db, db:
                        db.execute("BEGIN IMMEDIATE")
                        if self._credential_revision(db, identity) == revision:
                            db.execute("INSERT OR REPLACE INTO integration_check_status VALUES (?,?,?,?)",(*identity,status,result["checked_at"]))
                        else:
                            result = {"status":"unverified"}
                else:
                    result = {"status":"unverified"}
        return result

    def check_all(self):
        for profile in self.service.settings()["profiles"]:
            identity = (profile["integration"],profile["device"])
            if identity in self.adapters:
                self.check(*identity)
