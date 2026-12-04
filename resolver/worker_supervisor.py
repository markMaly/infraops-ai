"""Restart only terminated workers. Never replace a live/hung repair thread."""
import threading
import time

class WorkerSupervisor:
    def __init__(self, targets, on_restart=None, clock=time.monotonic,*,heartbeat=None,limits=None,on_stale=None):
        self.targets=dict(targets)
        self.on_restart=on_restart or (lambda name: None)
        self.clock=clock
        self.threads={}
        self.last_start={}
        self.lock=threading.Lock()
        self.heartbeat=heartbeat
        self.limits=dict(limits or {})
        self.on_stale=on_stale or (lambda name: None)
        self.health={}
        self.notified=set()

    def snapshot(self):
        with self.lock:
            return {name:dict(value) for name,value in self.health.items()}

    def tick(self):
        with self.lock:
            for name,target in self.targets.items():
                previous=self.threads.get(name)
                now=self.clock()
                if previous is not None and previous.is_alive():
                    if self.heartbeat is not None and name in self.limits:
                        try:
                            age=self.heartbeat(name)
                            stale=age is None or age<0 or age>self.limits[name]
                        except Exception:
                            age=None
                            stale=True
                        if stale and now-self.last_start[name]>=self.limits[name]:
                            self.health[name]={'status':'stalled_or_unobservable','replacement_started':False,'heartbeat_age_seconds':age}
                            if name not in self.notified:
                                self.on_stale(name)
                                self.notified.add(name)
                        elif not stale:
                            self.notified.discard(name)
                            self.health[name]={'status':'responsive','replacement_started':False,'heartbeat_age_seconds':age}
                    continue
                if previous is not None and now-self.last_start[name]<60:
                    continue
                if previous is not None:
                    self.on_restart(name)
                worker=threading.Thread(target=target,name="infraops-"+name,daemon=True)
                self.threads[name]=worker
                self.last_start[name]=now
                self.notified.discard(name)
                self.health[name]={'status':'starting','replacement_started':previous is not None}
                worker.start()

    def run(self):
        while True:
            try:
                self.tick()
            except Exception as exc:
                print("Worker supervisor:",type(exc).__name__,flush=True)
            time.sleep(10)
