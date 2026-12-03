"""Restart only terminated workers. Never replace a live/hung repair thread."""
import threading
import time

class WorkerSupervisor:
    def __init__(self, targets, on_restart=None, clock=time.monotonic):
        self.targets=dict(targets)
        self.on_restart=on_restart or (lambda name: None)
        self.clock=clock
        self.threads={}
        self.last_start={}
        self.lock=threading.Lock()

    def tick(self):
        with self.lock:
            for name,target in self.targets.items():
                previous=self.threads.get(name)
                if previous is not None and previous.is_alive():
                    continue
                now=self.clock()
                if previous is not None and now-self.last_start[name]<60:
                    continue
                if previous is not None:
                    self.on_restart(name)
                worker=threading.Thread(target=target,name="infraops-"+name,daemon=True)
                self.threads[name]=worker
                self.last_start[name]=now
                worker.start()

    def run(self):
        while True:
            try:
                self.tick()
            except Exception as exc:
                print("Worker supervisor:",type(exc).__name__,flush=True)
            time.sleep(10)
