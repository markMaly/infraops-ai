"""Restart only terminated workers. Never replace a live/hung repair thread."""
import threading
import math
import time

class WorkerSupervisor:
    def __init__(self, targets, on_restart=None, clock=time.monotonic,*,heartbeat=None,limits=None,on_stale=None):
        self.targets=dict(targets)
        self.on_restart=on_restart or (lambda name: None)
        self.clock=clock
        self.threads={}
        self.last_start={}
        self.lock=threading.Lock()
        self.tick_lock=threading.Lock()
        self.last_tick=None
        self.heartbeat=heartbeat
        self.limits=dict(limits or {})
        if any(name not in self.targets or type(limit) not in (int,float) or not math.isfinite(limit) or limit<=0 for name,limit in self.limits.items()):
            raise ValueError('Invalid heartbeat limit')
        self.on_stale=on_stale or (lambda name: None)
        self.health={}
        self.published_health={}
        self.notified=set()

    def snapshot(self):
        with self.lock:
            result={name:dict(value) for name,value in self.published_health.items()}
            stamp=self.last_tick
        age=self.clock()-stamp if stamp is not None else None
        if age is None or not math.isfinite(age) or not 0<=age<=30:
            for name in self.targets:
                result.setdefault(name,{})['status']='supervisor_unobservable'
        return result

    def tick(self):
        # A stuck reconciliation must not block HTTP health readers.
        with self.tick_lock:
            failures=[]
            for name,target in self.targets.items():
                try:
                    previous=self.threads.get(name)
                    now=self.clock()
                    if previous is not None and previous.is_alive():
                        if self.heartbeat is not None and name in self.limits:
                            try:
                                age=self.heartbeat(name)
                                valid=type(age) in (int,float) and math.isfinite(age) and 0<=age<=now-self.last_start[name]
                                if not valid:
                                    age=None
                                stale=not valid or age>self.limits[name]
                            except Exception:
                                age=None
                                stale=True
                            if stale and now-self.last_start[name]>=self.limits[name]:
                                self.health[name]={'status':'stalled_or_unobservable','replacement_started':False,'heartbeat_age_seconds':age}
                                if name not in self.notified:
                                    self.on_stale(name)
                                    self.notified.add(name)
                            elif stale:
                                # Do not publish a previous responsive state during grace.
                                self.health[name]={'status':'starting','replacement_started':False,'heartbeat_age_seconds':age}
                            else:
                                self.notified.discard(name)
                                self.health[name]={'status':'responsive','replacement_started':False,'heartbeat_age_seconds':age}
                        else:
                            self.health[name]={'status':'alive_unverified','replacement_started':False}
                        continue
                    if previous is not None and now-self.last_start[name]<60:
                        self.health[name]={'status':'terminated_restart_cooldown','replacement_started':False}
                        continue
                    if previous is not None:
                        self.on_restart(name)
                    worker=threading.Thread(target=target,name="infraops-"+name,daemon=True)
                    worker.start()
                    self.threads[name]=worker
                    self.last_start[name]=now
                    self.notified.discard(name)
                    self.health[name]={'status':'starting','replacement_started':previous is not None}
                except Exception as exc:
                    failures.append(exc)
                    self.health[name]={'status':'supervisor_error','replacement_started':False,'error_type':type(exc).__name__}
            with self.lock:
                self.published_health={name:dict(value) for name,value in self.health.items()}
                self.last_tick=self.clock()
            if failures:
                raise failures[0]

    def run(self):
        while True:
            try:
                self.tick()
            except Exception as exc:
                print("Worker supervisor:",type(exc).__name__,flush=True)
            time.sleep(10)
