#!/usr/bin/env python3
"""Read-only Linux resource snapshot. No Docker writes or database connections."""
import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time

NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
UNITS = {"B":1,"kB":1000,"KB":1000,"MB":1000**2,"GB":1000**3,
         "TB":1000**4,"KiB":1024,"MiB":1024**2,"GiB":1024**3,"TiB":1024**4}


def size(value):
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]+)", value.strip())
    if not m or m[2] not in UNITS:
        raise ValueError("Invalid size")
    return int(float(m[1])*UNITS[m[2]])


def sample_host(proc=Path('/proc'), root=Path('/')):
    """Independent read-only host resource evidence; no recovery authority."""
    try:
        fields={}
        for line in (proc/'meminfo').read_text().splitlines():
            key,sep,value=line.partition(':')
            if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
                if key in fields or not sep or not re.fullmatch(r'\s*[0-9]+\s+kB\s*',value):
                    raise ValueError('Invalid memory evidence')
                fields[key]=int(value.split()[0])*1024
        total,available,swap,free=(fields[k] for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree'))
        uptime=float((proc/'uptime').read_text().split()[0])
        loads=list(map(float,(proc/'loadavg').read_text().split()[:3]))
        disk=shutil.disk_usage(root)
        if total<=0 or not 0<=available<=total or not 0<=free<=swap or len(loads)!=3 or not all(math.isfinite(v) and v>=0 for v in [uptime,*loads]) or not 0<=disk.free<=disk.total or disk.total<=0:
            raise ValueError('Invalid host evidence')
        return dict(up=1,memory_total_bytes=total,memory_available_bytes=available,swap_total_bytes=swap,swap_free_bytes=free,uptime_seconds=uptime,load1=loads[0],load5=loads[1],load15=loads[2],disk_total_bytes=disk.total,disk_free_bytes=disk.free)
    except (OSError,ValueError,KeyError,IndexError,OverflowError):
        return {'up':0}



def sample_memory_pressure(proc=Path("/proc")):
    """Independent kernel PSI and OOM counters, with explicit availability."""
    out={"memory_pressure_up":0,"oom_counter_up":0}
    try:
        rows={}
        for line in (proc/"pressure"/"memory").read_text().splitlines():
            kind,*fields=line.split()
            if kind not in ("some","full") or kind in rows:
                raise ValueError("Invalid PSI row")
            values={}
            for field in fields:
                key,value=field.split("=",1)
                if key in values or key not in ("avg10","avg60","avg300","total"):
                    raise ValueError("Invalid PSI field")
                if key=="total":
                    if not re.fullmatch(r"[0-9]{1,20}",value):
                        raise ValueError("Invalid PSI counter")
                    values[key]=int(value)
                else:
                    n=float(value)
                    if not math.isfinite(n) or not 0<=n<=100:
                        raise ValueError("Invalid PSI percentage")
                    values[key]=n
            if set(values)!={"avg10","avg60","avg300","total"}:
                raise ValueError("Incomplete PSI")
            rows[kind]=values
        if set(rows)!={"some","full"}:
            raise ValueError("Incomplete PSI rows")
        for kind,values in rows.items():
            for key,value in values.items():
                suffix="stall_microseconds_total" if key=="total" else key+"_percent"
                out["memory_pressure_"+kind+"_"+suffix]=value
        out["memory_pressure_up"]=1
    except (OSError,ValueError,TypeError,OverflowError):
        pass
    try:
        matches=[line.split() for line in (proc/"vmstat").read_text().splitlines()
                 if line.split()[:1]==["oom_kill"]]
        if len(matches)!=1 or len(matches[0])!=2 or not re.fullmatch(r"[0-9]{1,20}",matches[0][1]):
            raise ValueError("Invalid OOM counter")
        out.update(oom_counter_up=1,oom_kills_total=int(matches[0][1]))
    except (OSError,ValueError,OverflowError):
        pass
    return out



def sample_process_resources(proc=Path("/proc")):
    """Kernel aggregate counters only; no PID enumeration or process writes."""
    out={"cpu_counters_up":0,"process_counters_up":0,"file_handles_up":0}
    def counter(value):
        if not re.fullmatch(r"[0-9]{1,20}",value):
            raise ValueError("Invalid kernel counter")
        return int(value)
    try:
        rows={}
        for line in (proc/"stat").read_text().splitlines():
            parts=line.split()
            if parts and parts[0] in ("cpu","processes","procs_running","procs_blocked","ctxt"):
                if parts[0] in rows:
                    raise ValueError("Duplicate kernel counter")
                rows[parts[0]]=parts[1:]
        try:
            # Linux guest and guest_nice are already included in user/nice.
            cpu=[counter(v) for v in rows["cpu"]]
            if not 8<=len(cpu)<=10 or sum(cpu[:8])<=0:
                raise ValueError("Invalid CPU counters")
            hz=os.sysconf("SC_CLK_TCK")
            if type(hz) is not int or hz<=0:
                raise ValueError("Invalid clock tick rate")
            out.update(cpu_counters_up=1,cpu_total_seconds_total=sum(cpu[:8])/hz,
                       cpu_idle_seconds_total=cpu[3]/hz,cpu_iowait_seconds_total=cpu[4]/hz)
        except (ValueError,KeyError,OSError,OverflowError):
            pass
        try:
            values={}
            for key in ("processes","procs_running","procs_blocked","ctxt"):
                value,=rows[key]
                values[key]=counter(value)
            out.update(process_counters_up=1,processes_created_total=values["processes"],
                       processes_runnable=values["procs_running"],processes_blocked=values["procs_blocked"],
                       context_switches_total=values["ctxt"])
        except (ValueError,KeyError):
            pass
    except (OSError,ValueError):
        pass
    try:
        allocated,unused,maximum=(counter(v) for v in (proc/"sys"/"fs"/"file-nr").read_text().split())
        if not 0<=unused<=allocated<=maximum or maximum<=0:
            raise ValueError("Invalid file handle counters")
        out.update(file_handles_up=1,file_handles_allocated=allocated,
                   file_handles_used=allocated-unused,file_handles_maximum=maximum)
    except (OSError,ValueError):
        pass
    return out


def command(args):
    result = subprocess.run(["/usr/bin/docker", *args], capture_output=True,
                            text=True, timeout=15, check=True)
    if len(result.stdout)>65536:
        raise ValueError("Oversized response")
    return result.stdout


def sample_container(name, run=command, proc=Path("/proc")):
    if not NAME.fullmatch(name):
        raise ValueError("Invalid container name")
    out = {"up":0}
    try:
        def identity():
            ident, pid, restarts = run(["inspect","--type","container","--format",
                "{{.Id}} {{.State.Pid}} {{.RestartCount}}","--",name]).split()
            if not re.fullmatch(r"[a-f0-9]{64}",ident) or int(pid)<=0 or int(restarts)<0:
                raise ValueError("Invalid identity")
            return ident,int(pid),int(restarts)
        ident,pid,restarts = identity()
        row = json.loads(run(["stats","--no-stream","--format","{{json .}}","--",ident]))
        cpu = float(row["CPUPerc"].removesuffix("%"))
        mem,limit = map(size,row["MemUsage"].split("/"))
        pids = int(row["PIDs"])
        if not math.isfinite(cpu) or cpu<0 or limit<=0 or pids<0:
            raise ValueError("Invalid stats")
        folder = proc / str(pid)
        status = dict(line.split(":",1) for line in (folder/"status").read_text().splitlines() if ":" in line)
        rss = size(status["VmRSS"])
        threads = int(status["Threads"])
        fds = len(list((folder/"fd").iterdir()))
        if threads<1 or identity()!=(ident,pid,restarts):
            raise ValueError("Container changed during sampling")
        out.update(up=1,cpu_percent=cpu,memory_bytes=mem,memory_limit_bytes=limit,
                   tasks=pids,main_rss_bytes=rss,main_threads=threads,main_fds=fds,
                   restart_count=restarts)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,OverflowError):
        pass
    return out



def sample_filesystem(path, statvfs=None):
    """Report unprivileged capacity and inode availability without deleting data."""
    try:
        if statvfs is None:
            statvfs=getattr(os,"statvfs",None)
        if statvfs is None:
            raise OSError("statvfs unavailable")
        info=statvfs(path)
        fields=(info.f_blocks,info.f_bfree,info.f_bavail,info.f_frsize,
                info.f_files,info.f_ffree,info.f_favail)
        if any(type(v) is not int or v<0 for v in fields):
            raise ValueError("Invalid filesystem counters")
        blocks,free,available,unit,inodes,inode_free,inode_available=fields
        if not (blocks>0 and unit>0 and available<=free<=blocks
                and inode_available<=inode_free<=inodes):
            raise ValueError("Inconsistent filesystem counters")
        out=dict(filesystem_up=1,filesystem_total_bytes=blocks*unit,
                 filesystem_available_bytes=available*unit,
                 filesystem_reserved_free_bytes=(free-available)*unit,
                 inode_up=int(inodes>0),filesystem_read_only=int(bool(info.f_flag & os.ST_RDONLY)))
        if inodes>0:
            out.update(inodes_total=inodes,inodes_available=inode_available)
        return out
    except (OSError,ValueError,TypeError,AttributeError,OverflowError):
        return {"filesystem_up":0,"inode_up":0}


def sample_database(path):
    path = Path(path)
    out = {"up":0}
    try:
        if path.resolve()!=path:
            return out
        for suffix,key in (("","bytes"),("-wal","wal_bytes")):
            target=Path(str(path)+suffix)
            try:
                info=target.lstat()
            except FileNotFoundError:
                if not suffix:
                    return {"up":0}
                out[key]=0
                continue
            if not stat.S_ISREG(info.st_mode):
                return {"up":0}
            out[key]=info.st_size
        disk=shutil.disk_usage(path.parent)
        out.update(up=1,disk_free_bytes=disk.free,disk_total_bytes=disk.total)
        out.update(sample_filesystem(path.parent))
    except OSError:
        return {"up":0}
    return out


def collect(containers, databases):
    return {"timestamp":time.time(), "host":{**sample_host(),**sample_memory_pressure(),**sample_process_resources(),**sample_filesystem(Path("/"))},
            "containers":{n:sample_container(n) for n in containers},
            "databases":{str(i):sample_database(p) for i,p in enumerate(databases)}}


def prometheus(report):
    lines=[]
    for group,label in (("containers","container"),("databases","database_index")):
        for name,metrics in report[group].items():
            for key,value in metrics.items():
                lines.append(f'infraops_soak_{group}_{key}{{{label}="{name}"}} {value}')
    for key,value in report.get("host",{}).items():
        lines.append(f"infraops_soak_host_{key} {value}")
    lines.append(f'infraops_soak_sample_timestamp_seconds {report["timestamp"]}')
    return "\n".join(lines)+"\n"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container",action="append",default=[])
    parser.add_argument("--database",action="append",default=[])
    parser.add_argument("--format",choices=("json","prometheus"),default="json")
    args=parser.parse_args()
    if not args.container and not args.database:
        parser.error("Specify at least one resource")
    if len(args.container)>32 or len(args.database)>32 or any(not NAME.fullmatch(n) for n in args.container):
        parser.error("Invalid resource selection")
    if any(not Path(p).is_absolute() for p in args.database):
        parser.error("Database paths must be absolute")
    report=collect(args.container,args.database)
    print(prometheus(report) if args.format=="prometheus" else json.dumps(report),end="\n")
    return 0 if all(m["up"] for group in ("containers","databases") for m in report[group].values()) else 1


if __name__=="__main__":
    raise SystemExit(main())
