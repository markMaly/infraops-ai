#!/usr/bin/env python3
import argparse, datetime, json, os, re, secrets, subprocess, sys
from pathlib import Path
BASE=Path('/opt/infraops-executor')
SAFE_NAME=re.compile(r'[A-Za-z0-9_.+ -]{1,64}\Z')
SAFE_COMMENT=re.compile(r'[A-Za-z0-9_.+ :/()-]{0,120}\Z')
def ssh(command):
    p=subprocess.run(['/usr/bin/ssh','-T','-F','/dev/null','-i',str(BASE/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(BASE/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null','-o','ConnectTimeout=5','infraops-executor@192.168.7.1',command],capture_output=True,text=True,timeout=20)
    if p.returncode or p.stderr.strip(): raise RuntimeError(f'SSH error ({p.returncode}): {p.stderr[:500]}')
    return p.stdout.replace('\r','').rstrip('\n')
def read(name):
    out=ssh(':local ids [/interface find where name="'+name+'"]; :if ([:len $ids] != 1) do={ :error "interface not unique" }; :put ("INFRAOPS:" . [/interface get $ids comment])')
    if not out.startswith('INFRAOPS:'): raise RuntimeError('Unexpected RouterOS response; no change authorized')
    value=out[len('INFRAOPS:'):]
    if not SAFE_COMMENT.fullmatch(value): raise RuntimeError('Existing comment is outside supported character set; refusing change')
    return value
def write(name,expected,value):
    out=ssh(':local ids [/interface find where name="'+name+'"]; :if ([:len $ids] != 1) do={ :error "interface not unique" }; :if ([/interface get $ids comment] != "'+expected+'") do={ :error "comment changed" }; /interface set $ids comment="'+value+'"; :put "INFRAOPS:OK"')
    if out!='INFRAOPS:OK': raise RuntimeError('Unexpected write response; state must be verified')
def record(event):
    event['time']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with (BASE/'audit'/'operations.jsonl').open('a') as f: f.write(json.dumps(event)+'\n'); f.flush(); os.fsync(f.fileno())
def main():
    if os.geteuid()!=0: raise SystemExit('Run via sudo')
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('interface'); p.add_argument('comment'); p.add_argument('--apply',action='store_true'); a=p.parse_args()
    if not SAFE_NAME.fullmatch(a.interface) or not SAFE_COMMENT.fullmatch(a.comment): raise SystemExit('Unsupported characters or length')
    old=read(a.interface); new=a.comment
    print(json.dumps({'interface':a.interface,'old':old,'new':new},indent=2))
    if old==new: print('No change required'); return
    if not a.apply: print('Preview only'); return
    if not sys.stdin.isatty() or input('Type APPLY to approve this exact change: ')!='APPLY': raise SystemExit('Not approved')
    event={'id':secrets.token_hex(12),'interface':a.interface,'old':old,'new':new}
    backup=BASE/'backups'/(event['id']+'.json'); backup.write_text(json.dumps(event)); record(dict(event,status='approved'))
    if read(a.interface)!=old: record(dict(event,status='conflict')); raise SystemExit('State changed; no write attempted')
    try:
        write(a.interface,old,new)
        if read(a.interface)!=new: raise RuntimeError('Verification failed')
        record(dict(event,status='executed')); print('EXECUTED AND VERIFIED')
    except Exception as e:
        record(dict(event,status='write_error',error=str(e)))
        try:
            current=read(a.interface)
            if current==new:
                write(a.interface,new,old)
                if read(a.interface)!=old: raise RuntimeError('Rollback verification failed')
                record(dict(event,status='rolled_back')); print('ROLLED BACK',file=sys.stderr)
            elif current==old: record(dict(event,status='unchanged'))
            else: record(dict(event,status='manual_review'))
        except Exception as rollback_error: record(dict(event,status='manual_review',error=str(rollback_error)))
        raise SystemExit('Operation failed; inspect audit before retrying')
if __name__=='__main__': main()
