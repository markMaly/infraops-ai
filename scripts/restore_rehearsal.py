#!/usr/bin/env python3
"""Verify deployment backups and rehearse recovery into a NEW private directory.

No services are started. No live paths are written. A rehearsal is not a
restore authorization or proof that all external operation ledgers are current.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
if __package__:
    from .sqlite_backup import stage_recovery, verify_backup
    from .sqlite_recovery_prepare import prepare_recovery
else:
    from sqlite_backup import stage_recovery, verify_backup
    from sqlite_recovery_prepare import prepare_recovery

def _windows_private_acl(target,*,handle=False):
    import ctypes
    from ctypes import wintypes

    advapi=ctypes.WinDLL("advapi32",use_last_error=True)
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    owner=ctypes.c_void_p()
    dacl=ctypes.c_void_p()
    descriptor=ctypes.c_void_p()
    owner_info=0x00000001
    dacl_info=0x00000004
    object_type=1
    if handle:
        advapi.GetSecurityInfo.argtypes=(wintypes.HANDLE,wintypes.DWORD,wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p))
        advapi.GetSecurityInfo.restype=wintypes.DWORD
        status=advapi.GetSecurityInfo(wintypes.HANDLE(target),object_type,owner_info|dacl_info,
            ctypes.byref(owner),None,ctypes.byref(dacl),None,ctypes.byref(descriptor))
    else:
        advapi.GetNamedSecurityInfoW.argtypes=(wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p))
        advapi.GetNamedSecurityInfoW.restype=wintypes.DWORD
        status=advapi.GetNamedSecurityInfoW(str(target),object_type,owner_info|dacl_info,
            ctypes.byref(owner),None,ctypes.byref(dacl),None,ctypes.byref(descriptor))
    if status:
        raise OSError(status,"Unable to inspect Windows security descriptor",str(target))
    try:
        class SidAndAttributes(ctypes.Structure):
            _fields_=[("sid",ctypes.c_void_p),("attributes",wintypes.DWORD)]
        class TokenUser(ctypes.Structure):
            _fields_=[("user",SidAndAttributes)]
        class AclSizeInformation(ctypes.Structure):
            _fields_=[("ace_count",wintypes.DWORD),("bytes_in_use",wintypes.DWORD),
                      ("bytes_free",wintypes.DWORD)]

        token=wintypes.HANDLE()
        kernel.GetCurrentProcess.restype=wintypes.HANDLE
        advapi.OpenProcessToken.argtypes=(wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE))
        advapi.OpenProcessToken.restype=wintypes.BOOL
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(),0x0008,ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        advapi.GetTokenInformation.argtypes=(wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,
            wintypes.DWORD,ctypes.POINTER(wintypes.DWORD))
        advapi.GetTokenInformation.restype=wintypes.BOOL
        advapi.EqualSid.argtypes=(ctypes.c_void_p,ctypes.c_void_p)
        advapi.EqualSid.restype=wintypes.BOOL
        token_buffer=None
        try:
            needed=wintypes.DWORD()
            advapi.GetTokenInformation(token,1,None,0,ctypes.byref(needed))
            token_buffer=ctypes.create_string_buffer(needed.value)
            if not advapi.GetTokenInformation(token,1,token_buffer,needed,ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
            user=ctypes.cast(token_buffer,ctypes.POINTER(TokenUser)).contents.user.sid
        finally:
            kernel.CloseHandle(token)

        if not advapi.EqualSid(owner,user):
            raise ValueError("Private operator-owned path required")
        present=wintypes.BOOL()
        defaulted=wintypes.BOOL()
        advapi.GetSecurityDescriptorDacl.argtypes=(ctypes.c_void_p,ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(wintypes.BOOL))
        advapi.GetSecurityDescriptorDacl.restype=wintypes.BOOL
        if (not advapi.GetSecurityDescriptorDacl(descriptor,ctypes.byref(present),
                ctypes.byref(dacl),ctypes.byref(defaulted)) or not present.value or not dacl.value):
            raise ValueError("Private Windows DACL required")
        allowed_sids=[]
        advapi.ConvertStringSidToSidW.argtypes=(wintypes.LPWSTR,ctypes.POINTER(ctypes.c_void_p))
        advapi.ConvertStringSidToSidW.restype=wintypes.BOOL
        for sid_text in ("S-1-5-18","S-1-5-32-544","S-1-3-4"):
            sid=ctypes.c_void_p()
            if not advapi.ConvertStringSidToSidW(sid_text,ctypes.byref(sid)):
                raise ctypes.WinError(ctypes.get_last_error())
            allowed_sids.append(sid)
        try:
            allowed_sids.append(user)
            acl_info=AclSizeInformation()
            advapi.GetAclInformation.argtypes=(ctypes.c_void_p,ctypes.c_void_p,
                wintypes.DWORD,wintypes.DWORD)
            advapi.GetAclInformation.restype=wintypes.BOOL
            if not advapi.GetAclInformation(dacl,ctypes.byref(acl_info),ctypes.sizeof(acl_info),2):
                raise ctypes.WinError(ctypes.get_last_error())
            advapi.GetAce.argtypes=(ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p))
            advapi.GetAce.restype=wintypes.BOOL
            for index in range(acl_info.ace_count):
                ace=ctypes.c_void_p()
                if not advapi.GetAce(dacl,index,ctypes.byref(ace)):
                    raise ctypes.WinError(ctypes.get_last_error())
                ace_type=ctypes.cast(ace,ctypes.POINTER(ctypes.c_ubyte)).contents.value
                if ace_type==0:
                    ace_sid=ctypes.c_void_p(ace.value+8)
                    if not any(advapi.EqualSid(ace_sid,sid) for sid in allowed_sids):
                        raise ValueError("Windows ACL grants access to an untrusted principal")
                elif ace_type!=1:
                    raise ValueError("Unsupported Windows ACL entry")
        finally:
            for sid in allowed_sids[:-1]:
                kernel.LocalFree(sid)
    finally:
        kernel.LocalFree(descriptor)

def _open_windows_private_file(path):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.CreateFileW.argtypes=(wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,
        ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE)
    kernel.CreateFileW.restype=wintypes.HANDLE
    handle=kernel.CreateFileW(str(path),0x80000000,0x00000001,None,3,
        0x00200000|0x08000000,None)
    if handle==wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        _windows_private_acl(handle,handle=True)
        fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
        handle=None
        return fd
    finally:
        if handle is not None:
            kernel.CloseHandle(handle)

def _create_windows_private_file(path):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.CreateFileW.argtypes=(wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,
        ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE)
    kernel.CreateFileW.restype=wintypes.HANDLE
    handle=kernel.CreateFileW(str(path),0x40000000,0,None,1,0x02000080,None)
    if handle==wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        _windows_private_acl(handle,handle=True)
        fd=msvcrt.open_osfhandle(handle,os.O_WRONLY|os.O_BINARY)
        handle=None
        return fd
    finally:
        if handle is not None:
            kernel.CloseHandle(handle)

def private(path,directory=False):
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise ValueError("Canonical absolute path required")
    info=path.lstat()
    if os.name=="nt":
        if getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):
            raise ValueError("Reparse-point paths are not private regular paths")
        _windows_private_acl(path)
    elif info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Private operator-owned path required")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Expected directory")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected single-link regular file")
    return path

def verify_file(path,expected):
    private(path)
    if not isinstance(expected,str) or not re.fullmatch(r"[a-f0-9]{64}",expected):
        raise ValueError("Invalid expected checksum")
    if os.name=="nt":
        fd=_open_windows_private_file(path)
    else:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
                or (os.name!="nt" and (info.st_uid!=os.geteuid() or info.st_mode&0o077))):
            raise ValueError("Untrusted backup file")
        checksum=hashlib.file_digest(stream,"sha256").hexdigest()
        after_handle=os.fstat(stream.fileno())
    after=path.lstat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    path_identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
    if (identity(info)!=identity(after_handle)
            or path_identity(info)!=path_identity(after)):
        raise ValueError("Backup checksum validation failed: identity changed during verification")
    if checksum!=expected:
        raise ValueError("Backup checksum mismatch")

def rehearsal(backup,destination,manifest_sha256,agent_database):
    backup=private(backup,True)
    destination=Path(destination)
    parent=private(destination.parent,True)
    if not destination.is_absolute() or destination.resolve()!=destination or destination.exists() or destination.is_symlink() or destination.is_relative_to(backup):
        raise ValueError("Use a new private destination outside the backup")
    manifest_path=backup/"deployment.json"
    verify_file(manifest_path,manifest_sha256)
    with manifest_path.open("rb") as stream:
        raw=stream.read(1048577)
    if len(raw)>1048576 or hashlib.sha256(raw).hexdigest()!=manifest_sha256:
        raise ValueError("Invalid deployment manifest")
    manifest=json.loads(raw)
    if not isinstance(manifest,dict):
        raise ValueError("Invalid deployment manifest")
    sources=manifest.get("backup_hashes")
    databases=manifest.get("database_backups")
    ledgers=manifest.get("executor_ledger_backups")
    if not isinstance(sources,dict) or not {"agent_path.bak","executor_path.bak"}<=set(sources) or not set(sources)<={"agent_path.bak","executor_path.bak","state.json.bak"}:
        raise ValueError("Incomplete source backup inventory")
    if not isinstance(databases,list) or not 1<=len(databases)<=16 or not isinstance(ledgers,list) or not 1<=len(ledgers)<=128:
        raise ValueError("Incomplete ledger or database inventory")
    for name,checksum in sources.items():
        verify_file(backup/name,checksum)
    seen=set()
    for rows,pattern in ((databases,r"database-[0-9]+\.sqlite"),(ledgers,r"executor-ledger-[0-9]+\.bak")):
        for row in rows:
            if not isinstance(row,dict) or not isinstance(row.get("file"),str) or not re.fullmatch(pattern,row["file"]) or row["file"] in seen:
                raise ValueError("Invalid backup manifest entry")
            seen.add(row["file"])
            verify_file(backup/row["file"],row.get("sha256"))
    if agent_database not in {r["file"] for r in databases}:
        raise ValueError("Explicit agent database selection required")
    # Keep raw external ledgers in the backup only. Never publish an executable
    # restore bundle with historical external fencing state.
    with tempfile.TemporaryDirectory(prefix=".rehearsal-",dir=parent) as tmp:
        tmp=Path(tmp)
        rows=[]
        for row in databases:
            name=row["file"]
            verify_backup(backup/name,row["sha256"])
            if name==agent_database:
                result=prepare_recovery(backup/name,tmp/"agent-recovery.sqlite",row["sha256"])
                rows.append({"file":name,"recovery":result})
            else:
                stage_recovery(backup/name,tmp/name,row["sha256"])
                rows.append({"file":name,"verified_copy":True,"automatic_restore":False})
        # Publish only a report, never a runnable database or service config.
        report={"schema":1,"manifest_sha256":manifest_sha256,"databases":rows,"ledger_checksums_verified":len(ledgers),"source_checksums_verified":len(sources),"automatic_replay":False,"requires_operator_review":True,"production_authorized":False}
        destination.mkdir(mode=0o700,exist_ok=False)
        private(destination,True)
        if os.name=="nt":
            fd=_create_windows_private_file(destination/"report.json")
        else:
            fd=os.open(destination/"report.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as stream:
            json.dump(report,stream,indent=2)
            stream.flush()
            os.fsync(stream.fileno())
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup",type=Path)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--agent-database",required=True)
    args=parser.parse_args()
    print(json.dumps(rehearsal(args.backup,args.destination,args.manifest_sha256,args.agent_database),indent=2))

if __name__=="__main__":
    main()
