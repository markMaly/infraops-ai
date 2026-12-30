import ctypes
import os
from ctypes import wintypes


def windows_private_acl(target, *, handle=False):
	advapi = ctypes.WinDLL("advapi32", use_last_error=True)
	kernel = ctypes.WinDLL("kernel32", use_last_error=True)
	owner = ctypes.c_void_p()
	dacl = ctypes.c_void_p()
	descriptor = ctypes.c_void_p()
	owner_info = 0x00000001
	dacl_info = 0x00000004
	object_type = 1
	if handle:
		advapi.GetSecurityInfo.argtypes = (
			wintypes.HANDLE,
			wintypes.DWORD,
			wintypes.DWORD,
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
		)
		advapi.GetSecurityInfo.restype = wintypes.DWORD
		status = advapi.GetSecurityInfo(
			wintypes.HANDLE(target), object_type, owner_info | dacl_info,
			ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor)
		)
	else:
		advapi.GetNamedSecurityInfoW.argtypes = (
			wintypes.LPWSTR,
			wintypes.DWORD,
			wintypes.DWORD,
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
			ctypes.POINTER(ctypes.c_void_p),
		)
		advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
		status = advapi.GetNamedSecurityInfoW(
			str(target), object_type, owner_info | dacl_info,
			ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor)
		)
	if status:
		raise OSError(status, "Unable to inspect Windows security descriptor", str(target))
	try:
		class SidAndAttributes(ctypes.Structure):
			_fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

		class TokenUser(ctypes.Structure):
			_fields_ = [("user", SidAndAttributes)]

		class AclSizeInformation(ctypes.Structure):
			_fields_ = [
				("ace_count", wintypes.DWORD),
				("bytes_in_use", wintypes.DWORD),
				("bytes_free", wintypes.DWORD),
			]

		token = wintypes.HANDLE()
		kernel.GetCurrentProcess.restype = wintypes.HANDLE
		advapi.OpenProcessToken.argtypes = (
			wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
		)
		advapi.OpenProcessToken.restype = wintypes.BOOL
		if not advapi.OpenProcessToken(
			kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)
		):
			raise ctypes.WinError(ctypes.get_last_error())
		advapi.GetTokenInformation.argtypes = (
			wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
			wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
		)
		advapi.GetTokenInformation.restype = wintypes.BOOL
		advapi.EqualSid.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
		advapi.EqualSid.restype = wintypes.BOOL
		token_buffer = None
		try:
			needed = wintypes.DWORD()
			advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
			token_buffer = ctypes.create_string_buffer(needed.value)
			if not advapi.GetTokenInformation(
				token, 1, token_buffer, needed, ctypes.byref(needed)
			):
				raise ctypes.WinError(ctypes.get_last_error())
			user = ctypes.cast(token_buffer, ctypes.POINTER(TokenUser)).contents.user.sid
		finally:
			kernel.CloseHandle(token)

		if not advapi.EqualSid(owner, user):
			raise ValueError("Private operator-owned path required")
		present = wintypes.BOOL()
		defaulted = wintypes.BOOL()
		advapi.GetSecurityDescriptorDacl.argtypes = (
			ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
			ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)
		)
		advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
		if (
			not advapi.GetSecurityDescriptorDacl(
				descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
			)
			or not present.value
			or not dacl.value
		):
			raise ValueError("Private Windows DACL required")
		allowed_sids = []
		advapi.ConvertStringSidToSidW.argtypes = (
			wintypes.LPWSTR, ctypes.POINTER(ctypes.c_void_p)
		)
		advapi.ConvertStringSidToSidW.restype = wintypes.BOOL
		for sid_text in ("S-1-5-18", "S-1-5-32-544", "S-1-3-4"):
			sid = ctypes.c_void_p()
			if not advapi.ConvertStringSidToSidW(sid_text, ctypes.byref(sid)):
				raise ctypes.WinError(ctypes.get_last_error())
			allowed_sids.append(sid)
		try:
			allowed_sids.append(user)
			acl_info = AclSizeInformation()
			advapi.GetAclInformation.argtypes = (
				ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD
			)
			advapi.GetAclInformation.restype = wintypes.BOOL
			if not advapi.GetAclInformation(
				dacl, ctypes.byref(acl_info), ctypes.sizeof(acl_info), 2
			):
				raise ctypes.WinError(ctypes.get_last_error())
			advapi.GetAce.argtypes = (
				ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)
			)
			advapi.GetAce.restype = wintypes.BOOL
			for index in range(acl_info.ace_count):
				ace = ctypes.c_void_p()
				if not advapi.GetAce(dacl, index, ctypes.byref(ace)):
					raise ctypes.WinError(ctypes.get_last_error())
				ace_type = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte)).contents.value
				if ace_type == 0:
					ace_sid = ctypes.c_void_p(ace.value + 8)
					if not any(advapi.EqualSid(ace_sid, sid) for sid in allowed_sids):
						raise ValueError("Windows ACL grants access to an untrusted principal")
				elif ace_type != 1:
					raise ValueError("Unsupported Windows ACL entry")
		finally:
			for sid in allowed_sids[:-1]:
				kernel.LocalFree(sid)
	finally:
		kernel.LocalFree(descriptor)


def open_windows_private_file(path):
	import msvcrt

	kernel = ctypes.WinDLL("kernel32", use_last_error=True)
	kernel.CreateFileW.argtypes = (
		wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
		wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
	)
	kernel.CreateFileW.restype = wintypes.HANDLE
	handle = kernel.CreateFileW(
		str(path), 0x80000000, 0x00000001, None, 3, 0x00200000 | 0x08000000, None
	)
	if handle == wintypes.HANDLE(-1).value:
		raise ctypes.WinError(ctypes.get_last_error())
	try:
		windows_private_acl(handle, handle=True)
		fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
		handle = None
		return fd
	finally:
		if handle is not None:
			kernel.CloseHandle(handle)


def create_windows_private_file(path):
	import msvcrt

	kernel = ctypes.WinDLL("kernel32", use_last_error=True)
	kernel.CreateFileW.argtypes = (
		wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
		wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
	)
	kernel.CreateFileW.restype = wintypes.HANDLE
	handle = kernel.CreateFileW(str(path), 0x40000000, 0, None, 1, 0x02000080, None)
	if handle == wintypes.HANDLE(-1).value:
		raise ctypes.WinError(ctypes.get_last_error())
	try:
		windows_private_acl(handle, handle=True)
		fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
		handle = None
		return fd
	finally:
		if handle is not None:
			kernel.CloseHandle(handle)
