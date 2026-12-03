"""Optional Jira Cloud read-only history lookup. Jira content is never execution authority."""
import base64
import hashlib
import json
import re
import ssl
import urllib.request
from urllib.parse import urlsplit

class JiraNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class JiraHistory:
    def __init__(self, origin, project, email, token):
        url = urlsplit(origin)
        if url.scheme != "https" or not url.hostname or not url.hostname.endswith(".atlassian.net") or url.port not in (None,443) or url.username or url.password or url.path not in ("","/") or url.query or url.fragment:
            raise ValueError("Expected Jira Cloud HTTPS origin")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,30}", project):
            raise ValueError("Invalid Jira project")
        self.origin = origin.rstrip("/")
        self.project = project
        self.authorization = "Basic " + base64.b64encode((email+":"+token).encode()).decode("ascii")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), JiraNoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    @staticmethod
    def fingerprint_label(fingerprint):
        return "infraops-" + hashlib.sha256(fingerprint.encode()).hexdigest()[:32]

    def search(self, fingerprint):
        label = self.fingerprint_label(fingerprint)
        body = {"jql":f'project = "{self.project}" AND labels = "{label}" ORDER BY updated DESC',"fields":["status","resolution","updated"],"maxResults":50}
        request = urllib.request.Request(self.origin+"/rest/api/3/search/jql",data=json.dumps(body).encode(),headers={"Authorization":self.authorization,"Content-Type":"application/json","Accept":"application/json"},method="POST")
        with self.opener.open(request,timeout=10) as response:
            raw=response.read(1048577)
        if len(raw)>1048576:
            raise ValueError("Jira response too large")
        data=json.loads(raw)
        rows=[]
        for issue in data.get("issues",[])[:50]:
            key=issue.get("key","")
            if not isinstance(key,str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*-[0-9]+",key):
                continue
            fields=issue.get("fields") or {}
            status=(fields.get("status") or {}).get("statusCategory") or {}
            rows.append({"key":key,"done":status.get("key")=="done"})
        return rows
