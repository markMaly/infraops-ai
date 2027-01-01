"""Optional Jira Cloud synchronization. Jira content is never execution authority."""
import base64
import hashlib
import json
import os
import re
import ssl
import urllib.error
import urllib.request
from datetime import datetime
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

    @staticmethod
    def _jql_timestamp(value):
        cleaned = value.replace("Z", "+00:00")
        if len(cleaned) >= 5 and cleaned[-5] in "+-" and cleaned[-3] != ":":
            cleaned = cleaned[:-2] + ":" + cleaned[-2:]
        parsed = datetime.fromisoformat(cleaned)
        return parsed.strftime("%Y-%m-%d %H:%M")

    def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
        """Read-only incremental project search. Never writes and never executes issue text."""
        if project != self.project:
            raise ValueError("Jira project mismatch")
        if type(max_results) is not int or not 1 <= max_results <= 50:
            raise ValueError("Invalid Jira page size")
        jql = f'project = "{self.project}"'
        if isinstance(updated_after, str) and updated_after:
            if not re.fullmatch(r"[0-9T:\.\+\-Z]{10,40}", updated_after):
                raise ValueError("Invalid Jira checkpoint")
            jql += f' AND updated >= "{self._jql_timestamp(updated_after)}"'
        jql += " ORDER BY updated ASC"
        fields = ["summary", "status", "resolution", "issuetype", "priority", "components", "labels", "created", "resolutiondate", "updated", "issuelinks", "parent"]
        if os.environ.get("INFRAOPS_JIRA_READ_DETAILS") == "1" or os.environ.get("INFRAOPS_JIRA_HISTORY_DESCRIPTIONS") == "1":
            fields.append("description")
        if os.environ.get("INFRAOPS_JIRA_READ_DETAILS") == "1" or os.environ.get("INFRAOPS_JIRA_HISTORY_COMMENTS") == "1":
            fields.append("comment")
        body = {
            "jql": jql,
            "fields": fields,
            "maxResults": max_results,
        }
        if isinstance(next_page_token, str) and next_page_token:
            body["nextPageToken"] = next_page_token
        request = urllib.request.Request(
            self.origin + "/rest/api/3/search/jql",
            data=json.dumps(body).encode(),
            headers={"Authorization": self.authorization, "Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                raw = response.read(1048577)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise PermissionError("jira_permissions_revoked") from exc
            if exc.code == 429:
                retry = exc.headers.get("Retry-After") if exc.headers else None
                error = RuntimeError("429")
                error.retry_after = retry
                raise error from exc
            if exc.code == 400 and next_page_token:
                raise RuntimeError("jira_page_token_expired") from exc
            raise
        if len(raw) > 1048576:
            raise ValueError("Jira response too large")
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("issues"), list) or len(data["issues"]) > max_results:
            raise ValueError("Invalid Jira search response")
        return data

    def search(self, fingerprint):
        label = self.fingerprint_label(fingerprint)
        body = {"jql":f'project = "{self.project}" AND labels = "{label}" ORDER BY updated DESC',"fields":["status","resolution","updated"],"maxResults":50}
        request = urllib.request.Request(self.origin+"/rest/api/3/search/jql",data=json.dumps(body).encode(),headers={"Authorization":self.authorization,"Content-Type":"application/json","Accept":"application/json"},method="POST")
        with self.opener.open(request,timeout=10) as response:
            raw=response.read(1048577)
        if len(raw)>1048576:
            raise ValueError("Jira response too large")
        data=json.loads(raw)
        if not isinstance(data,dict) or not isinstance(data.get("issues"),list) or len(data["issues"])>50:
            raise ValueError("Invalid Jira search response")
        # A partial or malformed search is not proof that no matching issue exists.
        if data.get("nextPageToken") or data.get("isLast") is False:
            raise ValueError("Incomplete Jira search; reconciliation required")
        rows=[]
        seen=set()
        for issue in data["issues"]:
            if not isinstance(issue,dict):
                raise ValueError("Malformed Jira issue")
            key=self._validate_key(issue.get("key"))
            if key in seen:
                raise ValueError("Duplicate Jira issue identity")
            seen.add(key)
            fields=issue.get("fields") or {}
            status=(fields.get("status") or {}).get("statusCategory") or {}
            rows.append({"key":key,"done":status.get("key")=="done"})
        return rows

    def _write(self, path, body):
        request = urllib.request.Request(self.origin+path,data=json.dumps(body).encode(),headers={"Authorization":self.authorization,"Content-Type":"application/json","Accept":"application/json"},method="POST")
        with self.opener.open(request,timeout=10) as response:
            raw=response.read(1048577)
        if len(raw)>1048576:
            raise ValueError("Jira response too large")
        return json.loads(raw) if raw else {}

    @staticmethod
    def document(message):
        return {"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":message}]}]}

    def create_incident(self, fingerprint, issue_type_id, episode_marker):
        if not re.fullmatch(r"[0-9]+", issue_type_id):
            raise ValueError("Invalid Jira issue type ID")
        label=self.fingerprint_label(fingerprint)
        data=self._write("/rest/api/3/issue",{"fields":{"project":{"key":self.project},"issuetype":{"id":issue_type_id},"summary":"InfraOps incident "+label[-12:],"labels":[label,episode_marker],"description":self.document("Incident recorded by InfraOps. Episode: "+episode_marker)}})
        return self._validate_key(data.get("key"))

    def _validate_key(self, key):
        if not isinstance(key,str) or not re.fullmatch(re.escape(self.project)+r"-[0-9]+",key):
            raise ValueError("Jira issue outside enrolled project")
        return key

    def append_episode(self, key, marker, outcome, attempts):
        key=self._validate_key(key)
        if outcome not in ("resolved","escalated","superseded") or type(attempts) is not int:
            raise ValueError("Invalid outcome")
        self._write("/rest/api/3/issue/"+key+"/comment",{"body":self.document(f"InfraOps episode {marker}: {outcome}; repair attempts: {attempts}.")})

    def find_episode(self,key,marker,outcome,attempts):
        key=self._validate_key(key)
        if not isinstance(marker,str) or not re.fullmatch(r"episode-[a-f0-9]{32}",marker) or outcome not in ("resolved","escalated","superseded") or type(attempts) is not int or attempts<0:
            return False
        expected=f"InfraOps episode {marker}: {outcome}; repair attempts: {attempts}."
        identity=self._read("/rest/api/3/myself").get("accountId")
        if not isinstance(identity,str) or not identity:
            return False
        found=[]
        seen=set()
        total_seen=None
        for start in range(0,500,50):
            page=self._read("/rest/api/3/issue/"+key+"/comment?startAt="+str(start)+"&maxResults=50&orderBy=-created")
            comments,total=page.get("comments"),page.get("total")
            if not isinstance(comments,list) or len(comments)>50 or page.get("startAt")!=start or type(total) is not int or total<start+len(comments) or (total_seen is not None and total!=total_seen):
                return False
            total_seen=total
            for comment in comments:
                if not isinstance(comment,dict) or not isinstance(comment.get("id"),str) or comment["id"] in seen:
                    return False
                seen.add(comment["id"])
                if (comment.get("author") or {}).get("accountId")==identity and (comment.get("updateAuthor") or {}).get("accountId")==identity and self.text_from_document(comment.get("body"),8192)==expected:
                    found.append(comment["id"])
            if start+len(comments)==total:
                return len(found)==1
            if len(comments)!=50:
                return False
        return False

    def find_early_open(self, fingerprint):
        """BUG-253: read-only reconcile for timed-out early create. Never POST.

        Exactly one *open* fingerprint-labeled issue in the enrolled project is
        positive proof. Zero, ambiguous, or done-only matches stay fail-closed.
        """
        try:
            matches = self.search(fingerprint)
        except Exception:
            return False
        open_matches = [m for m in matches if isinstance(m, dict) and m.get("done") is False]
        if len(open_matches) != 1:
            return False
        try:
            return self._validate_key(open_matches[0].get("key"))
        except Exception:
            return False

    def find_forward_evidence(self,key,sequence,proof):
        """Read-only positive reconciliation; require original integration author."""
        key=self._validate_key(key)
        if not isinstance(sequence,str) or not re.fullmatch(r"[a-f0-9]{64}",sequence) or not isinstance(proof,dict) or proof.get("sequence")!=sequence or proof.get("independent_health") is not True or proof.get("causal_attribution") is not False:
            return False
        operations=proof.get("operations")
        if not isinstance(operations,list) or len(operations)>4:
            return False
        digest=hashlib.sha256(json.dumps(proof,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
        expected="InfraOps forward sequence "+sequence+" evidence "+digest+": independent application health confirmed; "+str(len(operations))+" acknowledged starts. Observational evidence only; no automatic replay."
        identity=self._read("/rest/api/3/myself").get("accountId")
        if not isinstance(identity,str) or not identity:
            return False
        found=set()
        total_seen=None
        for start in range(0,500,50):
            page=self._read("/rest/api/3/issue/"+key+"/comment?startAt="+str(start)+"&maxResults=50&orderBy=-created")
            comments,total=page.get("comments"),page.get("total")
            if not isinstance(comments,list) or len(comments)>50 or page.get("startAt")!=start or type(total) is not int or total<start+len(comments) or (total_seen is not None and total!=total_seen):
                return False
            total_seen=total
            for comment in comments:
                if isinstance(comment,dict) and isinstance(comment.get("id"),str) and (comment.get("author") or {}).get("accountId")==identity and (comment.get("updateAuthor") or {}).get("accountId")==identity and self.text_from_document(comment.get("body"),8192)==expected:
                    found.add(comment["id"])
            if start+len(comments)>=total:
                return len(found)==1
            if len(comments)!=50:
                return False
        return False

    def append_forward_evidence(self,key,sequence,proof):
        key=self._validate_key(key)
        if not isinstance(sequence,str) or not re.fullmatch(r"[a-f0-9]{64}",sequence):
            raise ValueError("Invalid sequence")
        if not isinstance(proof,dict) or proof.get("sequence")!=sequence or proof.get("independent_health") is not True or proof.get("causal_attribution") is not False:
            raise ValueError("Invalid forward evidence")
        contract=proof.get("contract_sha256")
        operations=proof.get("operations")
        if not isinstance(contract,str) or not re.fullmatch(r"[a-f0-9]{64}",contract) or not isinstance(operations,list) or len(operations)>4:
            raise ValueError("Invalid forward contract")
        seen=set()
        for op in operations:
            if not isinstance(op,dict) or set(op)!={"dispatch_id","target","status"} or op["status"]!="application_verified" or not isinstance(op["dispatch_id"],str) or not re.fullmatch(r"[a-f0-9]{64}",op["dispatch_id"]) or op["dispatch_id"] in seen or not isinstance(op["target"],str) or not re.fullmatch(r"(?:service|docker):[A-Za-z0-9_.-]{1,128}",op["target"]):
                raise ValueError("Invalid operation")
            seen.add(op["dispatch_id"])
        digest=hashlib.sha256(json.dumps(proof,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
        message="InfraOps forward sequence "+sequence+" evidence "+digest+": independent application health confirmed; "+str(len(operations))+" acknowledged starts. Observational evidence only; no automatic replay."
        self._write("/rest/api/3/issue/"+key+"/comment",{"body":self.document(message)})

    def append_multi_audit(self,key,audit,digest):
        key=self._validate_key(key)
        if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
            raise ValueError("Invalid audit digest")
        raw=json.dumps(audit,sort_keys=True,separators=(",",":"),allow_nan=False)
        if hashlib.sha256(raw.encode()).hexdigest()!=digest or len(raw)>32768:
            raise ValueError("Audit identity mismatch")
        if not re.fullmatch(r"[a-f0-9]{64}",audit["plan_id"]) or audit.get("authority")!="none" or audit.get("automatic_replay") is not False:
            raise ValueError("Invalid audit")
        events=audit["events"]
        if not isinstance(events,list) or not 1<=len(events)<=128:
            raise ValueError("Invalid events")
        states={"claimed","applying","verifying","rolling_back","rollback_blocked","rollback_uncertain","rollback_unverified","step_restored","rolled_back","blocked","stopped","precondition_changed","write_uncertain","verification_unknown","step_verified","verified"}
        if audit["state"] not in states:
            raise ValueError("Invalid state")
        lines=[]
        for event in events:
            if type(event["step"]) is not int or not -1<=event["step"]<=4 or event["state"] not in states:
                raise ValueError("Invalid event")
            lines.append(str(event["step"])+":"+event["state"])
        message="InfraOps multi-step "+audit["plan_id"]+" audit "+digest+": "+audit["state"]+"; "+", ".join(lines)+". Observational evidence only; no automatic replay."
        self._write("/rest/api/3/issue/"+key+"/comment",{"body":self.document(message)})

    def find_multi_audit(self,key,plan_id,digest):
        """Read-only positive reconciliation; require original integration author."""
        key=self._validate_key(key)
        if not all(isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v) for v in (plan_id,digest)):
            raise ValueError("Invalid audit identity")
        prefix="InfraOps multi-step "+plan_id+" audit "+digest+": "
        identity=self._read("/rest/api/3/myself").get("accountId")
        if not isinstance(identity,str) or not identity:
            return False
        found=set()
        total_seen=None
        for start in range(0,500,50):
            page=self._read("/rest/api/3/issue/"+key+"/comment?startAt="+str(start)+"&maxResults=50&orderBy=-created")
            comments,total=page.get("comments"),page.get("total")
            if not isinstance(comments,list) or len(comments)>50 or page.get("startAt")!=start or type(total) is not int or total<start+len(comments) or (total_seen is not None and total!=total_seen):
                return False
            total_seen=total
            for comment in comments:
                if isinstance(comment,dict) and isinstance(comment.get("id"),str) and (comment.get("author") or {}).get("accountId")==identity and (comment.get("updateAuthor") or {}).get("accountId")==identity:
                    body=self.text_from_document(comment.get("body"),8192)
                    if body.startswith(prefix) and body.endswith("Observational evidence only; no automatic replay."):
                        found.add(comment["id"])
            if start+len(comments)>=total:
                return len(found)==1
            if len(comments)!=50:
                return False
        return False

    def _read(self, path):
        request=urllib.request.Request(self.origin+path,headers={"Authorization":self.authorization,"Accept":"application/json"},method="GET")
        with self.opener.open(request,timeout=10) as response:
            raw=response.read(1048577)
        if len(raw)>1048576:
            raise ValueError("Jira response too large")
        return json.loads(raw)

    @staticmethod
    def text_from_document(doc, limit=4000):
        chunks=[]
        stack=[doc]
        remaining=limit
        visited=0
        while stack and remaining>0 and visited<2000:
            node=stack.pop()
            visited+=1
            if not isinstance(node,dict):
                continue
            if node.get("type")=="text" and isinstance(node.get("text"),str):
                text=node["text"][:remaining]
                chunks.append(text)
                remaining-=len(text)+1
            children=node.get("content")
            if isinstance(children,list):
                stack.extend(reversed(children[:200]))
        return " ".join(chunks)[:limit]

    def read_resolution(self,key):
        key=self._validate_key(key)
        data=self._read("/rest/api/3/issue/"+key+"?fields=description,status,resolution")
        fields=data.get("fields") or {}
        if ((fields.get("status") or {}).get("statusCategory") or {}).get("key")!="done":
            return None
        comments=self._read("/rest/api/3/issue/"+key+"/comment?maxResults=10&orderBy=-created")
        return {"key":key,"description":self.text_from_document(fields.get("description")),
                "comments":[self.text_from_document(c.get("body"),1000) for c in comments.get("comments",[])[:5] if isinstance(c,dict)]}

    def close_verified_incident(self,key,transition_id):
        """Use only the explicitly enrolled workflow transition to a Done category."""
        key=self._validate_key(key)
        if not isinstance(transition_id,str) or not re.fullmatch(r"[0-9]+",transition_id):
            raise ValueError("Invalid Jira transition ID")
        issue=self._read("/rest/api/3/issue/"+key+"?fields=status")
        category=((issue.get("fields",{}).get("status") or {}).get("statusCategory") or {}).get("key")
        if category=="done":
            return "already_done"
        transitions=self._read("/rest/api/3/issue/"+key+"/transitions").get("transitions",[])
        allowed=[t for t in transitions if t.get("id")==transition_id and ((t.get("to") or {}).get("statusCategory") or {}).get("key")=="done"]
        if len(allowed)!=1:
            return "transition_unavailable"
        self._write("/rest/api/3/issue/"+key+"/transitions",{"transition":{"id":transition_id}})
        issue=self._read("/rest/api/3/issue/"+key+"?fields=status")
        if ((issue.get("fields",{}).get("status") or {}).get("statusCategory") or {}).get("key")!="done":
            return "unverified"
        return "closed"


    def reopen_recurring_incident(self,key,transition_id):
        """Reopen only a closed issue through an explicitly enrolled transition."""
        key=self._validate_key(key)
        if not isinstance(transition_id,str) or not re.fullmatch(r"[0-9]+",transition_id):
            raise ValueError("Invalid Jira reopen transition ID")
        path="/rest/api/3/issue/"+key
        def category():
            issue=self._read(path+"?fields=status")
            return ((issue.get("fields",{}).get("status") or {}).get("statusCategory") or {}).get("key")
        current=category()
        if current in ("new","indeterminate"):
            return "already_open"
        if current!="done":
            return "unverified"
        transitions=self._read(path+"/transitions").get("transitions",[])
        allowed=[t for t in transitions if t.get("id")==transition_id and ((t.get("to") or {}).get("statusCategory") or {}).get("key") in ("new","indeterminate")]
        if len(allowed)!=1:
            return "transition_unavailable"
        self._write(path+"/transitions",{"transition":{"id":transition_id}})
        return "reopened" if category() in ("new","indeterminate") else "unverified"


def jira_probe(enrolled_endpoint, enrolled_project):
    def probe(profile):
        if profile["endpoint"].rstrip("/") != enrolled_endpoint.rstrip("/") or profile["project"] != enrolled_project:
            return False
        client=JiraHistory(enrolled_endpoint,enrolled_project,profile["email"],profile["token"])
        project=client._read("/rest/api/3/project/"+enrolled_project)
        return project.get("key")==enrolled_project
    return probe
