import unittest
import json
from unittest.mock import Mock,patch
from urllib.parse import urlsplit,parse_qs
from resolver.native_health_checker import classify,validate,check

def profile(kind,roles):
    return {"kind":kind,"origin":"https://metrics.example","accepted":True,"capacity_limit":85 if kind=="plex" else None,"series":[{"role":r,"labels":({"job":"infraops-nas","device":"nas","resource":"pool" if r in ("pool","capacity") else "disk"} if kind=="plex" else {"job":"health","instance":str(i)})} for i,r in enumerate(roles)]}

class NativeCheckerTests(unittest.TestCase):
    def test_storage_inventory_and_capacity(self):
        c=profile("plex",["pool","capacity","disk"])
        self.assertEqual(classify(c,[(1,100),(70,100),(1,100)],110),"healthy")
        for values in ([1,85,1],[1,70,0],[0,70,1]):
            self.assertEqual(classify(c,[(v,100) for v in values],110),"blocked")
        c["series"].pop()
        with self.assertRaises(ValueError):validate(c)
    def test_fibaro_dependencies_veto(self):
        c=profile("fibaro",["dependency","dependency","application"])
        self.assertEqual(classify(c,[(1,100),(1,100),(0,100)],110),"dependencies_healthy_qa_failed")
        self.assertEqual(classify(c,[(1,100),(0,100),(0,100)],110),"blocked")
        self.assertEqual(classify(c,[(1,100),(1,100),(1,100)],110),"healthy")
    def test_wan_requires_backup_and_management(self):
        c=profile("wan",["primary"]*3+["backup"]*3+["client","management","backup_route"])
        def state(values):
            return classify(c,[(v,100) for v in values],110)
        self.assertEqual(state([0]*3+[1]*3+[0,1,0]),"primary_failed_backup_healthy_client_failed")
        self.assertEqual(state([0]*3+[1]*3+[1,1,1]),"client_healthy_backup_active")
        self.assertEqual(state([0]*3+[1]*3+[0,0,0]),"blocked")
        self.assertEqual(state([0]*3+[1]*3+[1,1,0]),"blocked")
    def test_stale_skew_and_duplicates(self):
        c=profile("fibaro",["dependency","application"])
        self.assertEqual(classify(c,[(1,20),(0,100)],110),"blocked")
        self.assertEqual(classify(c,[(1,65),(0,100)],110),"blocked")
        c["series"][1]["labels"]=c["series"][0]["labels"]
        with self.assertRaises(ValueError):validate(c)
    def test_failed_transport_blocks(self):
        c=profile("fibaro",["dependency","application"])
        def fail(*args):
            raise TimeoutError()
        self.assertEqual(check(c,fail,lambda:110),"blocked")

    def test_exact_prometheus_query_and_response(self):
        from resolver.native_health_checker import read_series
        spec=profile("fibaro",["dependency","application"])["series"][0]
        labels=spec["labels"]
        rows=[{"metric":dict(labels,infraops_sample=tag),"value":[110,value]} for tag,value in (("value","1"),("timestamp","100"))]
        payload={"status":"success","data":{"resultType":"vector","result":rows}}
        response=Mock()
        response.__enter__=Mock(return_value=response)
        response.__exit__=Mock(return_value=False)
        response.read.return_value=json.dumps(payload).encode()
        with patch("urllib.request.build_opener") as factory:
            opener=factory.return_value
            opener.open.return_value=response
            self.assertEqual(read_series("https://metrics.example",spec,110),(1,100))
            url=urlsplit(opener.open.call_args.args[0])
            self.assertEqual(url.path,"/api/v1/query")
            query=parse_qs(url.query)
            self.assertIn('probe_success{instance="0",job="health"}',query["query"][0])
            self.assertIn("timestamp(",query["query"][0])
            self.assertEqual(query["time"],["110"])
            for bad in ({"status":"error"}, {"status":"success","data":{"resultType":"matrix","result":rows}}, {"status":"success","data":{"resultType":"vector","result":rows[:1]}}, {"status":"success","data":{"resultType":"vector","result":[rows[0],rows[0]]}}, {"status":"success","data":{"resultType":"vector","result":[dict(rows[0],metric=dict(rows[0]["metric"],instance="wrong")),rows[1]]}}):
                response.read.return_value=json.dumps(bad).encode()
                with self.assertRaises(ValueError):
                    read_series("https://metrics.example",spec,110)
            response.read.return_value=b"x"*32769
            with self.assertRaises(ValueError):
                read_series("https://metrics.example",spec,110)
    def test_invalid_profiles_are_rejected(self):
        c=profile("fibaro",["dependency","application"])
        for bad in ({},dict(c,accepted=False),dict(c,origin="http://metrics.example"),dict(c,origin="https://metrics.example/path"),dict(c,origin="https://user:pw@metrics.example"),dict(c,kind="other"),dict(c,series=[]),dict(c,capacity_limit=90),dict(c,series=[{"role":"invalid","labels":{}}]),dict(c,series=[{"role":"dependency","labels":{"job":"bad job","instance":"a"}}]),profile("fibaro",["dependency","application","application"]),profile("wan",["primary","backup","client","management","backup_route"])):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                validate(bad)
        c=profile("plex",["pool","capacity","disk"])
        c["series"][0]["labels"]["job"]="wrong"
        with self.assertRaises(ValueError):
            validate(c)
        c=profile("plex",["pool","capacity","disk"])
        c["series"][1]["labels"]["resource"]="different"
        with self.assertRaises(ValueError):
            validate(c)
    def test_nonfinite_future_and_nonbinary_samples_block(self):
        c=profile("fibaro",["dependency","application"])
        for samples in ([],[None,(0,100)],[(True,100),(0,100)],[(1,111),(0,100)],[(1,float("nan")),(0,100)],[(2,100),(0,100)]):
            self.assertEqual(classify(c,samples,110),"blocked")
        self.assertEqual(check(c,lambda origin,s,now:(1,now),lambda:110),"healthy")
    def test_private_configuration_and_cli(self):
        import os
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from resolver.native_health_checker import load_config,main
        c=profile("fibaro",["dependency","application"])
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config"
            p.write_text(json.dumps(c))
            p.chmod(0o600)
            real=os.fstat
            def owned(fd):
                return SimpleNamespace(st_mode=real(fd).st_mode,st_uid=0)
            with patch("os.fstat",side_effect=owned):
                self.assertEqual(load_config(p),c)
                p.chmod(0o644)
                with self.assertRaises(ValueError):
                    load_config(p)
            link=Path(d)/"link"
            link.symlink_to(p)
            with self.assertRaises(OSError):
                load_config(link)
        with patch("os.geteuid",return_value=0),patch("sys.argv",["checker"]),patch("resolver.native_health_checker.load_config",return_value=c),patch("resolver.native_health_checker.check",return_value="healthy"),patch("builtins.print") as output:
            self.assertEqual(main(),0)
            output.assert_called_once_with("healthy")
        with patch("os.geteuid",return_value=0),patch("sys.argv",["checker"]),patch("resolver.native_health_checker.load_config",side_effect=ValueError),patch("builtins.print") as output:
            self.assertEqual(main(),1)
            output.assert_called_once_with("blocked")
        with patch("os.geteuid",return_value=1000):
            self.assertEqual(main(),1)


    def test_mixed_replica_evidence_rejected(self):
        import io
        from resolver.native_health_checker import read_series
        spec=profile("fibaro",["dependency","application"])["series"][0]
        rows=[{"metric":dict(spec["labels"],infraops_sample=tag,replica=replica),"value":[110,value]} for tag,replica,value in (("value","a","1"),("timestamp","b","100"))]
        with patch("urllib.request.build_opener") as factory:
            factory.return_value.open.return_value=io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode())
            with self.assertRaises(ValueError):
                read_series("https://metrics.example",spec,110)

    def test_oversized_config_and_fifo_rejected(self):
        import os
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from resolver.native_health_checker import load_config
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config"
            p.write_text(json.dumps(profile("fibaro",["dependency","application"]))+" "*16385)
            p.chmod(0o600)
            real=os.fstat
            with patch("os.fstat",side_effect=lambda fd:SimpleNamespace(st_mode=real(fd).st_mode,st_uid=0)):
                with self.assertRaises(ValueError):
                    load_config(p)
                fifo=Path(d)/"fifo"
                os.mkfifo(fifo,0o600)
                with self.assertRaises(ValueError):
                    load_config(fifo)
