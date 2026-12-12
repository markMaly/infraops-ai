import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute

class PoECandidateTests(unittest.TestCase):
    def test_ambiguous_write_never_replayed(self):
        with tempfile.TemporaryDirectory() as d:
            spec=dict(switch="crs328",port="ether10",endpoint="ap1",identity="crs328",object_id="*A1",role="access",physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
            evidence=dict(spec,protected=False,endpoint_mapped=True,disabled=False,poe_out="auto-on",application_healthy=False,overload=False,observed=100)
            apply=Mock(side_effect=TimeoutError)
            args=dict(observe=lambda _:evidence,admit=lambda *_:True,apply=apply,verify=Mock(),clock=lambda:100)
            path=Path(d)/"db"
            self.assertEqual(poe_candidate_execute(path,spec,"a"*64,**args),"uncertain")
            self.assertEqual(poe_candidate_execute(path,spec,"b"*64,**args),"blocked")
            apply.assert_called_once()
    def test_protected_port_never_written(self):
        with tempfile.TemporaryDirectory() as d:
            spec=dict(switch="crs328",port="ether10",endpoint="ap1",identity="crs328",object_id="*A1",role="access",physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
            apply=Mock()
            result=poe_candidate_execute(Path(d)/"db",spec,"a"*64,observe=lambda _:dict(spec,protected=True,observed=100),admit=lambda *_:True,apply=apply,verify=Mock(),clock=lambda:100)
            self.assertEqual(result,"blocked")
            apply.assert_not_called()
