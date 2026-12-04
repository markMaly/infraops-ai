import unittest
from unittest.mock import Mock
from resolver.troubleshooting import diagnostic_loop,parse_diagnostic_choice,troubleshooting_enrollment

class TroubleshootingTests(unittest.TestCase):
    def test_adaptive_selection_and_finish(self):
        checks={k:Mock(return_value={"status":"unknown"}) for k in ("service_state","dns_udp","dns_dot")}
        choose=Mock(side_effect=['{"next_check":"dns_dot"}','{"next_check":"finish"}'])
        result=diagnostic_loop(checks,choose)
        self.assertEqual([x["check"] for x in result["observations"]],["service_state","dns_dot"])
        self.assertEqual(result["reason"],"model_finished")
        checks["dns_udp"].assert_not_called()
    def test_injected_choice_cannot_write_or_repeat(self):
        checks={k:Mock(return_value={"status":"healthy","secret":"private","command":"reboot"}) for k in ("service_state","dns_udp","dns_dot")}
        choose=Mock(side_effect=['{"next_check":"reboot"}','{"next_check":"service_state"}'])
        result=diagnostic_loop(checks,choose)
        self.assertEqual(len(result["observations"]),3)
        self.assertNotIn("private",str(result))
        for check in checks.values():
            check.assert_called_once()
    def test_budget_and_failure(self):
        checks={k:Mock(side_effect=TimeoutError) for k in ("service_state","dns_udp","dns_dot")}
        result=diagnostic_loop(checks,limit=1)
        self.assertEqual(result["reason"],"step_budget")
        self.assertEqual(result["observations"][0]["status"],"unknown")
        checks["dns_udp"].assert_not_called()
    def test_deadline_prevents_new_call(self):
        callback=Mock()
        result=diagnostic_loop({"application":callback},clock=Mock(side_effect=[0,61]))
        self.assertEqual(result["reason"],"time_budget")
        callback.assert_not_called()
    def test_strict_choice(self):
        for value in ('{"next_check":"dns_udp","args":{}}','["dns_udp"]','not json','{"next_check":"write"}'):
            self.assertIsNone(parse_diagnostic_choice(value,["dns_udp"]))
    def test_registration_rejects_unknown(self):
        self.assertEqual(troubleshooting_enrollment([{"instance":"dns1","checks":["dns_udp"]}]),{"dns1":("dns_udp",)})
        with self.assertRaises(ValueError):
            troubleshooting_enrollment([{"instance":"dns1","checks":["shell"]}])
        with self.assertRaises(ValueError):
            diagnostic_loop({"shell":Mock()})
