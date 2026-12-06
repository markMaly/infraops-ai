import io
import unittest
import urllib.error
from unittest.mock import Mock,MagicMock
from resolver.monitoring_direct_health import monitoring_direct_health,MONITORING_DIRECT_ENDPOINTS

class DirectMonitoringHealthTests(unittest.TestCase):
    def response(self,service,body,status=200,url=None):
        opener=Mock()
        response=MagicMock()
        response.__enter__.return_value=response
        response.geturl.return_value=url or MONITORING_DIRECT_ENDPOINTS[service][0]
        response.status=status
        response.read.return_value=body
        opener.open.return_value=response
        return opener

    def test_exact_readiness_contracts(self):
        for service,body in (("prometheus",b"Prometheus Server is Ready.\n"),("loki",b"ready\n"),("alloy",b"Alloy is ready."),("grafana",b'{"database":"ok"}')):
            with self.subTest(service=service):
                opener=self.response(service,body)
                result=monitoring_direct_health(service,opener,clock=lambda:100)
                self.assertEqual(result,{"status":"healthy","sample_time":100,"source":"direct_readiness","authority":"none"})
                request=opener.open.call_args.args[0]
                self.assertEqual(request.full_url,MONITORING_DIRECT_ENDPOINTS[service][0])
                self.assertEqual(request.get_method(),"GET")
                self.assertEqual(opener.open.call_args.kwargs["timeout"],3)

    def test_invalid_or_unexpected_body_never_healthy(self):
        for service,body in (("grafana",b'{"database":"failed"}'),("grafana",b'not-json'),("loki",b"not ready"),("prometheus",b"x"*4097),("alloy",b"\xff")):
            with self.subTest(service=service):
                self.assertEqual(monitoring_direct_health(service,self.response(service,body))["status"],"unknown")

    def test_redirect_and_unknown_service_never_authorize(self):
        opener=self.response("loki",b"ready",url="http://other/ready")
        self.assertEqual(monitoring_direct_health("loki",opener)["status"],"unknown")
        opener.reset_mock()
        self.assertEqual(monitoring_direct_health("arbitrary",opener)["status"],"unknown")
        opener.open.assert_not_called()

    def test_only_exact_origin_503_is_negative_readiness(self):
        url=MONITORING_DIRECT_ENDPOINTS["loki"][0]
        for code,origin,expected in ((503,url,"unhealthy"),(401,url,"unknown"),(302,url,"unknown"),(503,"http://other/ready","unknown")):
            opener=Mock()
            opener.open.side_effect=urllib.error.HTTPError(origin,code,"error",{},io.BytesIO())
            self.assertEqual(monitoring_direct_health("loki",opener)["status"],expected)

    def test_transport_timeout_is_unknown(self):
        opener=Mock()
        opener.open.side_effect=TimeoutError
        self.assertEqual(monitoring_direct_health("prometheus",opener),{"status":"unknown","authority":"none"})

    def test_definite_tcp_refusal_is_unhealthy_for_all_monitoring(self):
        for service in MONITORING_DIRECT_ENDPOINTS:
            opener=Mock()
            opener.open.side_effect=urllib.error.URLError(ConnectionRefusedError())
            with self.subTest(service=service):
                result=monitoring_direct_health(service,opener,clock=lambda:50)
                self.assertEqual(result,{"status":"unhealthy","sample_time":50,"source":"direct_readiness","authority":"none"})
