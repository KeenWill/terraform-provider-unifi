import email.message
import io
import os
import unittest
import urllib.request
from unittest.mock import Mock, patch

import lab


class AcceptanceEvidenceTests(unittest.TestCase):
    def test_readiness_bypasses_environment_https_proxy(self):
        class ResponseHandler(urllib.request.HTTPSHandler):
            def https_open(self, request):
                endpoints.append(request.host)
                response = io.BytesIO(b'{"data": [{"version": "11.0.99"}]}')
                response.code = 200
                response.msg = "OK"
                response.info = email.message.Message
                return response

        endpoints = []
        with (
            patch.dict(os.environ, {"https_proxy": "http://proxy.invalid:8080"}, clear=True),
            patch("lab.urllib.request.HTTPSHandler", ResponseHandler),
        ):
            lab.wait_ready(
                "https://127.0.0.1:8443",
                {"api_key": "fixture"},
                "11.0.99",
                Mock(poll=Mock(return_value=None)),
                1,
            )
        self.assertEqual(endpoints, ["127.0.0.1:8443"])

    def test_empty_or_skipped_selection_cannot_certify_controller(self):
        for output in [
            "",
            "ok package 0.1s [no tests to run]",
            '{"Action":"skip","Test":"TestAccExample"}\n{"Action":"pass","Package":"p"}',
        ]:
            with self.assertRaisesRegex(RuntimeError, "passed no TestAcc|skipped required tests"):
                lab.verify_acceptance_output(output)

    def test_mixed_pass_and_version_skip_does_not_certify_upgrade(self):
        output = "\n".join(
            [
                '{"Action":"pass","Test":"TestAccNetwork"}',
                '{"Action":"skip","Test":"TestAccVersionGuardedResource"}',
            ]
        )
        with self.assertRaisesRegex(RuntimeError, "skipped required tests"):
            lab.verify_acceptance_output(output)

    def test_requires_an_actual_named_acceptance_pass(self):
        output = "\n".join(
            [
                '{"Action":"pass","Test":"TestUnit"}',
                '{"Action":"pass","Test":"TestAccExample"}',
                '{"Action":"pass","Package":"p"}',
            ]
        )
        self.assertEqual(["TestAccExample"], lab.verify_acceptance_output(output))


if __name__ == "__main__":
    unittest.main()
