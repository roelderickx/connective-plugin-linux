"""Tests for opt-in, redacted diagnostic logging.

Run from the repository root with: python3 -m unittest discover -s test -v
"""

import json
import os
import unittest
from unittest.mock import patch

# Import the backend module without running main(). The backend pulls in
# tkinter and pyscard at import time, which are available in the test env.
import importlib.util

BACKEND_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'connective-backend.py',
)
_spec = importlib.util.spec_from_file_location('connective_backend', BACKEND_PATH)
backend = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(backend)

REDACTED = backend.REDACTED
OMITTED = backend.OMITTED
SENSITIVE_KEYS = backend.SENSITIVE_KEYS
debug_enabled = backend.debug_enabled
redact_native_message = backend.redact_native_message


class DebugEnabledTests(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_disabled_by_default(self):
        self.assertFalse(debug_enabled())

    def test_explicit_opt_in_values(self):
        for value in ('1', 'true', 'YES', ' on '):
            with self.subTest(value=value), patch.dict(os.environ, {'CONNECTIVE_DEBUG': value}):
                self.assertTrue(debug_enabled())

    def test_other_values_stay_off(self):
        for value in ('', '0', 'false', 'maybe'):
            with self.subTest(value=value), patch.dict(os.environ, {'CONNECTIVE_DEBUG': value}):
                self.assertFalse(debug_enabled())


class RedactionTests(unittest.TestCase):
    def test_request_secrets_are_masked_but_structure_survives(self):
        payload = json.dumps({
            'cmd': 'COMPUTE_AUTHENTICATION',
            'reader': 'Alcor Micro AU9540 00 00',
            'activationToken': 'one-time-secret',
        })
        result = json.loads(redact_native_message(payload))
        self.assertEqual(result['cmd'], 'COMPUTE_AUTHENTICATION')
        self.assertIn('Alcor', result['reader'])
        self.assertEqual(result['activationToken'], REDACTED)

    def test_hash_length_is_kept_but_value_is_dropped(self):
        payload = json.dumps({'hash': 'deadbeef'})
        result = json.loads(redact_native_message(payload))
        self.assertEqual(result['hash'], '<hash:8>')
        self.assertNotIn('deadbeef', redact_native_message(payload))

    def test_identity_and_signature_data_are_masked(self):
        payload = json.dumps({
            'data': '0123456789abcdef',
            'signature': 'cafebabe',
            'valid': True,
            'pinValid': True,
            'pinRemainingAttempts': 2,
        })
        result = json.loads(redact_native_message(payload))
        self.assertEqual(result['data'], REDACTED)
        self.assertEqual(result['signature'], REDACTED)
        self.assertTrue(result['valid'])
        self.assertTrue(result['pinValid'])
        self.assertEqual(result['pinRemainingAttempts'], 2)

    def test_nested_and_listed_values_are_redacted(self):
        payload = json.dumps({
            'items': [{'signature': 'abc', 'label': 'ok'}, {'data': 'xyz'}],
            'nested': {'activationToken': '1234', 'available': True},
        })
        result = json.loads(redact_native_message(payload))
        self.assertEqual(result['items'][0]['signature'], REDACTED)
        self.assertEqual(result['items'][0]['label'], 'ok')
        self.assertEqual(result['items'][1]['data'], REDACTED)
        self.assertEqual(result['nested']['activationToken'], REDACTED)
        self.assertTrue(result['nested']['available'])

    def test_unparseable_payload_is_not_echoed(self):
        self.assertEqual(redact_native_message('truncated-secret-payload'), OMITTED)
        self.assertNotIn('secret', redact_native_message('truncated-secret-payload'))

    def test_every_sensitive_key_is_covered_case_insensitively(self):
        payload = json.dumps({key: 'value' for key in SENSITIVE_KEYS})
        result = json.loads(redact_native_message(payload))
        self.assertTrue(all(value == REDACTED for value in result.values()))

    def test_no_sensitive_value_survives_in_serialized_output(self):
        payload = json.dumps({'cmd': 'READ_FILE', 'data': 'FACEFEED', 'activationToken': 's3cr3t'})
        output = redact_native_message(payload)
        self.assertNotIn('FACEFEED', output)
        self.assertNotIn('s3cr3t', output)


class LogFunctionTests(unittest.TestCase):
    def _capture(self, message, env):
        import io
        buf = io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(backend.sys, 'stderr', buf):
            backend.log(message)
        return buf.getvalue()

    def test_nothing_is_logged_by_default(self):
        self.assertEqual(self._capture('IN {"cmd": "GET_INFO"}', {}), '')

    def test_in_payload_is_redacted(self):
        out = self._capture('IN {"activationToken": "s3cr3t", "cmd": "GET_INFO"}',
                            {'CONNECTIVE_DEBUG': '1'})
        self.assertIn('<redacted>', out)
        self.assertNotIn('s3cr3t', out)
        self.assertTrue(out.startswith('IN '))

    def test_out_payload_is_redacted(self):
        out = self._capture('OUT {"data": "FACEFEED"}', {'CONNECTIVE_DEBUG': '1'})
        self.assertIn('<redacted>', out)
        self.assertNotIn('FACEFEED', out)
        self.assertTrue(out.startswith('OUT '))

    def test_plain_text_is_written_verbatim(self):
        out = self._capture('Card applet version: 1a', {'CONNECTIVE_DEBUG': '1'})
        self.assertEqual(out, 'Card applet version: 1a\n')


if __name__ == '__main__':
    unittest.main()