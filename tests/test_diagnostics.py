import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'source'))

from diagnostics import STAGES, parse_event, tls_server_name, validate_host  # noqa: E402
from messages import family_result, make_report, overall_result, tr  # noqa: E402


def empty_states():
    return {stage: ('pending', 'none') for stage in STAGES}


class HostValidationTests(unittest.TestCase):
    def test_accepts_ascii_hostname_and_ip_literals(self):
        self.assertIsNone(validate_host('example.com'))
        self.assertIsNone(validate_host('example.com.'))
        self.assertEqual(validate_host('192.0.2.1').version, 4)
        self.assertEqual(validate_host('2001:db8::1').version, 6)

    def test_rejects_urls_unicode_and_ambiguous_numeric_hosts(self):
        for value in ('https://example.com', 'münich.example', '127.1', '0x7f000001'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_host(value)

    def test_normalizes_tls_identity_for_trailing_dot_and_ip_literals(self):
        self.assertEqual(tls_server_name('example.com.'), 'example.com')
        self.assertEqual(tls_server_name('2001:0db8::1'), '2001:db8::1')


class ProtocolTests(unittest.TestCase):
    def test_accepts_normalized_event(self):
        event = {'family': 'ipv4', 'phase': 'tcp', 'status': 'failure', 'detail': 'refused'}
        self.assertEqual(parse_event(json.dumps(event)), event)

    def test_rejects_unknown_fields(self):
        event = {'family': 'ipv4', 'phase': 'tcp', 'status': 'failure',
                 'detail': 'refused', 'message': 'raw error'}
        with self.assertRaises(ValueError):
            parse_event(json.dumps(event))


class ResultTests(unittest.TestCase):
    def test_global_timeout_during_route_is_not_reported_unavailable(self):
        states = empty_states()
        states[('ipv4', 'address')] = ('success', 'public')
        states[('ipv4', 'route')] = ('timeout', 'none')
        states[('ipv4', 'tcp')] = ('skipped', 'none')
        states[('ipv4', 'tls')] = ('skipped', 'none')
        self.assertEqual(family_result(states, 'ipv4'), 'timeout')

    def test_successful_connection_after_route_timeout_is_partial(self):
        states = empty_states()
        states[('ipv4', 'address')] = ('success', 'public')
        states[('ipv4', 'route')] = ('timeout', 'none')
        states[('ipv4', 'tcp')] = ('success', 'none')
        states[('ipv4', 'tls')] = ('success', 'none')
        self.assertEqual(family_result(states, 'ipv4'), 'partial')

    def test_ipv4_only_success_remains_partial(self):
        states = empty_states()
        states[('global', 'dns')] = ('success', 'none')
        states[('ipv4', 'address')] = ('success', 'public')
        states[('ipv4', 'route')] = ('success', 'none')
        states[('ipv4', 'tcp')] = ('success', 'none')
        states[('ipv4', 'tls')] = ('success', 'none')
        states[('ipv6', 'address')] = ('unavailable', 'absent')
        for phase in ('route', 'tcp', 'tls'):
            states[('ipv6', phase)] = ('skipped', 'none')
        self.assertEqual(overall_result(states), 'partial')

    def test_report_contains_no_destination_identifiers(self):
        report = make_report(empty_states(), 443, True, 'failure')
        for forbidden in ('example.com', '192.0.2.1', 'eth0',
                          'CERTIFICATE_VERIFY_FAILED', '[Errno 111]'):
            self.assertNotIn(forbidden, report)
        self.assertIn('443', report)


class LocalizationTests(unittest.TestCase):
    def test_language_environment_selects_italian_and_english(self):
        with patch.dict(os.environ, {'LANGUAGE': 'it_IT:en', 'LC_ALL': '',
                                     'LC_MESSAGES': '', 'LANG': ''}, clear=True):
            self.assertEqual(tr('start'), 'Avvia diagnosi')
        with patch.dict(os.environ, {'LANGUAGE': '', 'LC_ALL': '',
                                     'LC_MESSAGES': 'en_US.UTF-8', 'LANG': ''}, clear=True):
            self.assertEqual(tr('start'), 'Start diagnostics')


if __name__ == '__main__':
    unittest.main()
