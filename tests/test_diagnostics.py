import io
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'source'))

import diagnostics  # noqa: E402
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
        states[('ipv4', 'cert')] = ('skipped', 'none')
        self.assertEqual(family_result(states, 'ipv4'), 'timeout')

    def test_successful_connection_after_route_timeout_is_partial(self):
        states = empty_states()
        states[('ipv4', 'address')] = ('success', 'public')
        states[('ipv4', 'route')] = ('timeout', 'none')
        states[('ipv4', 'tcp')] = ('success', 'none')
        states[('ipv4', 'tls')] = ('success', 'none')
        states[('ipv4', 'cert')] = ('success', 'none')
        self.assertEqual(family_result(states, 'ipv4'), 'partial')

    def test_ipv4_only_success_remains_partial(self):
        states = empty_states()
        states[('global', 'dns')] = ('success', 'none')
        states[('ipv4', 'address')] = ('success', 'public')
        states[('ipv4', 'route')] = ('success', 'none')
        states[('ipv4', 'tcp')] = ('success', 'none')
        states[('ipv4', 'tls')] = ('success', 'none')
        states[('ipv4', 'cert')] = ('success', 'none')
        states[('ipv6', 'address')] = ('unavailable', 'absent')
        for phase in ('route', 'tcp', 'tls', 'cert'):
            states[('ipv6', phase)] = ('skipped', 'none')
        self.assertEqual(overall_result(states), 'partial')

    def test_report_contains_no_destination_identifiers(self):
        report = make_report(empty_states(), 443, True, 'failure')
        for forbidden in ('example.com', '192.0.2.1', 'eth0',
                          'CERTIFICATE_VERIFY_FAILED', '[Errno 111]'):
            self.assertNotIn(forbidden, report)
        self.assertIn('443', report)


def run_and_capture(function, *args):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        function(*args)
    return [json.loads(line) for line in buffer.getvalue().splitlines()]


class FakeResolver:
    """Local UDP DNS server answering with a fixed rcode and answer count."""

    def __init__(self, host='127.0.0.1', rcode=0, answers=1, respond=True):
        self.rcode, self.answers, self.respond = rcode, answers, respond
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.2)
        self.stop = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(512)
            except OSError:
                continue
            if self.respond:
                header = struct.pack('!HHHHHH', struct.unpack('!H', data[:2])[0],
                                     0x8180 | self.rcode, 1, self.answers, 0, 0)
                self.sock.sendto(header + data[12:], peer)

    def close(self):
        self.stop = True
        self.thread.join()
        self.sock.close()


class DnsQueryTests(unittest.TestCase):
    def test_query_has_expected_header_and_name(self):
        packet = diagnostics.dns_query('www.example.com.', 28, 0x1234)
        self.assertEqual(struct.unpack('!HHHHHH', packet[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertEqual(packet[12:], b'\x03www\x07example\x03com\x00' + struct.pack('!HH', 28, 1))


class CompareResolverTests(unittest.TestCase):
    def compare(self, resolvers, system_answered):
        # The fake servers listen on random ports; redirect port 53 to them.
        real_connect = socket.socket.connect
        ports = {str(address): server.sock.getsockname()[1] for address, server in resolvers}

        class Patched(socket.socket):
            def connect(self, address):
                return real_connect(self, (address[0], ports.get(address[0], address[1])))

        addresses = [address for address, _ in resolvers]
        from unittest.mock import patch
        with patch.object(diagnostics.socket, 'socket', Patched):
            return run_and_capture(diagnostics.compare_resolvers, 'example.com', addresses, system_answered)[-1]

    def servers(self, *specs):
        servers = [FakeResolver(host='127.0.0.%d' % (index + 1), **spec) for index, spec in enumerate(specs)]
        self.addCleanup(lambda: [server.close() for server in servers])
        return [(ipaddress.ip_address('127.0.0.%d' % (index + 1)), server) for index, server in enumerate(servers)]

    def test_agreeing_resolvers_succeed(self):
        event = self.compare(self.servers({}, {}), True)
        self.assertEqual((event['status'], event['detail']), ('success', 'none'))

    def test_resolver_that_does_not_answer_is_partial(self):
        event = self.compare(self.servers({}, {'respond': False}), True)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_no_responders_is_unreachable(self):
        event = self.compare(self.servers({'respond': False}), True)
        self.assertEqual(event['detail'], 'resolver_unreachable')

    def test_nxdomain_against_system_answer_is_mismatch(self):
        event = self.compare(self.servers({'rcode': 3, 'answers': 0}), True)
        self.assertEqual(event['detail'], 'resolver_mismatch')

    def test_everyone_without_answer_is_reported(self):
        event = self.compare(self.servers({'rcode': 3, 'answers': 0}), False)
        self.assertEqual(event['detail'], 'no_answer')


class LocalChecksTests(unittest.TestCase):
    def test_resolver_file_skips_scoped_and_invalid_entries(self):
        from unittest.mock import mock_open, patch
        content = 'nameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver bad\nnameserver 192.0.2.1\nnameserver 2001:db8::1\n'
        with patch('builtins.open', mock_open(read_data=content)):
            found = diagnostics.configured_resolvers()
        self.assertEqual([str(item) for item in found], ['192.0.2.1', '2001:db8::1'])

    def test_proxy_environment_reports_only_the_kind(self):
        from unittest.mock import patch
        with patch.dict(os.environ, {'https_proxy': 'http://user:secret@proxy.example:3128'}, clear=True):
            events = run_and_capture(diagnostics.check_proxy)
        self.assertEqual(events, [{'family': 'global', 'phase': 'proxy', 'status': 'info', 'detail': 'proxy_env'}])
        self.assertNotIn('secret', json.dumps(events))

    def test_gateway_distinguishes_default_route_from_missing(self):
        from unittest.mock import patch
        import subprocess as sp

        def fake(output):
            return lambda *a, **k: sp.CompletedProcess(a, 0, stdout=output, stderr=b'')

        with patch.object(diagnostics.subprocess, 'run', fake(b'[{"dst":"default","gateway":"192.0.2.1"}]')):
            self.assertEqual(run_and_capture(diagnostics.check_gateway, 'ipv4')[-1]['status'], 'success')
        with patch.object(diagnostics.subprocess, 'run', fake(b'[]')):
            event = run_and_capture(diagnostics.check_gateway, 'ipv6')[-1]
        self.assertEqual((event['status'], event['detail']), ('failure', 'no_default_route'))

    def test_certificate_expiry_threshold(self):
        class Conn:
            def __init__(self, seconds):
                self.seconds = seconds

            def getpeercert(self):
                return {'notAfter': time.strftime('%b %d %H:%M:%S %Y GMT', time.gmtime(time.time() + self.seconds))}

        soon = run_and_capture(diagnostics.check_certificate, 'ipv4', Conn(3 * 86400))[-1]
        later = run_and_capture(diagnostics.check_certificate, 'ipv4', Conn(60 * 86400))[-1]
        self.assertEqual(soon['detail'], 'expires_soon')
        self.assertEqual(later['detail'], 'none')

    def test_every_emitted_event_is_valid_protocol(self):
        for family, phase in STAGES:
            for detail in diagnostics.DETAILS[phase]:
                event = {'family': family, 'phase': phase, 'status': 'failure', 'detail': detail}
                self.assertEqual(parse_event(json.dumps(event)), event)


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
