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
from unittest.mock import patch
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
    """Local UDP DNS server; behaviour is chosen per query type (1=A, 28=AAAA).

    Modes: answer (real record), nodata, nxdomain, servfail, drop, truncated,
    spoof (reply with QR=0), wrongq (reply echoing another question).
    """

    def __init__(self, host='127.0.0.1', a='answer', aaaa='answer'):
        self.modes = {1: a, 28: aaaa}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.2)
        self.stop = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def reply(self, data, mode):
        ident = data[:2]
        question = data[12:]
        qtype = struct.unpack('!H', question[-4:-2])[0]
        flags, answers, tail = 0x8180, 0, b''
        if mode == 'answer':
            rdata = b'\x01\x02\x03\x04' if qtype == 1 else bytes(range(16))
            answers, tail = 1, b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 60, len(rdata)) + rdata
        elif mode == 'nxdomain':
            flags |= 3
        elif mode == 'servfail':
            flags |= 2
        elif mode == 'truncated':
            flags |= 0x0200
        elif mode == 'spoof':
            flags &= ~0x8000
        elif mode == 'wrongq':
            question = b'\x05other\x07example\x03com\x00' + question[-4:]
        return ident + struct.pack('!HHHHH', flags, 1, answers, 0, 0) + question + tail

    def serve(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(512)
            except OSError:
                continue
            qtype = struct.unpack('!H', data[-4:-2])[0]
            mode = self.modes[qtype]
            if mode != 'drop':
                self.sock.sendto(self.reply(data, mode), peer)

    def close(self):
        self.stop = True
        self.thread.join()
        self.sock.close()


class DnsQueryTests(unittest.TestCase):
    def test_query_has_expected_header_and_name(self):
        packet = diagnostics.dns_query('www.example.com.', 28, 0x1234)
        self.assertEqual(struct.unpack('!HHHHHH', packet[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertEqual(packet[12:], b'\x03www\x07example\x03com\x00' + struct.pack('!HH', 28, 1))

    def test_reply_parser_rejects_invalid_packets(self):
        question = diagnostics.dns_query('example.com', 1, 7)[12:]
        good = struct.pack('!HHHHHH', 7, 0x8180, 1, 0, 0, 0) + question
        self.assertEqual(diagnostics.parse_dns_reply(good, question, 1), 'no')
        for bad in (b'', good[:11], struct.pack('!HHHHHH', 7, 0x0100, 1, 0, 0, 0) + question,
                    struct.pack('!HHHHHH', 7, 0x8180 | 0x2000, 1, 0, 0, 0) + question,
                    struct.pack('!HHHHHH', 7, 0x8180, 1, 1, 0, 0) + question):
            with self.subTest(length=len(bad)):
                self.assertIsNone(diagnostics.parse_dns_reply(bad, question, 1))

    def test_reply_parser_ignores_cname_only_answers(self):
        question = diagnostics.dns_query('example.com', 1, 7)[12:]
        cname = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 60, 2) + b'\xc0\x0c'
        data = struct.pack('!HHHHHH', 7, 0x8180, 1, 1, 0, 0) + question + cname
        self.assertEqual(diagnostics.parse_dns_reply(data, question, 1), 'no')


class CompareResolverTests(unittest.TestCase):
    def compare(self, resolvers, system_answered):
        real_connect = socket.socket.connect
        ports = {str(address): server.sock.getsockname()[1] for address, server in resolvers}

        class Patched(socket.socket):
            def connect(self, address):
                return real_connect(self, (address[0], ports.get(address[0], address[1])))

        addresses = [address for address, _ in resolvers]
        with patch.object(diagnostics.socket, 'socket', Patched):
            return run_and_capture(diagnostics.compare_resolvers, 'example.com', addresses, system_answered)[-1]

    def servers(self, *specs):
        servers = [FakeResolver(host='127.0.0.%d' % (index + 1), **spec) for index, spec in enumerate(specs)]
        self.addCleanup(lambda: [server.close() for server in servers])
        return [(ipaddress.ip_address('127.0.0.%d' % (index + 1)), server) for index, server in enumerate(servers)]

    def test_agreeing_resolvers_succeed(self):
        event = self.compare(self.servers({}, {}), True)
        self.assertEqual((event['status'], event['detail']), ('success', 'none'))

    def test_one_type_without_data_still_counts_as_an_answer(self):
        event = self.compare(self.servers({'aaaa': 'nodata'}, {}), True)
        self.assertEqual(event['detail'], 'none')

    def test_resolver_that_does_not_answer_is_partial(self):
        event = self.compare(self.servers({}, {'a': 'drop', 'aaaa': 'drop'}), True)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_no_responders_is_unreachable(self):
        event = self.compare(self.servers({'a': 'drop', 'aaaa': 'drop'}), True)
        self.assertEqual(event['detail'], 'resolver_unreachable')

    def test_nxdomain_against_system_answer_is_mismatch(self):
        event = self.compare(self.servers({'a': 'nxdomain', 'aaaa': 'nxdomain'}), True)
        self.assertEqual(event['detail'], 'resolver_mismatch')

    def test_servfail_is_not_a_negative_answer(self):
        event = self.compare(self.servers({'a': 'servfail', 'aaaa': 'servfail'}), True)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_truncated_reply_is_not_a_negative_answer(self):
        event = self.compare(self.servers({'a': 'truncated', 'aaaa': 'truncated'}), True)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_one_dropped_type_is_inconclusive_not_negative(self):
        event = self.compare(self.servers({'a': 'nodata', 'aaaa': 'drop'}), True)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_spoofed_and_wrong_question_replies_are_ignored(self):
        for mode in ('spoof', 'wrongq'):
            with self.subTest(mode=mode):
                event = self.compare(self.servers({'a': mode, 'aaaa': mode}), True)
                self.assertEqual(event['detail'], 'resolver_unreachable')

    def test_everyone_without_answer_is_reported(self):
        event = self.compare(self.servers({'a': 'nxdomain', 'aaaa': 'nxdomain'}), False)
        self.assertEqual(event['detail'], 'no_answer')

    def test_system_resolver_error_is_left_out_of_the_comparison(self):
        event = self.compare(self.servers({'a': 'nxdomain', 'aaaa': 'nxdomain'}), None)
        self.assertEqual(event['detail'], 'no_answer')
        event = self.compare(self.servers({}), None)
        self.assertEqual(event['detail'], 'none')

    def test_missing_resolver_answer_takes_precedence_over_no_answer(self):
        event = self.compare(self.servers({'a': 'nxdomain', 'aaaa': 'nxdomain'},
                                          {'a': 'drop', 'aaaa': 'drop'}), False)
        self.assertEqual(event['detail'], 'resolver_partial')

    def test_sockets_are_closed_when_connect_fails(self):
        opened = []

        class Failing(socket.socket):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                opened.append(self)

            def connect(self, address):
                raise OSError(101, 'unreachable')

        with patch.object(diagnostics.socket, 'socket', Failing):
            event = run_and_capture(diagnostics.compare_resolvers, 'example.com',
                                    [ipaddress.ip_address('2001:db8::1')], True)[-1]
        self.assertEqual(event['detail'], 'resolver_unreachable')
        self.assertTrue(opened and all(sock.fileno() == -1 for sock in opened))


class LocalChecksTests(unittest.TestCase):
    def test_resolver_file_skips_scoped_and_invalid_entries(self):
        from unittest.mock import mock_open
        content = 'nameserver 192.0.2.1\nnameserver fe80::1\nnameserver fe80::1%eth0\nnameserver bad\nnameserver 192.0.2.1\nnameserver 2001:db8::1\n'
        with patch('builtins.open', mock_open(read_data=content)):
            found = diagnostics.configured_resolvers()
        self.assertEqual([str(item) for item in found], ['192.0.2.1', '2001:db8::1'])

    def test_proxy_environment_reports_only_the_kind(self):
        with patch.dict(os.environ, {'https_proxy': 'http://user:secret@proxy.example:3128'}, clear=True):
            events = run_and_capture(diagnostics.check_proxy)
        self.assertEqual(events, [{'family': 'global', 'phase': 'proxy', 'status': 'info', 'detail': 'proxy_env'}])
        self.assertNotIn('secret', json.dumps(events))

    def test_gateway_distinguishes_default_route_from_missing(self):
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

    def test_every_allowed_status_and_detail_is_valid_protocol(self):
        for family, phase in STAGES:
            for status in diagnostics.PHASE_STATUSES[phase]:
                for detail in diagnostics.DETAILS[phase]:
                    event = {'family': family, 'phase': phase, 'status': status, 'detail': detail}
                    self.assertEqual(parse_event(json.dumps(event)), event)

    def test_status_must_fit_the_phase(self):
        for family, phase, status in (('global', 'dns', 'info'), ('ipv4', 'tcp', 'info'),
                                      ('global', 'proxy', 'failure'), ('ipv4', 'address', 'running')):
            event = {'family': family, 'phase': phase, 'status': status, 'detail': 'none'}
            with self.subTest(phase=phase, status=status), self.assertRaises(ValueError):
                parse_event(json.dumps(event))

    def test_gsettings_receives_session_variables(self):
        import subprocess as sp
        seen = {}

        def fake(command, **kwargs):
            seen.update(kwargs['env'])
            return sp.CompletedProcess(command, 0, stdout=b"'manual'\n", stderr=b'')

        environment = {'HOME': '/home/u', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
                       'XDG_RUNTIME_DIR': '/run/user/1000', 'SECRET_TOKEN': 'x'}
        with patch.dict(os.environ, environment, clear=True), \
                patch.object(diagnostics.subprocess, 'run', fake):
            events = run_and_capture(diagnostics.check_proxy)
        self.assertEqual(events[-1]['detail'], 'proxy_system')
        self.assertEqual(seen['DBUS_SESSION_BUS_ADDRESS'], 'unix:path=/run/user/1000/bus')
        self.assertNotIn('SECRET_TOKEN', seen)

    def test_blank_proxy_variable_is_ignored(self):
        with patch.dict(os.environ, {'http_proxy': '   '}, clear=True), \
                patch.object(diagnostics.subprocess, 'run', side_effect=OSError):
            events = run_and_capture(diagnostics.check_proxy)
        self.assertEqual(events[-1]['detail'], 'no_proxy')

    def test_blackhole_default_route_and_blank_output(self):
        import subprocess as sp

        def fake(output):
            return lambda *a, **k: sp.CompletedProcess(a, 0, stdout=output, stderr=b'')

        with patch.object(diagnostics.subprocess, 'run', fake(b'[{"dst":"default","type":"blackhole"}]')):
            self.assertEqual(run_and_capture(diagnostics.check_gateway, 'ipv4')[-1]['detail'], 'no_default_route')
        with patch.object(diagnostics.subprocess, 'run', fake(b'\n')):
            self.assertEqual(run_and_capture(diagnostics.check_gateway, 'ipv4')[-1]['detail'], 'no_default_route')

    def test_certificate_timeout_is_reported_as_family_timeout(self):
        states = empty_states()
        for phase, value in (('address', ('success', 'public')), ('route', ('success', 'none')),
                             ('tcp', ('success', 'none')), ('tls', ('success', 'none')),
                             ('cert', ('timeout', 'none'))):
            states[('ipv4', phase)] = value
        self.assertEqual(family_result(states, 'ipv4'), 'timeout')

    def test_report_with_populated_states_has_no_identifiers(self):
        for language in ('en_US.UTF-8', 'it_IT.UTF-8'):
            for detail_index in range(max(len(item) for item in diagnostics.DETAILS.values())):
                states = {}
                for stage in STAGES:
                    details = sorted(diagnostics.DETAILS[stage[1]])
                    status = 'info' if stage[1] == 'proxy' else 'failure'
                    states[stage] = (status, details[detail_index % len(details)])
                with patch.dict(os.environ, {'LANGUAGE': '', 'LC_ALL': '', 'LC_MESSAGES': language, 'LANG': ''}, clear=True):
                    report = make_report(states, 8443, True, 'failure')
                for forbidden in ('example', '192.0.2', 'eth0', 'proxy.', '://'):
                    self.assertNotIn(forbidden, report)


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
