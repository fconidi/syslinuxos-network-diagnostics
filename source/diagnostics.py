"""Diagnostic subprocess and its limited, normalized event protocol."""

import errno
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import time


MAX_OUTPUT = 16384
MAX_LINE = 1024
DEADLINE = 25
DNS_DEADLINE = 5
COMPARE_DEADLINE = 2
MAX_RESOLVERS = 3
CERT_WARNING_SECONDS = 14 * 86400
FAMILIES = ('ipv4', 'ipv6')
GLOBAL_PHASES = ('proxy', 'resolvers', 'dns', 'compare')
PHASES = ('address', 'gateway', 'route', 'tcp', 'tls', 'cert')
TLS_PHASES = ('tls', 'cert')
STAGES = tuple(('global', phase) for phase in GLOBAL_PHASES) + tuple(
    (family, phase) for family in FAMILIES for phase in PHASES
)
STATUSES = {
    'running', 'success', 'failure', 'unavailable', 'na', 'timeout', 'skipped',
    'info',
}
DETAILS = {
    'proxy': {'no_proxy', 'proxy_env', 'proxy_system'},
    'resolvers': {'none', 'no_resolvers'},
    'dns': {'none', 'literal', 'resolver_error', 'no_addresses'},
    'compare': {'none', 'literal', 'no_resolvers', 'resolver_unreachable',
                'resolver_partial', 'resolver_mismatch', 'no_answer'},
    'address': {'none', 'public', 'private', 'link_local', 'other', 'absent'},
    'gateway': {'none', 'no_default_route', 'route_error', 'route_unavailable'},
    'route': {'none', 'route_error', 'route_unavailable'},
    'tcp': {'none', 'refused', 'unreachable', 'connection_error'},
    'tls': {'none', 'verification_error', 'handshake_error'},
    'cert': {'none', 'expires_soon', 'cert_unreadable'},
}


def validate_host(host):
    if not host or not host.isascii() or len(host) > 254 or '%' in host:
        raise ValueError('invalid_host')
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    labels = host.removesuffix('.').split('.')
    if len(host.removesuffix('.')) > 253 or not all(
        re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
        for label in labels
    ):
        raise ValueError('invalid_host')
    # Reject abbreviated, octal, hexadecimal and malformed numeric addresses.
    if all(re.fullmatch(r'(?:[0-9]+|0[xX][0-9A-Fa-f]+)', label) for label in labels):
        raise ValueError('invalid_host')
    return None


def tls_server_name(host):
    """Normalize the certificate identity and SNI value for a validated host."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.removesuffix('.')


def parse_event(line):
    """Accept only known event types and scalar vocabulary."""
    if len(line) > MAX_LINE:
        raise ValueError('protocol')
    event = json.loads(line)
    if isinstance(event, dict) and set(event) == {'done'} and event['done'] is True:
        return event
    if not isinstance(event, dict) or set(event) != {'family', 'phase', 'status', 'detail'}:
        raise ValueError('protocol')
    family, phase, status, detail = (event[key] for key in ('family', 'phase', 'status', 'detail'))
    if not all(isinstance(value, str) for value in (family, phase, status, detail)):
        raise ValueError('protocol')
    if (family, phase) not in STAGES or status not in STATUSES or detail not in DETAILS[phase]:
        raise ValueError('protocol')
    return event


def emit(family, phase, status, detail='none'):
    print(json.dumps(dict(family=family, phase=phase, status=status, detail=detail)), flush=True)


def address_class(address):
    if address.is_link_local:
        return 'link_local'
    if address.is_multicast or address.is_loopback or address.is_unspecified:
        return 'other'
    if address.is_global:
        return 'public'
    if address.is_private:
        return 'private'
    return 'other'


def resolve(host, port, literal):
    if literal is not None:
        emit('global', 'dns', 'na', 'literal')
        family = 'ipv4' if literal.version == 4 else 'ipv6'
        return {family: (literal, 0)}

    emit('global', 'dns', 'running')
    try:
        records = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError:
        emit('global', 'dns', 'failure', 'resolver_error')
        return {}

    selected = {}
    for af, _, _, _, sockaddr in records:
        if af not in (socket.AF_INET, socket.AF_INET6):
            continue
        family = 'ipv4' if af == socket.AF_INET else 'ipv6'
        if family in selected:
            continue
        try:
            address = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if address.version != (4 if af == socket.AF_INET else 6):
            continue
        scope = sockaddr[3] if af == socket.AF_INET6 else 0
        selected[family] = (address, scope)
    if selected:
        emit('global', 'dns', 'success')
    else:
        emit('global', 'dns', 'unavailable', 'no_addresses')
    return selected


def check_proxy():
    """Report only whether a proxy is configured, never its address."""
    for name in ('http_proxy', 'https_proxy', 'all_proxy'):
        if os.environ.get(name) or os.environ.get(name.upper()):
            emit('global', 'proxy', 'info', 'proxy_env')
            return
    for schema in ('org.gnome.system.proxy', 'org.mate.system.proxy'):
        try:
            result = subprocess.run(
                ['gsettings', 'get', schema, 'mode'], capture_output=True,
                timeout=0.5, check=False, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0 and result.stdout.strip().strip(b"'") in (b'manual', b'auto'):
            emit('global', 'proxy', 'info', 'proxy_system')
            return
    emit('global', 'proxy', 'info', 'no_proxy')


def configured_resolvers():
    """Nameservers from resolv.conf; scoped link-local addresses are skipped."""
    found = []
    try:
        with open('/etc/resolv.conf', encoding='ascii', errors='ignore') as handle:
            lines = handle.read(65536).splitlines()
    except OSError:
        return found
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == 'nameserver' and '%' not in parts[1]:
            try:
                address = ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            if address not in found:
                found.append(address)
    return found[:MAX_RESOLVERS]


def dns_query(host, qtype, ident):
    name = b''.join(
        bytes([len(label)]) + label.encode('ascii')
        for label in host.removesuffix('.').split('.')
    ) + b'\0'
    return struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0) + name + struct.pack('!HH', qtype, 1)


def compare_resolvers(host, resolvers, system_answered):
    """Ask each configured resolver directly whether it can answer for the host."""
    emit('global', 'compare', 'running')
    sockets = []
    expected = {}
    state = []
    try:
        for index, address in enumerate(resolvers):
            state.append({'replies': 0, 'answered': False})
            family = socket.AF_INET if address.version == 4 else socket.AF_INET6
            try:
                sock = socket.socket(family, socket.SOCK_DGRAM)
                sock.setblocking(False)
                sock.connect((str(address), 53))
            except OSError:
                continue
            sockets.append(sock)
            for qtype in (1, 28):
                ident = secrets.randbelow(65536)
                try:
                    sock.send(dns_query(host, qtype, ident))
                except OSError:
                    continue
                expected[(sock, ident)] = index
        deadline = time.monotonic() + COMPARE_DEADLINE
        while expected:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select(sockets, [], [], remaining)
            for sock in ready:
                try:
                    data = sock.recv(1500)
                except OSError:
                    continue
                if len(data) < 12:
                    continue
                ident, flags, _, answers = struct.unpack('!HHHH', data[:8])
                index = expected.pop((sock, ident), None)
                if index is None or not flags & 0x8000:
                    continue
                state[index]['replies'] += 1
                if flags & 0xF == 0 and answers > 0:
                    state[index]['answered'] = True
    finally:
        for sock in sockets:
            sock.close()
    responders = [item for item in state if item['replies']]
    if not responders:
        emit('global', 'compare', 'failure', 'resolver_unreachable')
        return
    flags = {item['answered'] for item in responders}
    if system_answered is not None:
        flags.add(system_answered)
    if len(flags) > 1:
        emit('global', 'compare', 'failure', 'resolver_mismatch')
    elif flags == {False}:
        emit('global', 'compare', 'failure', 'no_answer')
    elif len(responders) < len(resolvers):
        emit('global', 'compare', 'failure', 'resolver_partial')
    else:
        emit('global', 'compare', 'success')


def check_gateway(family):
    emit(family, 'gateway', 'running')
    try:
        result = subprocess.run(
            ['ip', '-j', '-4' if family == 'ipv4' else '-6', 'route', 'show', 'default'],
            capture_output=True, timeout=1, check=False,
            env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
        )
    except subprocess.TimeoutExpired:
        emit(family, 'gateway', 'timeout')
        return
    except OSError:
        emit(family, 'gateway', 'unavailable', 'route_unavailable')
        return
    if result.returncode:
        emit(family, 'gateway', 'failure', 'route_error')
        return
    try:
        routes = json.loads(result.stdout or b'[]')
    except (ValueError, UnicodeError):
        routes = None
    if not isinstance(routes, list):
        emit(family, 'gateway', 'unavailable', 'route_unavailable')
    elif any(isinstance(route, dict) and route.get('dst') == 'default' for route in routes):
        emit(family, 'gateway', 'success')
    else:
        emit(family, 'gateway', 'failure', 'no_default_route')


def check_certificate(family, connection):
    emit(family, 'cert', 'running')
    try:
        expires = ssl.cert_time_to_seconds(connection.getpeercert()['notAfter'])
    except (KeyError, TypeError, ValueError, OSError):
        emit(family, 'cert', 'unavailable', 'cert_unreadable')
        return
    soon = expires - time.time() < CERT_WARNING_SECONDS
    emit(family, 'cert', 'success', 'expires_soon' if soon else 'none')


def query_route(family, address):
    emit(family, 'route', 'running')
    try:
        result = subprocess.run(
            ['ip', '-j', '-4' if family == 'ipv4' else '-6', 'route', 'get', str(address)],
            capture_output=True, timeout=1, check=False,
            env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
        )
    except subprocess.TimeoutExpired:
        emit(family, 'route', 'timeout')
        return
    except OSError:
        emit(family, 'route', 'unavailable', 'route_unavailable')
        return
    # iproute2's failed lookups may return empty stdout and a diagnostic on stderr.
    if result.returncode:
        emit(family, 'route', 'failure', 'route_error')
        return
    if not result.stdout.strip():
        emit(family, 'route', 'unavailable', 'route_unavailable')
        return
    try:
        routes = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        routes = None
    if not isinstance(routes, list) or not any(
        isinstance(route, dict) and isinstance(route.get('dev'), str) and route['dev']
        for route in routes
    ):
        emit(family, 'route', 'unavailable', 'route_unavailable')
        return
    emit(family, 'route', 'success')


def check_tcp_tls(family, host, port, use_tls, address, scope):
    emit(family, 'tcp', 'running')
    af = socket.AF_INET if family == 'ipv4' else socket.AF_INET6
    destination = (str(address), port) if af == socket.AF_INET else (str(address), port, 0, scope)
    try:
        with socket.socket(af, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(destination)
            emit(family, 'tcp', 'success')
            if not use_tls:
                emit(family, 'tls', 'na')
                emit(family, 'cert', 'na')
                return
            emit(family, 'tls', 'running')
            try:
                context = ssl.create_default_context()
                secured = context.wrap_socket(connection, server_hostname=tls_server_name(host))
            except ssl.SSLCertVerificationError:
                emit(family, 'tls', 'failure', 'verification_error')
            except TimeoutError:
                emit(family, 'tls', 'timeout')
            except (OSError, ValueError):
                emit(family, 'tls', 'failure', 'handshake_error')
            else:
                with secured:
                    emit(family, 'tls', 'success')
                    check_certificate(family, secured)
                return
            emit(family, 'cert', 'skipped')
            return
    except TimeoutError:
        emit(family, 'tcp', 'timeout')
    except OSError as error:
        if error.errno == errno.ECONNREFUSED:
            detail = 'refused'
        elif error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN):
            detail = 'unreachable'
        else:
            detail = 'connection_error'
        emit(family, 'tcp', 'failure', detail)
    for phase in TLS_PHASES:
        emit(family, phase, 'skipped' if use_tls else 'na')


def diagnose(host, port, use_tls):
    literal = validate_host(host)
    if not 1 <= port <= 65535:
        raise ValueError('invalid_port')
    resolvers = configured_resolvers()
    if resolvers:
        emit('global', 'resolvers', 'success')
    else:
        emit('global', 'resolvers', 'failure', 'no_resolvers')
    selected = resolve(host, port, literal)
    check_proxy()
    for family in FAMILIES:
        check_gateway(family)
    for family in FAMILIES:
        if family in selected:
            emit(family, 'address', 'success', address_class(selected[family][0]))
        else:
            status = 'na' if literal is not None else 'unavailable'
            emit(family, 'address', status, 'absent')
            for phase in PHASES[2:]:
                emit(family, phase, 'na' if status == 'na' or phase in TLS_PHASES and not use_tls else 'skipped')
    for family, (address, scope) in selected.items():
        query_route(family, address)
        check_tcp_tls(family, host, port, use_tls, address, scope)
    if literal is not None:
        emit('global', 'compare', 'na', 'literal')
    elif not resolvers:
        emit('global', 'compare', 'skipped', 'no_resolvers')
    else:
        compare_resolvers(host, resolvers, bool(selected))
    print('{"done":true}', flush=True)


if __name__ == '__main__':
    # The GUI starts a fresh interpreter, passes one target via its private stdin,
    # and enforces the resolver and overall deadlines for this process group.
    try:
        request = json.loads(sys.stdin.readline(2048))
        diagnose(request['host'], request['port'], request['tls'])
    except Exception:
        sys.exit(1)
