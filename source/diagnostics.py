"""Diagnostic subprocess and its limited, normalized event protocol."""

import errno
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys


MAX_OUTPUT = 16384
MAX_LINE = 1024
DEADLINE = 25
DNS_DEADLINE = 5
FAMILIES = ('ipv4', 'ipv6')
PHASES = ('address', 'route', 'tcp', 'tls')
STAGES = (('global', 'dns'),) + tuple(
    (family, phase) for family in FAMILIES for phase in PHASES
)
STATUSES = {
    'running', 'success', 'failure', 'unavailable', 'na', 'timeout', 'skipped',
}
DETAILS = {
    'dns': {'none', 'literal', 'resolver_error', 'no_addresses'},
    'address': {'none', 'public', 'private', 'link_local', 'other', 'absent'},
    'route': {'none', 'route_error', 'route_unavailable'},
    'tcp': {'none', 'refused', 'unreachable', 'connection_error'},
    'tls': {'none', 'verification_error', 'handshake_error'},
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
                return
            emit(family, 'tls', 'running')
            try:
                context = ssl.create_default_context()
                with context.wrap_socket(connection, server_hostname=tls_server_name(host)):
                    emit(family, 'tls', 'success')
            except ssl.SSLCertVerificationError:
                emit(family, 'tls', 'failure', 'verification_error')
            except TimeoutError:
                emit(family, 'tls', 'timeout')
            except (OSError, ValueError):
                emit(family, 'tls', 'failure', 'handshake_error')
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
    emit(family, 'tls', 'skipped' if use_tls else 'na')


def diagnose(host, port, use_tls):
    literal = validate_host(host)
    if not 1 <= port <= 65535:
        raise ValueError('invalid_port')
    selected = resolve(host, port, literal)
    for family in FAMILIES:
        if family in selected:
            emit(family, 'address', 'success', address_class(selected[family][0]))
        else:
            status = 'na' if literal is not None else 'unavailable'
            emit(family, 'address', status, 'absent')
            for phase in PHASES[1:]:
                emit(family, phase, 'na' if status == 'na' or phase == 'tls' and not use_tls else 'skipped')
    for family, (address, scope) in selected.items():
        query_route(family, address)
        check_tcp_tls(family, host, port, use_tls, address, scope)
    print('{"done":true}', flush=True)


if __name__ == '__main__':
    # The GUI starts a fresh interpreter, passes one target via its private stdin,
    # and enforces the resolver and overall deadlines for this process group.
    try:
        request = json.loads(sys.stdin.readline(2048))
        diagnose(request['host'], request['port'], request['tls'])
    except Exception:
        sys.exit(1)
