"""User-facing strings and redacted report generation."""

import locale
import os


STRINGS = {
    'title': ('SysLinuxOS Network Diagnostics', 'SysLinuxOS Network Diagnostics'),
    'intro': ('Check the system resolver, route, direct TCP connection and optional TLS verification. The browser proxy is bypassed.',
              'Verifica il resolver di sistema, la route, la connessione TCP diretta e, facoltativamente, TLS. Il proxy del browser viene ignorato.'),
    'target_section': ('Connection target', 'Destinazione della connessione'),
    'results_section': ('Diagnostic results', 'Risultati della diagnosi'),
    'host': ('Host or IP address', 'Host o indirizzo IP'),
    'host_placeholder': ('Hostname or IP address, without https:// or a path',
                         'Nome host o indirizzo IP, senza https:// né percorso'),
    'port': ('Port', 'Porta'),
    'use_tls': ('Verify TLS', 'Verifica TLS'),
    'start': ('Start diagnostics', 'Avvia diagnosi'),
    'cancel': ('Cancel', 'Interrompi'),
    'preview': ('Preview report', 'Anteprima rapporto'),
    'copy': ('Copy report', 'Copia rapporto'),
    'save': ('Save report', 'Salva rapporto'),
    'close': ('Close', 'Chiudi'),
    'idle': ('Ready', 'Pronto'),
    'running': ('In progress', 'In corso'),
    'pending': ('Pending', 'In attesa'),
    'success': ('Succeeded', 'Riuscito'),
    'failure': ('Failed', 'Fallito'),
    'partial': ('Partial', 'Parziale'),
    'unavailable': ('Unavailable', 'Non disponibile'),
    'na': ('Not applicable', 'Non applicabile'),
    'skipped': ('Skipped', 'Saltato'),
    'timeout': ('Timed out', 'Tempo scaduto'),
    'cancelled': ('Cancelled', 'Annullato'),
    'worker_error': ('Diagnostic process ended unexpectedly.', 'Il processo diagnostico è terminato in modo inatteso.'),
    'start_error': ('Unable to start the diagnostic process.', 'Impossibile avviare il processo diagnostico.'),
    'invalid_host': ('Enter a valid ASCII hostname or IP address. Scoped IPv6 addresses are unsupported.',
                     'Inserire un host ASCII o un indirizzo IP valido. Gli indirizzi IPv6 con zona non sono supportati.'),
    'invalid_port': ('Enter a port from 1 to 65535.', 'Inserire una porta da 1 a 65535.'),
    'global': ('Resolution', 'Risoluzione'),
    'dns': ('System resolver', 'Resolver di sistema'),
    'ipv4': ('IPv4', 'IPv4'),
    'ipv6': ('IPv6', 'IPv6'),
    'address': ('Address availability', 'Disponibilità indirizzo'),
    'route': ('Route lookup', 'Ricerca route'),
    'tcp': ('TCP connection', 'Connessione TCP'),
    'tls': ('TLS verification', 'Verifica TLS'),
    'proxy': ('Proxy configuration', 'Configurazione proxy'),
    'resolvers': ('Configured resolvers', 'Resolver configurati'),
    'compare': ('Resolver comparison', 'Confronto resolver'),
    'gateway': ('Default route', 'Route predefinita'),
    'cert': ('Certificate expiry', 'Scadenza certificato'),
    'info': ('Information', 'Informazione'),
    'no_proxy': ('No proxy configured', 'Nessun proxy configurato'),
    'proxy_env': ('Proxy set in the environment (not used by this test)', 'Proxy impostato nell\'ambiente (non usato da questo test)'),
    'proxy_system': ('System proxy enabled (not used by this test)', 'Proxy di sistema attivo (non usato da questo test)'),
    'no_resolvers': ('No nameserver found in the system configuration', 'Nessun nameserver nella configurazione di sistema'),
    'resolver_unreachable': ('No configured resolver answered', 'Nessun resolver configurato ha risposto'),
    'resolver_partial': ('Some configured resolvers did not answer', 'Alcuni resolver configurati non hanno risposto'),
    'resolver_mismatch': ('Resolvers disagree on whether the name exists', 'I resolver non concordano sull\'esistenza del nome'),
    'no_answer': ('No resolver returned an address', 'Nessun resolver ha restituito un indirizzo'),
    'no_default_route': ('No default route', 'Nessuna route predefinita'),
    'expires_soon': ('Certificate expires within 14 days', 'Il certificato scade entro 14 giorni'),
    'cert_unreadable': ('Certificate expiry could not be read', 'Scadenza del certificato non leggibile'),
    'result': ('Result', 'Esito'),
    'family': ('Address family', 'Famiglia di indirizzi'),
    'stage': ('Check', 'Controllo'),
    'checks_complete': ('{0} of {1} checks complete', '{0} controlli su {1} completati'),
    'literal': ('IP literal', 'IP letterale'),
    'resolver_error': ('System resolver error', 'Errore del resolver di sistema'),
    'no_addresses': ('No usable IP addresses returned', 'Nessun indirizzo IP utilizzabile restituito'),
    'absent': ('No address selected for this family', 'Nessun indirizzo selezionato per questa famiglia'),
    'public': ('Global address', 'Indirizzo globale'),
    'private': ('Private or non-global address', 'Indirizzo privato o non globale'),
    'link_local': ('Link-local address', 'Indirizzo link-local'),
    'other': ('Other address class', 'Altra classe di indirizzo'),
    'route_error': ('Route lookup returned an error', 'La ricerca route ha restituito un errore'),
    'route_unavailable': ('Route information unavailable', 'Informazioni di route non disponibili'),
    'refused': ('Connection refused', 'Connessione rifiutata'),
    'unreachable': ('Network or host unreachable', 'Rete o host irraggiungibile'),
    'connection_error': ('Other connection error', 'Altro errore di connessione'),
    'verification_error': ('Certificate verification failed', 'Verifica del certificato fallita'),
    'handshake_error': ('TLS handshake failed', 'Handshake TLS fallito'),
    'limitations': ('Only the first returned IPv4 and IPv6 addresses are checked. Other addresses are untested. Route lookup reflects the local routing context. The resolver comparison only checks whether each configured resolver returns an answer, not which one. Proxy settings or a captive portal can make browser results differ. A timeout does not identify its cause.',
                    'Vengono verificati solo il primo indirizzo IPv4 e il primo IPv6 restituiti. Gli altri indirizzi non vengono provati. La ricerca route riflette il contesto di routing locale. Il confronto dei resolver verifica solo se ciascun resolver configurato restituisce una risposta, non quale. Proxy o captive portal possono produrre esiti diversi nel browser. Un timeout non identifica la causa.'),
    'privacy': ('This Markdown report excludes destination identifiers, local interface details and raw error messages.',
                'Questo rapporto Markdown esclude gli identificatori della destinazione, i dettagli delle interfacce locali e i messaggi di errore grezzi.'),
    'clipboard_warning': ('Other applications or clipboard managers can retain copied text.',
                          'Altre applicazioni o gestori degli appunti possono conservare il testo copiato.'),
    'copied': ('Report copied.', 'Rapporto copiato.'),
    'saved': ('Report saved.', 'Rapporto salvato.'),
    'save_error': ('Unable to save the report. Choose a new file in a writable location. Existing files are protected.',
                   'Impossibile salvare il rapporto. Scegliere un nuovo file in una posizione scrivibile. I file esistenti sono protetti.'),
    'enabled': ('Enabled', 'Attiva'),
    'disabled': ('Disabled', 'Disattivata'),
}


def tr(key):
    language = os.environ.get('LANGUAGE', '').split(':', 1)[0].strip()
    if not language:
        language = next((os.environ.get(name, '').strip() for name in
                         ('LC_ALL', 'LC_MESSAGES', 'LANG') if os.environ.get(name)), '')
    if not language:
        try:
            language = locale.getlocale(locale.LC_MESSAGES)[0] or ''
        except ValueError:
            language = ''
    return STRINGS[key][int(language.lower().replace('-', '_').startswith('it'))]


def describe(status, detail='none'):
    text = tr(status)
    if detail != 'none':
        text += ' — ' + tr(detail)
    return text


def family_result(states, family):
    address, route, tcp, tls, cert = (
        states[(family, phase)][0] for phase in ('address', 'route', 'tcp', 'tls', 'cert')
    )
    if address != 'success':
        return address
    if 'cancelled' in (route, tcp, tls, cert):
        return 'cancelled'
    if 'timeout' in (tcp, tls, cert) or (route == 'timeout' and tcp == 'skipped'):
        return 'timeout'
    if tcp == 'success' and tls == 'failure':
        return 'partial'
    if 'failure' in (tcp, tls):
        return 'failure'
    if 'running' in (route, tcp, tls, cert):
        return 'running'
    if 'pending' in (route, tcp, tls, cert):
        return 'pending'
    if tcp == 'success' and tls in ('success', 'na'):
        return 'success' if route == 'success' else 'partial'
    return 'unavailable'


def overall_result(states):
    dns = states[('global', 'dns')][0]
    if dns not in ('success', 'na'):
        return dns
    results = [family_result(states, family) for family in ('ipv4', 'ipv6')]
    applicable = [result for family, result in zip(('ipv4', 'ipv6'), results)
                  if states[(family, 'address')][0] not in ('na', 'unavailable')]
    if not applicable:
        return 'unavailable'
    if all(result == 'success' for result in applicable):
        return 'success' if 'unavailable' not in results else 'partial'
    if any(result in ('success', 'partial') for result in applicable):
        return 'partial'
    if 'timeout' in applicable:
        return 'timeout'
    if 'failure' in applicable:
        return 'failure'
    return 'unavailable'


def make_report(states, port, use_tls, outcome):
    """Export only the port, TLS preference and localized normalized states."""
    lines = [f'# {tr("title")}', '', tr('privacy'), '',
             f'- {tr("port")} — {int(port)}',
             f'- {tr("use_tls")} — {tr("enabled" if use_tls else "disabled")}',
             f'- {tr("result")} — {tr(outcome)}', '',
             f'## {tr("global")}', '']
    for phase in ('proxy', 'resolvers', 'dns', 'compare'):
        lines.append(f'- {tr(phase)} — {describe(*states[("global", phase)])}')
    lines.append('')
    for family in ('ipv4', 'ipv6'):
        lines.extend([f'## {tr(family)}', '', f'{tr("result")} — {tr(family_result(states, family))}', ''])
        for phase in ('address', 'gateway', 'route', 'tcp', 'tls', 'cert'):
            lines.append(f'- {tr(phase)} — {describe(*states[(family, phase)])}')
        lines.append('')
    lines.extend([tr('limitations'), ''])
    return '\n'.join(lines)
