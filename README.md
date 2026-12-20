# SysLinuxOS Network Diagnostics

SysLinuxOS Network Diagnostics guides you through checks for one network
destination at a time. It reports name resolution, the route selected by the
system, TCP connectivity and optional TLS verification. It does not change
network settings or require administrator privileges.

The app contacts the system resolver and opens a direct connection only after
you select **Start diagnosis**. It does not use a browser proxy. Results can
differ from a browser connection that uses a proxy or captive portal.

## Use

Enter a hostname or IP address and one port. Port 443 is selected initially
and TLS verification starts enabled. Changing the port does not change the TLS
checkbox. Select **Start diagnostics** to run the checks. The app tests at most
one IPv4 and one IPv6 address returned by the system resolver. Other returned
addresses are not tested.

Besides the connection checks, the app reports whether a default route exists
for each address family, asks every nameserver from `/etc/resolv.conf` (up to
three) directly whether it can answer for the name and compares that with the
system resolver, reports whether a proxy is configured (without showing its
address), and warns when the server certificate expires within 14 days. The
resolver comparison sends the name you entered to the nameservers your system
already uses; it compares only whether each returns an answer, not which one.

The result shows each phase separately. A DNS lookup failure does not identify
which resolver component failed. A TCP timeout does not identify whether the
cause is the destination, a filter or the route. TLS verification remains
enabled; the app does not retry with verification disabled.

The exported report always omits hostnames, IP addresses, interface names,
certificate details and raw error text. It includes the selected port, TLS
setting, address class and normalized check results. Copying a report may leave
it in the desktop clipboard manager. The app does not keep a history or send
reports anywhere.

## Install

Install the Debian package with your system package manager, then open
**SysLinuxOS Network Diagnostics** from either the **SysLinuxOS Tools** or
**Networking** menu.

Copyright 2026 Franco Conidi. Licensed under GPL-3.0-only.
