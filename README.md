# SysLinuxOS Network Diagnostics

SysLinuxOS Network Diagnostics guides you through checks for one network
destination at a time. It reports name resolution, the route selected by the
system, TCP connectivity and optional TLS verification. It does not change
network settings or require administrator privileges.

The app contacts the system resolver and opens a direct connection only after
you select **Start diagnosis**. It does not use a browser proxy. Results can
differ from a browser connection that uses a proxy or captive portal.

## Use

Enter a hostname or IP address and one port. Port 443 is selected by default;
TLS verification is enabled by default for that port. Select **Start
diagnosis** to run the checks. The app tests at most one IPv4 and one IPv6
address returned by the system resolver. Other returned addresses are not
tested.

The result shows each phase separately. A DNS lookup failure does not identify
which resolver component failed. A TCP timeout does not identify whether the
cause is the destination, a filter or the route. TLS verification remains
enabled; the app does not retry with verification disabled.

The report preview is redacted by default. It omits hostnames, IP addresses,
interface names, certificate details and raw error text. Copying a report may
leave it in the desktop clipboard manager. The app does not keep a history or
send reports anywhere.

## Install

Install the Debian package with your system package manager, then open
**SysLinuxOS Network Diagnostics** from the Networking menu. The package can
be installed from the SysLinuxOS APT repository once it is published there.

Copyright 2026 Franco Conidi. Licensed under GPL-3.0-only.
