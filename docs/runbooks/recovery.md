# Pilot verification and independent recovery

Before any future write, rehearse a management path independent of the affected
GSA profile, Internet filtering policy, private tunnel, DNS suffix or branch link.
Use an out-of-band management device/network and protected emergency accounts
with appropriate, explicitly reviewed CA exclusions. Confirm an operator can
restore configuration without the Actions workflow. Do not assume disabling the
system Entra profile or adding a tenant-wide bypass is available or acceptable.

| Area | Positive/negative probes and corroborating evidence |
|---|---|
| Microsoft 365 | Expected acquisition for Exchange/SharePoint, sign-in success, source-IP/signaling and CA results; no Internet Access fallback for Microsoft destinations |
| Internet filtering | Allow/block category and URL, unmatched defaults, V1/V2 coexistence, lower-profile shadowing, QUIC/TCP and TLS/SNI limits |
| Private Access | Entitled/non-entitled users, winning forwarding profile, acquired ports/protocols, connector reachability and application authorization |
| Private DNS | Root/suffix/short-name cases where intended, split DNS, negative answers, connector DNS reachability, client/platform behavior |
| Branch Baseline | Non-client traffic, applicable web/threat/TLS/firewall behavior, tunnel/BGP health; do not assume user CA profiles apply |

Use synthetic destinations and a small pilot population. Correlate timestamps and
test IDs against GSA traffic/connections, Entra sign-in/CA logs, connector health
and branch events. Keep user identity, destination URLs and topology out of public
artifacts. Account for documented propagation delays; no matching log is **not**
proof of successful enforcement.

Stop on unintended access, lost access, failed sign-in, missing DNS, policy
shadowing, or incomplete verification. Restore through the independent management
path, then verify both configuration and traffic. Do not continue later dependency
stages after a partial failure or silently retry ambiguous configuration creates.

The repository currently runs only offline decision-table and transport tests.
There is no claim of tenant traffic verification or unattended recovery.
