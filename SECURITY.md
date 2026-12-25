# Security

## Reporting a vulnerability

Please report a vulnerability privately: on GitHub, open the repository's
Security tab and choose "Report a vulnerability". Do not open a public
issue for it. Say which version you used (`ntpgeo -V`), what you did, and
what happened.

## Supported versions

Only the latest release gets security fixes.

## What ntpgeo can do

ntpgeo reads packets that anyone on the network can send, so it keeps root
only to start, and puts each part in a sandbox of its own.

- The capture process opens the BPF device as root, then chroots to
  `/var/empty`, becomes `_ntpgeo` and pledges `stdio bpf`. The device is
  inbound only and locked, so this process cannot send packets.
- The main process and the database writer run as the owner of the
  database directory, never as root. Only the writer can change the
  database.
- The database holds client addresses. Its directory, `/var/db/ntpgeo`, is
  owner-only.
- The control socket, `/var/run/ntpgeo.sock`, is open to root and group
  wheel only.
- ntpgeo opens no network connection. Separate helpers fetch the reference
  files over HTTPS, from cron, as `_ntpgeo`.

[docs/security.md](docs/security.md) gives the threat model, the pledges and
unveils of each process, and the limits.
