# OpenBSD's imsg, for the Linux fuzz builds

`imsg.c`, `imsg-buffer.c` and `imsg.h` are OpenBSD's, unchanged, from
`lib/libutil` (imsg.c 1.44, imsg-buffer.c 1.42, imsg.h 1.25, 2026-09-04).
`imsg.h` is the same as the one OpenBSD 8.0 installs. They carry their own ISC
licence.

Only the Linux libFuzzer builds in `.github/workflows/fuzz.yml` use them, with
`-I tests/fuzz/compat`, as OpenBSD's -portable projects do. ntpgeo and its
tests on OpenBSD use the system's imsg and never compile these. `freezero`,
which they need and glibc lacks, is in `../compat.c`.

Copy them again, unchanged, when ntpgeo moves to an OpenBSD release whose
`/usr/include/imsg.h` differs from this one.
