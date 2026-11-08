#ifndef NTPGEO_FUZZ_COMPAT_H
#define NTPGEO_FUZZ_COMPAT_H

/*
 * What the parsers use from OpenBSD's libc that Linux's lacks, for the
 * libFuzzer builds on Linux CI (compat.c); nothing on OpenBSD.
 */
#if !defined(__OpenBSD__)
#include <stddef.h>

long long strtonum(const char *, long long, long long, const char **);
/* For the copy of OpenBSD's imsg in compat/. */
void freezero(void *, size_t);
#endif

/* The version the view target's decoder and its seed agree on. */
#define NTPGEO_FUZZ_VERSION "fuzz"

#endif
