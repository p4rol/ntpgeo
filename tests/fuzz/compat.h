#ifndef NTPGEO_FUZZ_COMPAT_H
#define NTPGEO_FUZZ_COMPAT_H

/*
 * What the parsers use from OpenBSD's libc that Linux's lacks, for the
 * libFuzzer builds on Linux CI (compat.c, built with -D_GNU_SOURCE for
 * accept4 and fopencookie); nothing on OpenBSD.
 */
#if !defined(__OpenBSD__)
#include <sys/types.h>

#include <limits.h>
#include <stddef.h>
#include <stdio.h>

/* <sys/cdefs.h>'s mark for functions that never return. */
#ifndef __dead
#define __dead __attribute__((__noreturn__))
#endif
/* glibc's <limits.h> gives it only with _XOPEN_SOURCE; Linux's is 1024. */
#ifndef IOV_MAX
#define IOV_MAX 1024
#endif

long long strtonum(const char *, long long, long long, const char **);
/* For the copy of OpenBSD's imsg in compat/. */
void freezero(void *, size_t);
/* For log.c and options.c (the conf and control targets). */
const char *getprogname(void);
extern int optreset;
FILE *funopen(const void *, int (*)(void *, char *, int),
    int (*)(void *, const char *, int), off_t (*)(void *, off_t, int),
    int (*)(void *));
#endif

/* The version the view target's decoder and its seed agree on. */
#define NTPGEO_FUZZ_VERSION "fuzz"

#endif
