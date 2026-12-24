/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/*
 * The profile writer for make coverage, linked into every program that
 * build makes. LLVM's own writer opens its file at exit, which pledge(2)
 * punishes with SIGABRT; so each process opens <dir>/<pid>.profraw while it
 * still may (at start, and before each pledge or unveil), and writes into
 * it at exit or _exit. A child forked after pledge has no file of its own
 * and writes nothing. NTPGEO_COVERAGE_DIR names the directory.
 *
 * OpenBSD's profile runtime is built for platforms that register each
 * function as it starts, but clang puts the counters in ELF sections there;
 * the section bounds below take the place of that runtime's empty list.
 */
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Defined here, LLVM's writer at exit is left out. */
extern int __llvm_profile_runtime;
int __llvm_profile_runtime;

void __llvm_profile_set_filename(const char *);
int __llvm_profile_set_file_object(FILE *, int);
int __llvm_profile_write_file(void);

/* Where the linker put each section; weak, since some may be absent. */
#define BOUNDS(name, section)						\
	extern char __start_##section[]					\
	    __attribute__((weak, visibility("hidden")));		\
	extern char __stop_##section[]					\
	    __attribute__((weak, visibility("hidden")));		\
	char *__llvm_profile_begin_##name(void);			\
	char *__llvm_profile_end_##name(void);				\
	char *__llvm_profile_begin_##name(void)				\
	{								\
		return __start_##section;				\
	}								\
	char *__llvm_profile_end_##name(void)				\
	{								\
		return __stop_##section;				\
	}

BOUNDS(data, __llvm_prf_data)
BOUNDS(counters, __llvm_prf_cnts)
BOUNDS(bitmap, __llvm_prf_bits)
BOUNDS(names, __llvm_prf_names)
BOUNDS(vnodes, __llvm_prf_vnds)
BOUNDS(vtables, __llvm_prf_vtab)
BOUNDS(vtabnames, __llvm_prf_vns)

/* The value profiler's free nodes, as LLVM's ELF runtime sets them. */
extern char *CurrentVNode, *EndVNode;
char *CurrentVNode = __start___llvm_prf_vnds;
char *EndVNode = __stop___llvm_prf_vnds;

/* The same runtime's file also writes build ids; the profile needs none. */
int __llvm_write_binary_ids(void *);

int
__llvm_write_binary_ids(void *writer)
{
	(void)writer;
	return 0;
}

static FILE *profile;
static pid_t profile_pid = -1;
static int pledged;

/* This process's own file, unless pledge forbids opening one now. */
static void
coverage_open(void)
{
	char path[PATH_MAX];
	const char *dir;
	int n;

	if (profile_pid == getpid() || pledged)
		return;
	if ((dir = getenv("NTPGEO_COVERAGE_DIR")) == NULL)
		return;
	n = snprintf(path, sizeof(path), "%s/%ld.profraw", dir,
	    (long)getpid());
	if (n < 0 || (size_t)n >= sizeof(path))
		return;
	/* The writer wants the name too, though it writes to the file. */
	__llvm_profile_set_filename(path);
	if ((profile = fopen(path, "w")) != NULL)
		profile_pid = getpid();
}

static void
coverage_write(void)
{
	coverage_open();
	if (profile_pid != getpid())
		return;
	__llvm_profile_set_file_object(profile, 0);
	__llvm_profile_write_file();
	fclose(profile);
	profile_pid = -1;
}

__attribute__((constructor)) static void
coverage_start(void)
{
	coverage_open();
	atexit(coverage_write);
}

int
pledge(const char *promises, const char *execpromises)
{
	int (*real)(const char *, const char *);
	int ret;

	coverage_open();
	if ((real = (int (*)(const char *, const char *))dlsym(RTLD_NEXT,
	    "pledge")) == NULL)
		abort();
	ret = real(promises, execpromises);
	if (ret == 0 && promises != NULL)
		pledged = 1;
	return ret;
}

int
unveil(const char *path, const char *permissions)
{
	int (*real)(const char *, const char *);

	coverage_open();
	if ((real = (int (*)(const char *, const char *))dlsym(RTLD_NEXT,
	    "unveil")) == NULL)
		abort();
	return real(path, permissions);
}

/* Forked children leave by _exit, which skips atexit. */
void
_exit(int status)
{
	void (*real)(int);

	coverage_write();
	if ((real = (void (*)(int))dlsym(RTLD_NEXT, "_exit")) == NULL)
		abort();
	real(status);
	abort();
}
