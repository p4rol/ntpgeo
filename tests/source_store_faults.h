#ifndef NTPGEO_SOURCE_STORE_FAULTS_H
#define NTPGEO_SOURCE_STORE_FAULTS_H

/*
 * Allocator hooks some tests give the source store. Those tests compile
 * accounting.c themselves with -DSOURCE_STORE_*=hook and -include this.
 */
#include <sys/types.h>

#include <stddef.h>

void *growth_calloc(size_t, size_t);
void *growth_mmap(void *, size_t, int, int, int, off_t);
int growth_munmap(void *, size_t);
int replay_unmap(void *, size_t);

#endif
