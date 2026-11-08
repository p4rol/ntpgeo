/*
 * The Linux libFuzzer builds only (-I tests/fuzz/include): the DLT_ values
 * packet_parse.c takes from OpenBSD's <net/bpf.h>, from libpcap. The seeds
 * are made with the same header, so they agree.
 */
#include <pcap/dlt.h>
