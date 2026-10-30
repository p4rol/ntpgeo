/*
 * The cloud ranges table on its own: a file with nested prefixes in both
 * families, the longest match, regions and counts, and each error with its
 * line number.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../cloud_table.h"

static int
parse(const char *text, struct cloud_table *t, char *error, size_t size)
{
	/* fmemopen(3) takes no empty buffer. */
	FILE *f = text[0] == '\0' ? fopen("/dev/null", "r") :
				    fmemopen((void *)(uintptr_t)text,
					strlen(text), "r");
	int rc;

	assert(f != NULL);
	rc = cloud_table_parse(t, f, error, size);
	fclose(f);
	return rc;
}

static const struct cloud_entry *
find(const struct cloud_table *t, const char *text)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;

	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	if (inet_pton(AF_INET, text, &in4.sin_addr) == 1) {
		in4.sin_family = AF_INET;
		return cloud_table_lookup(t, (struct sockaddr *)&in4);
	}
	assert(inet_pton(AF_INET6, text, &in6.sin6_addr) == 1);
	in6.sin6_family = AF_INET6;
	return cloud_table_lookup(t, (struct sockaddr *)&in6);
}

static void
fails(const char *text, const char *message)
{
	struct cloud_table t;
	char error[256];

	assert(parse(text, &t, error, sizeof(error)) == -1);
	if (strstr(error, message) == NULL) {
		fprintf(stderr, "expected \"%s\", got \"%s\"\n", message,
		    error);
		assert(0);
	}
	assert(t.count == 0 && t.entries == NULL);
}

int
main(void)
{
	struct cloud_table t;
	const struct cloud_entry *e;
	char error[256];

	assert(parse(CLOUD_HEADER "\n"
				  "# fetched 2026-10-30T05:41:00Z providers 7\n"
				  "3.0.0.0/8\taws\tGLOBAL\n"
				  "3.5.140.0/22\taws\tap-northeast-2\n"
				  "3.5.140.128/25\toracle\tsomewhere\n"
				  "104.16.0.0/13\tcloudflare\t-\n"
				  "2600:1f00::/24\taws\tus-east-1\n"
				  "2600:1f18:4000::/36\tgoogle\tus-east4\n"
				  "0.0.0.0/0\tlinode\tAmsterdam, NL\n",
		   &t, error, sizeof(error)) == 0);
	assert(t.count == 7 && strcmp(t.fetched, "2026-10-30") == 0);
	assert(t.providers[CLOUD_AWS] == 3 && t.providers[CLOUD_GOOGLE] == 1);

	/* The longest prefix wins, in either family. */
	e = find(&t, "3.5.141.1");
	assert(e != NULL && e->provider == CLOUD_AWS && e->length == 22 &&
	    strcmp(cloud_table_region(&t, e), "ap-northeast-2") == 0);
	e = find(&t, "3.5.140.200");
	assert(e != NULL && e->provider == CLOUD_ORACLE);
	e = find(&t, "3.9.9.9");
	assert(e != NULL && strcmp(cloud_table_region(&t, e), "GLOBAL") == 0);
	e = find(&t, "104.20.1.1");
	assert(e != NULL && e->provider == CLOUD_CLOUDFLARE &&
	    strcmp(cloud_table_region(&t, e), "") == 0);
	e = find(&t, "2600:1f18:4abc::1");
	assert(e != NULL && e->provider == CLOUD_GOOGLE);
	e = find(&t, "2600:1f20::1");
	assert(e != NULL && e->provider == CLOUD_AWS && e->length == 24);
	assert(find(&t, "2001:db8::1") == NULL);
	/* A /0 holds everything else in its family. */
	e = find(&t, "198.51.100.1");
	assert(e != NULL && e->provider == CLOUD_LINODE &&
	    strcmp(cloud_table_region(&t, e), "Amsterdam, NL") == 0);
	assert(strcmp(cloud_provider_name(CLOUD_AZURE), "Azure") == 0 &&
	    strcmp(cloud_provider_key(CLOUD_DIGITALOCEAN), "digitalocean") ==
		0 &&
	    cloud_provider_name(CLOUD_NONE)[0] == '\0');
	cloud_table_clear(&t);
	assert(cloud_table_lookup(&t, NULL) == NULL);

	fails("", "empty file");
	fails("# something else\n", "line 1: not an ntpgeo-clouds 1 file");
	fails(CLOUD_HEADER "\n", "no prefixes");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\n", "line 2: expected 3");
	fails(CLOUD_HEADER "\n3.0.0.1/8\taws\tx\n", "line 2: invalid prefix");
	fails(CLOUD_HEADER "\n3.0.0.0/33\taws\tx\n", "invalid prefix");
	fails(CLOUD_HEADER "\nnot/8\taws\tx\n", "invalid prefix");
	fails(CLOUD_HEADER "\n3.0.0.0/8\tibm\tx\n", "unknown provider");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\t\n", "invalid region");
	/* 49 characters: one over. */
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\t"
			   "0123456789012345678901234567890123456789"
			   "012345678\n",
	    "invalid region");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\tx\n3.0.0.0/8\tgoogle\ty\n",
	    "listed twice");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\tx", "no final newline");
	printf("cloud table tests passed: longest match in both families, "
	       "regions, counts, errors\n");
	return 0;
}
