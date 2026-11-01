#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fetched.h"
#include "cloud_table.h"
#include "filecheck.h"

static const char *const provider_keys[CLOUD_PROVIDERS] = {"", "aws",
    "google", "azure", "oracle", "cloudflare", "digitalocean", "linode",
    "relay", "tor", "vultr", "fastly", "starlink", "googlebot", "bingbot",
    "gptbot", "drop", "censys", "hetzner", "ovh", "contabo", "alibaba",
    "tencent", "huawei-cloud"};
static const char *const provider_names[CLOUD_PROVIDERS] = {"", "AWS",
    "Google Cloud", "Azure", "Oracle Cloud", "Cloudflare", "DigitalOcean",
    "Linode", "iCloud Private Relay", "Tor exits", "Vultr", "Fastly",
    "Starlink", "Googlebot", "Bingbot", "GPTBot", "Spamhaus DROP", "Censys",
    "Hetzner", "OVHcloud", "Contabo", "Alibaba Cloud", "Tencent Cloud",
    "Huawei Cloud"};
/* What each provider's addresses are; "" for none. */
static const char *const provider_kinds[CLOUD_PROVIDERS] = {"", "cloud",
    "cloud", "cloud", "cloud", "cdn", "cloud", "cloud", "relay", "tor",
    "cloud", "cdn", "satellite", "crawler", "crawler", "crawler", "abuse",
    "scanner", "hosting", "hosting", "hosting", "hosting", "hosting",
    "hosting"};

enum {
	LINE_MAX_BYTES = 256,
	ENTRIES_MAX = 1000000
};

const char *
cloud_provider_name(int provider)
{
	return provider > CLOUD_NONE && provider < CLOUD_PROVIDERS ?
	    provider_names[provider] :
	    "";
}

const char *
cloud_provider_kind(int provider)
{
	return provider > CLOUD_NONE && provider < CLOUD_PROVIDERS ?
	    provider_kinds[provider] :
	    "";
}

const char *
cloud_provider_key(int provider)
{
	return provider > CLOUD_NONE && provider < CLOUD_PROVIDERS ?
	    provider_keys[provider] :
	    "";
}

void
cloud_table_clear(struct cloud_table *t)
{
	free(t->entries);
	free(t->bounds[0]);
	free(t->bounds[1]);
	free(t->regions);
	free(t->pool);
	memset(t, 0, sizeof(*t));
}

static size_t
address_bytes(int family)
{
	return family == AF_INET ? 4 : 16;
}

/* address/length, the host bits zero. */
static int
parse_prefix(const char *text, struct cloud_entry *e)
{
	char address[INET6_ADDRSTRLEN];
	const char *slash = strchr(text, '/'), *errstr;
	size_t i, n, bits;
	long long length;

	if (slash == NULL || (size_t)(slash - text) >= sizeof(address))
		return -1;
	memcpy(address, text, (size_t)(slash - text));
	address[slash - text] = '\0';
	memset(e->address, 0, sizeof(e->address));
	if (inet_pton(AF_INET, address, e->address) == 1)
		e->family = AF_INET;
	else if (inet_pton(AF_INET6, address, e->address) == 1)
		e->family = AF_INET6;
	else
		return -1;
	n = address_bytes(e->family);
	length = strtonum(slash + 1, 0, (long long)n * 8, &errstr);
	if (errstr != NULL)
		return -1;
	e->length = (uint8_t)length;
	/* No bit set past the prefix length. */
	for (i = 0; i < n; i++) {
		bits = (size_t)length > i * 8 ? (size_t)length - i * 8 : 0;
		if (bits < 8 && (e->address[i] & (0xffU >> bits)) != 0)
			return -1;
	}
	return 0;
}

static int
pool_add(struct cloud_table *t, const char *text, uint32_t *offset)
{
	size_t length = strlen(text) + 1;
	char *pool;

	if (t->pool_used + length > t->pool_capacity) {
		size_t capacity = t->pool_capacity ? t->pool_capacity * 2 :
						     65536;
		while (capacity < t->pool_used + length)
			capacity *= 2;
		if ((pool = realloc(t->pool, capacity)) == NULL)
			return -1;
		t->pool = pool;
		t->pool_capacity = capacity;
	}
	memcpy(t->pool + t->pool_used, text, length);
	*offset = (uint32_t)t->pool_used;
	t->pool_used += length;
	return 0;
}

static int
add_entry(struct cloud_table *t, char *line, char *error, size_t size,
    size_t lineno)
{
	struct cloud_entry e;
	char *provider, *region;
	size_t i;
	int p;

	provider = strchr(line, '\t');
	region = provider != NULL ? strchr(provider + 1, '\t') : NULL;
	if (region == NULL || strchr(region + 1, '\t') != NULL) {
		snprintf(error, size, "line %zu: expected 3 tab-separated "
				      "fields",
		    lineno);
		return -1;
	}
	*provider++ = '\0';
	*region++ = '\0';
	if (parse_prefix(line, &e) == -1) {
		snprintf(error, size, "line %zu: invalid prefix", lineno);
		return -1;
	}
	for (p = CLOUD_NONE + 1; p < CLOUD_PROVIDERS; p++)
		if (strcmp(provider, provider_keys[p]) == 0)
			break;
	if (p == CLOUD_PROVIDERS) {
		snprintf(error, size, "line %zu: unknown provider", lineno);
		return -1;
	}
	for (i = 0; region[i] != '\0'; i++)
		if ((unsigned char)region[i] < 0x20 ||
		    (unsigned char)region[i] > 0x7e)
			break;
	if (region[0] == '\0' || region[i] != '\0' ||
	    i > CLOUD_REGION_MAX) {
		snprintf(error, size, "line %zu: invalid region", lineno);
		return -1;
	}
	if (t->count == ENTRIES_MAX) {
		snprintf(error, size, "line %zu: too many prefixes", lineno);
		return -1;
	}
	if (t->count == t->capacity) {
		size_t capacity = t->capacity ? t->capacity * 2 : 4096;
		struct cloud_entry *entries = reallocarray(t->entries,
		    capacity, sizeof(*entries));
		if (entries == NULL) {
			snprintf(error, size, "out of memory");
			return -1;
		}
		t->entries = entries;
		t->capacity = capacity;
	}
	e.provider = (uint8_t)p;
	if (pool_add(t, strcmp(region, "-") == 0 ? "" : region,
		&e.region) == -1) {
		snprintf(error, size, "out of memory");
		return -1;
	}
	t->entries[t->count++] = e;
	t->providers[p]++;
	return 0;
}

static int
entry_compare(const void *a, const void *b)
{
	const struct cloud_entry *x = a, *y = b;

	if (x->family != y->family)
		return x->family < y->family ? -1 : 1;
	if (x->length != y->length)
		return x->length < y->length ? -1 : 1;
	return memcmp(x->address, y->address, address_bytes(x->family));
}

/* Entries in address order, a prefix before the prefixes inside it. */
static int
address_order(const void *a, const void *b)
{
	const struct cloud_entry *x = *(const struct cloud_entry *const *)a;
	const struct cloud_entry *y = *(const struct cloud_entry *const *)b;
	int c;

	if (x->family != y->family)
		return x->family < y->family ? -1 : 1;
	c = memcmp(x->address, y->address, address_bytes(x->family));
	if (c != 0)
		return c;
	return x->length < y->length ? -1 : x->length > y->length;
}

/* The last address a prefix holds. */
static void
prefix_last(const struct cloud_entry *e, uint8_t *last)
{
	size_t i, bits, n = address_bytes(e->family);

	memcpy(last, e->address, n);
	for (i = 0; i < n; i++) {
		bits = e->length > i * 8 ? e->length - i * 8 : 0;
		if (bits < 8)
			last[i] |= (uint8_t)(0xffU >> bits);
	}
}

/*
 * A boundary at address, after the ones before it. At the same address the
 * later owner wins; a boundary that changes nothing is dropped.
 */
static void
bound_add(struct cloud_table *t, int f, const uint8_t *address, size_t n,
    uint32_t owner)
{
	struct cloud_bound *b = t->bounds[f];
	size_t count = t->bound_count[f];

	if (count > 0 && memcmp(b[count - 1].address, address, n) == 0)
		count--;
	if ((count > 0 && b[count - 1].owner == owner) ||
	    (count == 0 && owner == CLOUD_NO_OWNER)) {
		t->bound_count[f] = count;
		return;
	}
	memset(b[count].address, 0, sizeof(b[count].address));
	memcpy(b[count].address, address, n);
	b[count].owner = owner;
	t->bound_count[f] = count + 1;
}

/* The innermost open prefix ends: what held it holds the next address. */
static void
bound_pop(struct cloud_table *t, const struct cloud_entry **stack,
    size_t *depth)
{
	const struct cloud_entry *top = stack[--*depth];
	uint8_t next[16];
	size_t n = address_bytes(top->family);
	int f = top->family == AF_INET6;

	prefix_last(top, next);
	/* Plus one; nothing follows the last address of the family. */
	while (n-- > 0)
		if (++next[n] != 0)
			break;
	if (n == (size_t)-1)
		return;
	bound_add(t, f, next, address_bytes(top->family),
	    *depth > 0 ? (uint32_t)(stack[*depth - 1] - t->entries) :
			 CLOUD_NO_OWNER);
}

/*
 * The prefixes as sorted boundaries, so a lookup is one binary search.
 * Prefixes nest or do not meet, so a stack of the open ones, outermost
 * first, gives each stretch of addresses its longest prefix.
 */
static int
flatten(struct cloud_table *t)
{
	const struct cloud_entry **order, *stack[129];
	uint8_t last[16];
	size_t i, depth = 0, family[2] = {0, 0};
	int f;

	if ((order = calloc(t->count, sizeof(*order))) == NULL)
		return -1;
	for (i = 0; i < t->count; i++) {
		order[i] = &t->entries[i];
		family[t->entries[i].family == AF_INET6]++;
	}
	for (f = 0; f < 2; f++)
		if ((t->bounds[f] = calloc(2 * family[f] + 1,
			 sizeof(*t->bounds[f]))) == NULL) {
			free(order);
			return -1;
		}
	qsort(order, t->count, sizeof(*order), address_order);
	for (i = 0; i < t->count; i++) {
		const struct cloud_entry *e = order[i];
		size_t n = address_bytes(e->family);

		while (depth > 0 && stack[depth - 1]->family != e->family)
			bound_pop(t, stack, &depth);
		while (depth > 0) {
			prefix_last(stack[depth - 1], last);
			if (memcmp(e->address, last, n) <= 0)
				break;
			bound_pop(t, stack, &depth);
		}
		bound_add(t, e->family == AF_INET6, e->address, n,
		    (uint32_t)(e - t->entries));
		stack[depth++] = e;
	}
	while (depth > 0)
		bound_pop(t, stack, &depth);
	free(order);
	return 0;
}

static void
fetched_date(struct cloud_table *t, const char *line)
{
	static const char prefix[] = "# fetched ";

	if (strncmp(line, prefix, sizeof(prefix) - 1) == 0 &&
	    strlen(line) >= sizeof(prefix) - 1 + 10) {
		strlcpy(t->fetched, line + sizeof(prefix) - 1,
		    sizeof(t->fetched));
		fetched_changed(line, t->changed, sizeof(t->changed));
	}
}

/* Entries in region order, to number the regions. */
static const struct cloud_table *region_sort_table;

static int
region_order(const void *a, const void *b)
{
	const struct cloud_entry *x = *(const struct cloud_entry *const *)a;
	const struct cloud_entry *y = *(const struct cloud_entry *const *)b;

	if (x->provider != y->provider)
		return x->provider < y->provider ? -1 : 1;
	return strcmp(region_sort_table->pool + x->region,
	    region_sort_table->pool + y->region);
}

/*
 * One region per provider and region name, in that order; every entry
 * gets its region's number.
 */
static int
number_regions(struct cloud_table *t)
{
	struct cloud_entry **order;
	size_t i, n = 0;
	int p;

	if ((order = calloc(t->count, sizeof(*order))) == NULL ||
	    (t->regions = calloc(t->count, sizeof(*t->regions))) == NULL) {
		free(order);
		return -1;
	}
	for (i = 0; i < t->count; i++)
		order[i] = &t->entries[i];
	region_sort_table = t;
	qsort(order, t->count, sizeof(*order), region_order);
	for (i = 0; i < t->count; i++) {
		if (i == 0 || region_order(&order[i - 1], &order[i]) != 0) {
			t->regions[n].provider = order[i]->provider;
			t->regions[n].name = order[i]->region;
			n++;
		}
		order[i]->region_id = (uint32_t)(n - 1);
	}
	free(order);
	t->region_count = n;
	for (p = 0, i = 0; p <= CLOUD_PROVIDERS; p++) {
		while (i < n && t->regions[i].provider < p)
			i++;
		t->region_first[p] = i;
	}
	return 0;
}

int
cloud_table_parse(struct cloud_table *t, FILE *f, char *error, size_t size)
{
	char line[LINE_MAX_BYTES + 2];
	size_t lines = 0, i;

	memset(t, 0, sizeof(*t));
	while (fgets(line, sizeof(line), f) != NULL) {
		size_t length = strlen(line);
		lines++;
		if (length == 0 || line[length - 1] != '\n') {
			snprintf(error, size,
			    "line %zu: too long or no final newline", lines);
			goto fail;
		}
		line[--length] = '\0';
		if (lines == 1) {
			if (strcmp(line, CLOUD_HEADER) != 0 &&
			    strcmp(line, CLOUD_HEADER_OLD) != 0) {
				snprintf(error, size,
				    "line 1: not an ntpgeo-kinds 1 file");
				goto fail;
			}
			continue;
		}
		if (line[0] == '#') {
			fetched_date(t, line);
			continue;
		}
		if (add_entry(t, line, error, size, lines) == -1)
			goto fail;
	}
	if (ferror(f)) {
		snprintf(error, size, "read error: %s", strerror(errno));
		goto fail;
	}
	if (t->count == 0) {
		snprintf(error, size,
		    lines == 0 ? "empty file" : "no prefixes");
		goto fail;
	}
	qsort(t->entries, t->count, sizeof(*t->entries), entry_compare);
	for (i = 1; i < t->count; i++)
		if (entry_compare(&t->entries[i - 1], &t->entries[i]) == 0) {
			snprintf(error, size, "a prefix is listed twice");
			goto fail;
		}
	if (number_regions(t) == -1 || flatten(t) == -1) {
		snprintf(error, size, "out of memory");
		goto fail;
	}
	return 0;
fail:
	cloud_table_clear(t);
	return -1;
}

int
cloud_table_load(struct cloud_table *t, const char *path, char *error,
    size_t size)
{
	FILE *f;
	int fd, rc;

	memset(t, 0, sizeof(*t));
	if ((fd = filecheck_open(path, FILECHECK_DATA, error, size)) == -1)
		return -1;
	if ((f = fdopen(fd, "r")) == NULL) {
		snprintf(error, size, "%s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	rc = cloud_table_parse(t, f, error, size);
	fclose(f);
	return rc;
}

const struct cloud_entry *
cloud_table_lookup(const struct cloud_table *t, const struct sockaddr *sa)
{
	const struct cloud_bound *b;
	const uint8_t *address;
	size_t n, low = 0, high, middle;
	uint32_t owner;
	int f;

	if (t == NULL || t->count == 0)
		return NULL;
	if (sa->sa_family == AF_INET)
		address = (const uint8_t *)&((const struct sockaddr_in *)sa)
			      ->sin_addr;
	else if (sa->sa_family == AF_INET6)
		address = (const uint8_t *)&((const struct sockaddr_in6 *)sa)
			      ->sin6_addr;
	else
		return NULL;
	n = address_bytes(sa->sa_family);
	f = sa->sa_family == AF_INET6;
	b = t->bounds[f];
	/* The last boundary at or before the address. */
	high = t->bound_count[f];
	while (low < high) {
		middle = low + (high - low) / 2;
		if (memcmp(b[middle].address, address, n) <= 0)
			low = middle + 1;
		else
			high = middle;
	}
	if (low == 0 || (owner = b[low - 1].owner) == CLOUD_NO_OWNER)
		return NULL;
	return &t->entries[owner];
}

const char *
cloud_table_region(const struct cloud_table *t, const struct cloud_entry *e)
{
	return t != NULL && e != NULL ? t->pool + e->region : "";
}

const char *
cloud_table_region_name(const struct cloud_table *t, size_t region_id)
{
	return t != NULL && region_id < t->region_count ?
	    t->pool + t->regions[region_id].name :
	    "";
}
