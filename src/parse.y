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
 * ntpgeo.conf(5): one setting per line, read into struct options before
 * the command line overrides it. The lexer follows ntpd's parse.y.
 */

%{
#include <sys/types.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "filecheck.h"
#include "options.h"
#include "log.h"

static struct file {
	FILE *stream;
	const char *name;
	int lineno;
	int errors;
} *file, topfile;

int yyparse(void);
int yylex(void);
int yyerror(const char *, ...) __attribute__((__format__(printf, 1, 2)))
    __attribute__((__nonnull__(1)));
static int kw_cmp(const void *, const void *);
static int lookup(char *);
static int lgetc(int);
static int lungetc(int);
static int findeol(void);

static struct options *conf;
/* Each setting may be given once. */
enum {
	SET_INTERFACE = 1 << 0,
	SET_BUFFER = 1 << 1,
	SET_DATABASE = 1 << 2,
	SET_RETENTION = 1 << 3,
	SET_COUNTRY = 1 << 4,
	SET_NETWORK = 1 << 5,
	SET_NETWORK_URL = 1 << 6,
	SET_NAMES = 1 << 7,
	SET_TRACKING = 1 << 8,
	SET_MEMORY = 1 << 9,
	SET_CLOUD = 1 << 10,
	SET_REGISTRY = 1 << 11
};
static unsigned int conf_set;
static int setting(unsigned int, const char *);
static int conf_path(char *, size_t, char *, const char *);

typedef struct {
	union {
		long long number;
		char *string;
	} v;
	int lineno;
} YYSTYPE;

%}

%token ADDRESS BUFFER CAPTURE CLOUD COUNTRY DATABASE DAYS FROM HOURS KIND
%token MAXMEMORY REGISTRY
%token NAMES NETWORK NO ON RETENTION TRACKING YES
%token ERROR
%token <v.string> STRING
%token <v.number> NUMBER
%type <v.number> size unit yesno
%%

grammar		: /* empty */
		| grammar '\n'
		| grammar main '\n'
		| grammar error '\n'		{ file->errors++; }
		;

main		: CAPTURE ON STRING {
			if (conf_path(conf->iface_name,
			    sizeof(conf->iface_name), $3, "interface") == -1 ||
			    setting(SET_INTERFACE, "capture on") == -1)
				YYERROR;
		}
		| CAPTURE BUFFER size {
			if (setting(SET_BUFFER, "capture buffer") == -1)
				YYERROR;
			if ($3 > INT_MAX) {
				yyerror("capture buffer: at most 2G");
				YYERROR;
			}
			conf->bpf_buffer_size = (uint32_t)$3;
			conf->bpf_buffer_set = 1;
		}
		| CAPTURE DATABASE STRING {
			if (conf_path(conf->db_path, sizeof(conf->db_path), $3,
			    "capture database") == -1 ||
			    setting(SET_DATABASE, "capture database") == -1)
				YYERROR;
		}
		| CAPTURE RETENTION NUMBER unit {
			if (setting(SET_RETENTION, "capture retention") == -1)
				YYERROR;
			if (options_retention($3, (int)$4,
			    &conf->retention_minutes) == -1) {
				yyerror("capture retention: 1 to 400 days, "
				    "or 24 hours and more");
				YYERROR;
			}
		}
		| kinds DATABASE STRING {
			if (conf_path(conf->cloud_path,
			    sizeof(conf->cloud_path), $3,
			    "kind database") == -1 ||
			    setting(SET_CLOUD, "kind database") == -1)
				YYERROR;
		}
		| REGISTRY DATABASE STRING {
			if (conf_path(conf->registry_path,
			    sizeof(conf->registry_path), $3,
			    "registry database") == -1 ||
			    setting(SET_REGISTRY, "registry database") == -1)
				YYERROR;
		}
		| COUNTRY DATABASE STRING {
			if (conf_path(conf->geoip_path,
			    sizeof(conf->geoip_path), $3,
			    "country database") == -1 ||
			    setting(SET_COUNTRY, "country database") == -1)
				YYERROR;
			conf->geoip_set = 1;
		}
		| NETWORK DATABASE STRING {
			if (conf_path(conf->asn_mode, sizeof(conf->asn_mode),
			    $3, "network database") == -1 ||
			    setting(SET_NETWORK, "network database") == -1)
				YYERROR;
		}
		| NETWORK DATABASE FROM STRING {
			if (setting(SET_NETWORK_URL,
			    "network database from") == -1) {
				free($4);
				YYERROR;
			}
			if (strncmp($4, "https://", 8) != 0 ||
			    strlcpy(conf->asn_url, $4, sizeof(conf->asn_url)) >=
			    sizeof(conf->asn_url)) {
				yyerror("network database from: an https:// "
				    "URL");
				free($4);
				YYERROR;
			}
			free($4);
		}
		| NETWORK NAMES STRING {
			if (conf_path(conf->peeringdb_path,
			    sizeof(conf->peeringdb_path), $3,
			    "network names") == -1 ||
			    setting(SET_NAMES, "network names") == -1)
				YYERROR;
		}
		| ADDRESS TRACKING yesno {
			if (setting(SET_TRACKING, "address tracking") == -1)
				YYERROR;
			conf->no_tracking = !$3;
		}
		| ADDRESS MAXMEMORY size {
			if (setting(SET_MEMORY, "address max-memory") == -1)
				YYERROR;
			if ($3 < OPTIONS_MEMORY_MIN) {
				yyerror("address max-memory: 16M or more");
				YYERROR;
			}
			conf->memory_budget = (uint64_t)$3;
		}
		;

size		: NUMBER {
			if ($1 < 1) {
				yyerror("size must be positive");
				YYERROR;
			}
			$$ = $1;
		}
		| STRING {
			long long value;

			if (options_size($1, LLONG_MAX, &value) == -1) {
				yyerror("invalid size: %s (use bytes or K/M/G)",
				    $1);
				free($1);
				YYERROR;
			}
			free($1);
			$$ = value;
		}
		;

unit		: DAYS		{ $$ = 'd'; }
		| HOURS		{ $$ = 'h'; }
		;

/* "cloud database" was its name in 3.41.0 and 3.42.0. */
kinds		: KIND
		| CLOUD
		;

yesno		: YES		{ $$ = 1; }
		| NO		{ $$ = 0; }
		;

%%

struct keywords {
	const char *k_name;
	int k_val;
};

int
yyerror(const char *fmt, ...)
{
	va_list ap;
	char *msg;

	file->errors++;
	va_start(ap, fmt);
	if (vasprintf(&msg, fmt, ap) == -1)
		fatalx("yyerror vasprintf");
	va_end(ap);
	log_warnx("%s:%d: %s", file->name, yylval.lineno, msg);
	free(msg);
	return (0);
}

static int
setting(unsigned int bit, const char *name)
{
	if (conf_set & bit) {
		yyerror("%s is set twice", name);
		return (-1);
	}
	conf_set |= bit;
	return (0);
}

/* Takes ownership of value. */
static int
conf_path(char *to, size_t size, char *value, const char *what)
{
	int result = 0;

	if (value[0] == '\0' || strlcpy(to, value, size) >= size) {
		yyerror("%s: %s", what, value[0] == '\0' ? "empty" :
		    "too long");
		result = -1;
	}
	free(value);
	return (result);
}

static int
kw_cmp(const void *k, const void *e)
{
	return (strcmp(k, ((const struct keywords *)e)->k_name));
}

static int
lookup(char *s)
{
	/* This has to be sorted always. */
	static const struct keywords keywords[] = {
		{ "address",		ADDRESS},
		{ "buffer",		BUFFER},
		{ "capture",		CAPTURE},
		{ "cloud",		CLOUD},
		{ "country",		COUNTRY},
		{ "database",		DATABASE},
		{ "day",		DAYS},
		{ "days",		DAYS},
		{ "from",		FROM},
		{ "hour",		HOURS},
		{ "hours",		HOURS},
		{ "kind",		KIND},
		{ "max-memory",		MAXMEMORY},
		{ "names",		NAMES},
		{ "network",		NETWORK},
		{ "no",			NO},
		{ "on",			ON},
		{ "registry",		REGISTRY},
		{ "retention",		RETENTION},
		{ "tracking",		TRACKING},
		{ "yes",		YES}
	};
	const struct keywords *p;

	p = bsearch(s, keywords, sizeof(keywords)/sizeof(keywords[0]),
	    sizeof(keywords[0]), kw_cmp);

	if (p)
		return (p->k_val);
	else
		return (STRING);
}

#define MAXPUSHBACK	128

static char pushback_buffer[MAXPUSHBACK];
static int pushback_index = 0;

static int
lgetc(int quotec)
{
	int c, next;

	if (pushback_index)
		return ((unsigned char)pushback_buffer[--pushback_index]);

	if (quotec) {
		if ((c = getc(file->stream)) == EOF) {
			yyerror("reached end of file while parsing "
			    "quoted string");
			return (EOF);
		}
		return (c);
	}

	while ((c = getc(file->stream)) == '\\') {
		next = getc(file->stream);
		if (next != '\n') {
			c = next;
			break;
		}
		yylval.lineno = file->lineno;
		file->lineno++;
	}
	return (c);
}

static int
lungetc(int c)
{
	if (c == EOF)
		return (EOF);
	if (pushback_index < MAXPUSHBACK-1)
		return (pushback_buffer[pushback_index++] = (char)c);
	else
		return (EOF);
}

static int
findeol(void)
{
	int c;

	pushback_index = 0;

	/* skip to either EOF or the first real EOL */
	while (1) {
		c = lgetc(0);
		if (c == '\n') {
			file->lineno++;
			break;
		}
		if (c == EOF)
			break;
	}
	return (ERROR);
}

int
yylex(void)
{
	char buf[PATH_MAX + 16];
	char *p;
	int quotec, next, c;
	int token;

	p = buf;
	while ((c = lgetc(0)) == ' ' || c == '\t')
		; /* nothing */

	yylval.lineno = file->lineno;
	if (c == '#')
		while ((c = lgetc(0)) != '\n' && c != EOF)
			; /* nothing */

	switch (c) {
	case '\'':
	case '"':
		quotec = c;
		while (1) {
			if ((c = lgetc(quotec)) == EOF)
				return (0);
			if (c == '\n') {
				file->lineno++;
				continue;
			} else if (c == '\\') {
				if ((next = lgetc(quotec)) == EOF)
					return (0);
				if (next == quotec || next == ' ' ||
				    next == '\t')
					c = next;
				else if (next == '\n') {
					file->lineno++;
					continue;
				} else
					lungetc(next);
			} else if (c == quotec) {
				*p = '\0';
				break;
			} else if (c == '\0') {
				yyerror("syntax error");
				return (findeol());
			}
			if (p + 1 >= buf + sizeof(buf) - 1) {
				yyerror("string too long");
				return (findeol());
			}
			*p++ = (char)c;
		}
		yylval.v.string = strdup(buf);
		if (yylval.v.string == NULL)
			fatal("yylex: strdup");
		return (STRING);
	}

#define allowed_to_end_number(x) \
	(isspace(x) || x == ')' || x ==',' || x == '/' || x == '}' || x == '=')

	if (c == '-' || isdigit(c)) {
		do {
			*p++ = (char)c;
			if ((size_t)(p-buf) >= sizeof(buf)) {
				yyerror("string too long");
				return (findeol());
			}
		} while ((c = lgetc(0)) != EOF && isdigit(c));
		lungetc(c);
		if (p == buf + 1 && buf[0] == '-')
			goto nodigits;
		if (c == EOF || allowed_to_end_number(c)) {
			const char *errstr = NULL;

			*p = '\0';
			yylval.v.number = strtonum(buf, LLONG_MIN,
			    LLONG_MAX, &errstr);
			if (errstr) {
				yyerror("\"%s\" invalid number: %s",
				    buf, errstr);
				return (findeol());
			}
			return (NUMBER);
		} else {
nodigits:
			while (p > buf + 1)
				lungetc((unsigned char)*--p);
			c = (unsigned char)*--p;
			if (c == '-')
				return (c);
		}
	}

/* Unlike ntpd's, '/' may continue a word: paths need no quotes. */
#define allowed_in_string(x) \
	(isalnum(x) || (ispunct(x) && x != '(' && x != ')' && \
	x != '{' && x != '}' && x != '<' && x != '>' && \
	x != '!' && x != '=' && x != '#' && x != ','))

	if (isalnum(c) || c == ':' || c == '_' || c == '*' || c == '/') {
		do {
			*p++ = (char)c;
			if ((size_t)(p-buf) >= sizeof(buf)) {
				yyerror("string too long");
				return (findeol());
			}
		} while ((c = lgetc(0)) != EOF && (allowed_in_string(c)));
		lungetc(c);
		*p = '\0';
		if ((token = lookup(buf)) == STRING)
			if ((yylval.v.string = strdup(buf)) == NULL)
				fatal("yylex: strdup");
		return (token);
	}
	if (c == '\n') {
		yylval.lineno = file->lineno;
		file->lineno++;
	}
	if (c == EOF)
		return (0);
	return (c);
}

int
parse_config(const char *filename, int must_exist, struct options *o)
{
	char error[PATH_MAX + 128];
	int errors, fd;

	conf = o;
	conf_set = 0;
	pushback_index = 0;
	file = &topfile;
	memset(file, 0, sizeof(*file));
	file->name = filename;
	file->lineno = 1;
	if ((fd = filecheck_open(filename, FILECHECK_CONFIG, error,
	    sizeof(error))) == -1) {
		if (errno == ENOENT && !must_exist)
			return (0);
		log_warnx("%s", error);
		return (-1);
	}
	if ((file->stream = fdopen(fd, "r")) == NULL) {
		log_warn("%s", filename);
		close(fd);
		return (-1);
	}
	yyparse();
	errors = file->errors;
	fclose(file->stream);
	file = NULL;
	return (errors ? -1 : 0);
}
