#ifndef NTPGEO_SHUTDOWN_REPORT_H
#define NTPGEO_SHUTDOWN_REPORT_H

static inline void
shutdown_report_u64(const char *field, unsigned long long value, const char *meaning)
{
	fprintf(stderr, "    %-20s %-20llu  %s\n", field, value, meaning);
}

static inline void
shutdown_report_header(void)
{
	fprintf(stderr, "\033[1m    %-20s %-20s  %s\033[0m\n", "Field", "Value", "Meaning");
}

static inline void
shutdown_report_u32(const char *field, unsigned int value, const char *meaning)
{
	fprintf(stderr, "    %-20s %-20u  %s\n", field, value, meaning);
}

static inline void
shutdown_report_text(const char *field, const char *value, const char *meaning)
{
	fprintf(stderr, "    %-20s %-20s  %s\n", field, value, meaning);
}

static inline void
shutdown_report_double(const char *field, double value, const char *meaning)
{
	char formatted[64];
	snprintf(formatted, sizeof(formatted), "%.3f ms", value);
	shutdown_report_text(field, formatted, meaning);
}

#endif
