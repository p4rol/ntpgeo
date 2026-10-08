#ifndef UI_CATALOG_H
#define UI_CATALOG_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Presentation labels only: common ISO codes, with the original code as the
 * fallback. This is not another lookup/attribution source or country database.
 */
static inline const char *
ui_country_name(const char *code)
{
	static const struct { const char *code, *name; } names[] = {
		{"??", "Unknown"}, {"AE", "United Arab Emirates"}, {"AR", "Argentina"},
		{"AT", "Austria"}, {"AU", "Australia"}, {"BD", "Bangladesh"},
		{"BE", "Belgium"}, {"BG", "Bulgaria"}, {"BH", "Bahrain"},
		{"BR", "Brazil"}, {"BT", "Bhutan"}, {"BY", "Belarus"},
		{"CA", "Canada"}, {"CH", "Switzerland"}, {"CL", "Chile"}, {"CN", "China"},
		{"CO", "Colombia"}, {"CZ", "Czechia"}, {"DE", "Germany"}, {"DK", "Denmark"},
		{"EG", "Egypt"}, {"ES", "Spain"}, {"FI", "Finland"}, {"FR", "France"},
		{"GB", "United Kingdom"}, {"GR", "Greece"}, {"HK", "Hong Kong"},
		{"HU", "Hungary"}, {"ID", "Indonesia"}, {"IE", "Ireland"}, {"IL", "Israel"},
		{"IN", "India"}, {"IQ", "Iraq"}, {"IR", "Iran"}, {"IS", "Iceland"}, {"IT", "Italy"},
		{"JO", "Jordan"}, {"JP", "Japan"}, {"KE", "Kenya"}, {"KR", "South Korea"},
		{"KW", "Kuwait"}, {"KZ", "Kazakhstan"}, {"LB", "Lebanon"},
		{"LT", "Lithuania"}, {"LU", "Luxembourg"}, {"LV", "Latvia"}, {"MA", "Morocco"},
		{"MD", "Moldova"}, {"MX", "Mexico"}, {"MY", "Malaysia"}, {"NG", "Nigeria"},
		{"NL", "Netherlands"}, {"NO", "Norway"}, {"NZ", "New Zealand"}, {"OM", "Oman"}, {"PE", "Peru"},
		{"PH", "Philippines"}, {"PK", "Pakistan"}, {"PL", "Poland"}, {"PT", "Portugal"},
		{"QA", "Qatar"}, {"RO", "Romania"}, {"RS", "Serbia"}, {"RU", "Russia"}, {"SA", "Saudi Arabia"},
		{"SE", "Sweden"}, {"SG", "Singapore"}, {"TH", "Thailand"}, {"TN", "Tunisia"}, {"TR", "Turkey"},
		{"TW", "Taiwan"}, {"UA", "Ukraine"}, {"US", "United States"},
		{"VE", "Venezuela"}, {"VN", "Vietnam"}, {"ZA", "South Africa"}
	};
	if (code == NULL || code[0] == '\0')
		return "Unknown";
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (strcmp(code, names[i].code) == 0)
			return names[i].name;
	return code;
}

/* User-provided cosmetic aliases, not ASN database facts or attribution. Only
 * this table owns the overrides; off/unmapped always falls back to stored text.
 */
static inline const char *
ui_asn_display_name(uint32_t asn, const char *original, int aliases)
{
	static const struct { uint32_t asn; const char *name; } names[] = {
		{64498, "Zeta Online"}, {64505, "Sigma Link"}, {64504, "Omega Networks"},
		{64503, "Fibrelink"}, {64497, "Quantumnet"}, {64496, "Bluenet"}, {64499, "Arc/Zenith"}
	};
	if (aliases)
		for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
			if (asn == names[i].asn) return names[i].name;
	return original != NULL && original[0] != '\0' ? original : "unknown";
}

#endif
