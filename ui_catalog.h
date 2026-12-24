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
#ifndef UI_CATALOG_H
#define UI_CATALOG_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Presentation labels only: ISO-3166-1 alpha-2 codes, with the original code
 * as the fallback. This is not another lookup/attribution source or database.
 */
static inline const char *
ui_country_name(const char *code)
{
	size_t i;
	static const struct {
		const char *code, *name;
	} names[] = {{"??", "Unknown"}, {"AD", "Andorra"},
	    {"AE", "United Arab Emirates"}, {"AF", "Afghanistan"},
	    {"AG", "Antigua and Barbuda"}, {"AI", "Anguilla"},
	    {"AL", "Albania"}, {"AM", "Armenia"}, {"AO", "Angola"},
	    {"AQ", "Antarctica"}, {"AR", "Argentina"}, {"AS", "American Samoa"},
	    {"AT", "Austria"}, {"AU", "Australia"}, {"AW", "Aruba"},
	    {"AX", "Aland Islands"}, {"AZ", "Azerbaijan"},
	    {"BA", "Bosnia and Herzegovina"}, {"BB", "Barbados"},
	    {"BD", "Bangladesh"}, {"BE", "Belgium"}, {"BF", "Burkina Faso"},
	    {"BG", "Bulgaria"}, {"BH", "Bahrain"}, {"BI", "Burundi"},
	    {"BJ", "Benin"}, {"BL", "Saint Barthelemy"}, {"BM", "Bermuda"},
	    {"BN", "Brunei"}, {"BO", "Bolivia"},
	    {"BQ", "Bonaire, Sint Eustatius and Saba"}, {"BR", "Brazil"},
	    {"BS", "Bahamas"}, {"BT", "Bhutan"}, {"BV", "Bouvet Island"},
	    {"BW", "Botswana"}, {"BY", "Belarus"}, {"BZ", "Belize"},
	    {"CA", "Canada"}, {"CC", "Cocos Islands"},
	    {"CD", "Democratic Republic of the Congo"},
	    {"CF", "Central African Republic"}, {"CG", "Republic of the Congo"},
	    {"CH", "Switzerland"}, {"CI", "Cote d'Ivoire"},
	    {"CK", "Cook Islands"}, {"CL", "Chile"}, {"CM", "Cameroon"},
	    {"CN", "China"}, {"CO", "Colombia"}, {"CR", "Costa Rica"},
	    {"CU", "Cuba"}, {"CV", "Cape Verde"}, {"CW", "Curacao"},
	    {"CX", "Christmas Island"}, {"CY", "Cyprus"}, {"CZ", "Czechia"},
	    {"DE", "Germany"}, {"DJ", "Djibouti"}, {"DK", "Denmark"},
	    {"DM", "Dominica"}, {"DO", "Dominican Republic"}, {"DZ", "Algeria"},
	    {"EC", "Ecuador"}, {"EE", "Estonia"}, {"EG", "Egypt"},
	    {"EH", "Western Sahara"}, {"ER", "Eritrea"}, {"ES", "Spain"},
	    {"ET", "Ethiopia"}, {"FI", "Finland"}, {"FJ", "Fiji"},
	    {"FK", "Falkland Islands"}, {"FM", "Micronesia"},
	    {"FO", "Faroe Islands"}, {"FR", "France"}, {"GA", "Gabon"},
	    {"GB", "United Kingdom"}, {"GD", "Grenada"}, {"GE", "Georgia"},
	    {"GF", "French Guiana"}, {"GG", "Guernsey"}, {"GH", "Ghana"},
	    {"GI", "Gibraltar"}, {"GL", "Greenland"}, {"GM", "Gambia"},
	    {"GN", "Guinea"}, {"GP", "Guadeloupe"}, {"GQ", "Equatorial Guinea"},
	    {"GR", "Greece"},
	    {"GS", "South Georgia and South Sandwich Islands"},
	    {"GT", "Guatemala"}, {"GU", "Guam"}, {"GW", "Guinea-Bissau"},
	    {"GY", "Guyana"}, {"HK", "Hong Kong"},
	    {"HM", "Heard Island and McDonald Islands"}, {"HN", "Honduras"},
	    {"HR", "Croatia"}, {"HT", "Haiti"}, {"HU", "Hungary"},
	    {"ID", "Indonesia"}, {"IE", "Ireland"}, {"IL", "Israel"},
	    {"IM", "Isle of Man"}, {"IN", "India"},
	    {"IO", "British Indian Ocean Territory"}, {"IQ", "Iraq"},
	    {"IR", "Iran"}, {"IS", "Iceland"}, {"IT", "Italy"},
	    {"JE", "Jersey"}, {"JM", "Jamaica"}, {"JO", "Jordan"},
	    {"JP", "Japan"}, {"KE", "Kenya"}, {"KG", "Kyrgyzstan"},
	    {"KH", "Cambodia"}, {"KI", "Kiribati"}, {"KM", "Comoros"},
	    {"KN", "Saint Kitts and Nevis"}, {"KP", "North Korea"},
	    {"KR", "South Korea"}, {"KW", "Kuwait"}, {"KY", "Cayman Islands"},
	    {"KZ", "Kazakhstan"}, {"LA", "Laos"}, {"LB", "Lebanon"},
	    {"LC", "Saint Lucia"}, {"LI", "Liechtenstein"}, {"LK", "Sri Lanka"},
	    {"LR", "Liberia"}, {"LS", "Lesotho"}, {"LT", "Lithuania"},
	    {"LU", "Luxembourg"}, {"LV", "Latvia"}, {"LY", "Libya"},
	    {"MA", "Morocco"}, {"MC", "Monaco"}, {"MD", "Moldova"},
	    {"ME", "Montenegro"}, {"MF", "Saint Martin"}, {"MG", "Madagascar"},
	    {"MH", "Marshall Islands"}, {"MK", "North Macedonia"},
	    {"ML", "Mali"}, {"MM", "Myanmar"}, {"MN", "Mongolia"},
	    {"MO", "Macau"}, {"MP", "Northern Mariana Islands"},
	    {"MQ", "Martinique"}, {"MR", "Mauritania"}, {"MS", "Montserrat"},
	    {"MT", "Malta"}, {"MU", "Mauritius"}, {"MV", "Maldives"},
	    {"MW", "Malawi"}, {"MX", "Mexico"}, {"MY", "Malaysia"},
	    {"MZ", "Mozambique"}, {"NA", "Namibia"}, {"NC", "New Caledonia"},
	    {"NE", "Niger"}, {"NF", "Norfolk Island"}, {"NG", "Nigeria"},
	    {"NI", "Nicaragua"}, {"NL", "Netherlands"}, {"NO", "Norway"},
	    {"NP", "Nepal"}, {"NR", "Nauru"}, {"NU", "Niue"},
	    {"NZ", "New Zealand"}, {"OM", "Oman"}, {"PA", "Panama"},
	    {"PE", "Peru"}, {"PF", "French Polynesia"},
	    {"PG", "Papua New Guinea"}, {"PH", "Philippines"},
	    {"PK", "Pakistan"}, {"PL", "Poland"},
	    {"PM", "Saint Pierre and Miquelon"}, {"PN", "Pitcairn"},
	    {"PR", "Puerto Rico"}, {"PS", "Palestine"}, {"PT", "Portugal"},
	    {"PW", "Palau"}, {"PY", "Paraguay"}, {"QA", "Qatar"},
	    {"RE", "Reunion"}, {"RO", "Romania"}, {"RS", "Serbia"},
	    {"RU", "Russia"}, {"RW", "Rwanda"}, {"SA", "Saudi Arabia"},
	    {"SB", "Solomon Islands"}, {"SC", "Seychelles"}, {"SD", "Sudan"},
	    {"SE", "Sweden"}, {"SG", "Singapore"}, {"SH", "Saint Helena"},
	    {"SI", "Slovenia"}, {"SJ", "Svalbard and Jan Mayen"},
	    {"SK", "Slovakia"}, {"SL", "Sierra Leone"}, {"SM", "San Marino"},
	    {"SN", "Senegal"}, {"SO", "Somalia"}, {"SR", "Suriname"},
	    {"SS", "South Sudan"}, {"ST", "Sao Tome and Principe"},
	    {"SV", "El Salvador"}, {"SX", "Sint Maarten"}, {"SY", "Syria"},
	    {"SZ", "Eswatini"}, {"TC", "Turks and Caicos Islands"},
	    {"TD", "Chad"}, {"TF", "French Southern Territories"},
	    {"TG", "Togo"}, {"TH", "Thailand"}, {"TJ", "Tajikistan"},
	    {"TK", "Tokelau"}, {"TL", "Timor-Leste"}, {"TM", "Turkmenistan"},
	    {"TN", "Tunisia"}, {"TO", "Tonga"}, {"TR", "Turkey"},
	    {"TT", "Trinidad and Tobago"}, {"TV", "Tuvalu"}, {"TW", "Taiwan"},
	    {"TZ", "Tanzania"}, {"UA", "Ukraine"}, {"UG", "Uganda"},
	    {"UM", "United States Minor Outlying Islands"},
	    {"US", "United States"}, {"UY", "Uruguay"}, {"UZ", "Uzbekistan"},
	    {"VA", "Vatican City"}, {"VC", "Saint Vincent and the Grenadines"},
	    {"VE", "Venezuela"}, {"VG", "British Virgin Islands"},
	    {"VI", "U.S. Virgin Islands"}, {"VN", "Vietnam"}, {"VU", "Vanuatu"},
	    {"WF", "Wallis and Futuna"}, {"WS", "Samoa"}, {"YE", "Yemen"},
	    {"YT", "Mayotte"}, {"ZA", "South Africa"}, {"ZM", "Zambia"},
	    {"ZW", "Zimbabwe"}};
	if (code == NULL || code[0] == '\0')
		return "Unknown";
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (strcmp(code, names[i].code) == 0)
			return names[i].name;
	return code;
}

static inline char
ui_ascii_lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

/* haystack contains needle, ignoring ASCII case. */
static inline int
ui_contains_nocase(const char *haystack, const char *needle)
{
	size_t n = strlen(needle);
	for (;; haystack++) {
		size_t i = 0;
		while (i < n && haystack[i] != '\0' &&
		    ui_ascii_lower(haystack[i]) == ui_ascii_lower(needle[i]))
			i++;
		if (i == n)
			return 1;
		if (*haystack == '\0')
			return 0;
	}
}

/*
 * A PeeringDB name that is only a registry handle (one word with - or _,
 * like "CMNET-V4shandong-AS-AP") and already part of the registry text
 * says less than that text does.
 */
static inline int
ui_peeringdb_name_useful(const char *name, const char *original)
{
	if (name == NULL || name[0] == '\0')
		return 0;
	if (strchr(name, ' ') != NULL ||
	    (strchr(name, '-') == NULL && strchr(name, '_') == NULL))
		return 1;
	return original == NULL || !ui_contains_nocase(original, name);
}

/*
 * The network name shown. Tidy names (n) use, in order: the cosmetic
 * aliases below, the PeeringDB name when it says more than a handle, then
 * the registry (IPtoASN) text. Without tidy names: the registry text.
 * The aliases as shipped are examples on documentation AS numbers
 * (RFC 5398), which no real network uses: put your own here.
 * tests/test_licence.sh keeps the shipped ones on those numbers.
 */
static inline const char *
ui_asn_display_name(uint32_t asn, const char *original, const char *peeringdb,
    int tidy)
{
	static const struct {
		uint32_t asn;
		const char *name;
	} names[] = {{64498, "Zeta Online"}, {64504, "Omega Networks"},
	    {64503, "Fibrelink"}, {64497, "Quantumnet"}, {64496, "Bluenet"},
	    {64499, "Arc/Zenith"}};
	if (tidy) {
		size_t i;
		for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
			if (asn == names[i].asn)
				return names[i].name;
		if (ui_peeringdb_name_useful(peeringdb, original))
			return peeringdb;
	}
	return original != NULL && original[0] != '\0' ? original : "unknown";
}

#endif
