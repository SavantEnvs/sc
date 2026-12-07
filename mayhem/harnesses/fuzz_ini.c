// libFuzzer harness: sc_ini_parse_string (ini/sc_ini.c) — the whole INI parser.
#include "sc_ini.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int on_item(void *arg, int line, const char *section, const char *key,
		   const char *value)
{
	size_t *total = arg;
	(void) line;
	// Touch every byte the parser hands back so ASan sees any overread.
	*total += strlen(section) + strlen(key) + strlen(value);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// sc_ini_parse_string takes a NUL-terminated string (sc_ini.h).
	char *s = malloc(size + 1);
	size_t total = 0;

	if (!s) {
		return 0;
	}
	memcpy(s, data, size);
	s[size] = '\0';
	sc_ini_parse_string(&total, on_item, s);
	free(s);
	return 0;
}
