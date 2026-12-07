// libFuzzer harness: the sc_str API (string/sc_str.c): replace, trim, append,
// tokenize, substring. Input = up to three NUL-separated strings a\0b\0c;
// b (the pattern / trim list / delimiter) may be empty on purpose — that is
// the case upstream fix f5222193b7 (empty-pattern loop in sc_str_replace) covers.
#include "sc_str.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf = malloc(size + 1);
	const char *a, *b = "", *c = "";
	size_t off;
	char *x, *save = NULL;
	const char *tok;
	volatile size_t total = 0;
	int64_t len;

	if (!buf) {
		return 0;
	}
	memcpy(buf, data, size);
	buf[size] = '\0';

	a = buf;
	off = strlen(a) + 1;
	if (off <= size) {
		b = buf + off;
		off += strlen(b) + 1;
		if (off <= size) {
			c = buf + off;
		}
	}

	x = sc_str_create(a);
	if (!x) {
		free(buf);
		return 0;
	}

	sc_str_replace(&x, b, c);
	sc_str_trim(&x, b);
	sc_str_append(&x, c);

	while ((tok = sc_str_token_begin(x, &save, b)) != NULL) {
		total += strlen(tok);
	}
	sc_str_token_end(x, &save);

	len = sc_str_len(x);
	if (len > 0) {
		sc_str_substring(&x, (uint32_t) (strlen(b) % (size_t) len),
				 (uint32_t) len);
	}
	total += strlen(x);

	sc_str_destroy(&x);
	free(buf);
	return 0;
}
