// libFuzzer harness: sc_uri_create (uri/sc_uri.c) — the whole URI parser.
#include "sc_uri.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static size_t len_or_0(const char *s)
{
	return s ? strlen(s) : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// sc_uri_create takes a NUL-terminated string (sc_uri.h).
	char *s = malloc(size + 1);
	struct sc_uri *u;
	volatile size_t total = 0;

	if (!s) {
		return 0;
	}
	memcpy(s, data, size);
	s[size] = '\0';

	u = sc_uri_create(s);
	if (u) {
		total += len_or_0(u->str) + len_or_0(u->scheme) +
			 len_or_0(u->host) + len_or_0(u->userinfo) +
			 len_or_0(u->port) + len_or_0(u->path) +
			 len_or_0(u->query) + len_or_0(u->fragment);
		sc_uri_destroy(u);
	}
	free(s);
	return 0;
}
