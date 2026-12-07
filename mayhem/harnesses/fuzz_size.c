// libFuzzer harness: sc_size_to_bytes / sc_bytes_to_size (sc/sc.c) — the
// human-readable size parser ("10mb") and its formatter.
#include "sc.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *s = malloc(size + 1);
	char out[32];
	int64_t v;
	uint64_t raw = 0;
	volatile uint64_t sink = 0;

	if (!s) {
		return 0;
	}
	memcpy(s, data, size);
	s[size] = '\0';

	v = sc_size_to_bytes(s);
	if (v >= 0) {
		if (sc_bytes_to_size(out, sizeof(out), (uint64_t) v)) {
			sink += strlen(out);
		}
	}

	memcpy(&raw, data, size < sizeof(raw) ? size : sizeof(raw));
	if (sc_bytes_to_size(out, sizeof(out), raw)) {
		sink += strlen(out);
	}
	sink += sc_to_pow2(raw) + sc_is_pow2(raw);

	free(s);
	return 0;
}
