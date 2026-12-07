// libFuzzer harness: the sc_buf binary reader (buffer/sc_buf.c).
// Input = [op stream length (1 byte)][ops...][payload...]. The payload is wrapped
// read-only (SC_BUF_READ) and each op selects one getter/peeker; reading stops
// once the buffer reports an error (sc_buf_valid == false).
#include "sc_buf.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	size_t nops, plen;
	const uint8_t *ops;
	unsigned char *mem, tmp[64];
	struct sc_buf b;
	volatile uint64_t sink = 0;

	if (size < 1) {
		return 0;
	}
	nops = data[0];
	if (nops > size - 1) {
		nops = size - 1;
	}
	ops = data + 1;
	plen = size - 1 - nops;

	// Exact-size heap copy so ASan catches any read past the payload.
	mem = malloc(plen ? plen : 1);
	if (!mem) {
		return 0;
	}
	memcpy(mem, data + 1 + nops, plen);
	b = sc_buf_wrap(mem, plen, SC_BUF_READ);

	for (size_t i = 0; i < nops && sc_buf_valid(&b); i++) {
		uint8_t op = ops[i];
		switch (op % 16) {
		case 0: sink += sc_buf_get_8(&b); break;
		case 1: sink += sc_buf_get_16(&b); break;
		case 2: sink += sc_buf_get_32(&b); break;
		case 3: sink += sc_buf_get_64(&b); break;
		case 4: sink += sc_buf_get_bool(&b); break;
		case 5: { double d = sc_buf_get_double(&b); uint64_t u; memcpy(&u, &d, sizeof(u)); sink += u; break; }
		case 6: {
			// Strings are [8-byte len][len bytes]['\0'] (sc_buf.h). Read the
			// returned string through its encoded length: get_str checks
			// that len+1 bytes remain but not that the last one is a NUL,
			// so a plain strlen() would flag every unterminated string.
			// The walk is also capped at the payload's end: get_str's
			// `rpos + len + 1 > wpos` check wraps for len near UINT64_MAX
			// (an upstream bug, buffer/sc_buf.c), and it hands back a string
			// "of" that length; only sc_buf's own reads are under test here.
			uint64_t rpos = b.rpos;
			uint64_t len = rpos + 8 <= plen ? sc_buf_peek_64_at(&b, rpos) : 0;
			const char *s = sc_buf_get_str(&b);
			if (s) {
				uint64_t avail = (uint64_t) ((mem + plen) - (const unsigned char *) s);
				if (len > avail) {
					len = avail;
				}
				for (uint64_t k = 0; k < len; k++) {
					sink += (unsigned char) s[k];
				}
			}
			break;
		}
		case 7: {
			uint64_t n = op >> 4;
			unsigned char *p = sc_buf_get_blob(&b, n);
			if (p) {
				for (uint64_t k = 0; k < n; k++) {
					sink += p[k];
				}
			}
			break;
		}
		case 8: sc_buf_get_data(&b, tmp, (op >> 4) * 4 % sizeof(tmp)); sink += tmp[0]; break;
		case 9: sink += sc_buf_peek_8_at(&b, op >> 4); break;
		case 10: sink += sc_buf_peek_16_at(&b, op >> 4); break;
		case 11: sink += sc_buf_peek_32_at(&b, op >> 4); break;
		case 12: sink += sc_buf_peek_64_at(&b, op >> 4); break;
		case 13: sink += sc_buf_peek_data(&b, op >> 4, tmp, 8); break;
		case 14: sink += sc_buf_size(&b); break;
		case 15: sink += sc_buf_peek_8(&b) + sc_buf_peek_16(&b); break;
		}
	}

	free(mem);
	return 0;
}
