// libFuzzer harness: sc_option_at (option/sc_option.c) — the command-line
// option matcher (-k=value, --key=value). Input = NUL-separated argv entries.
#include "sc_option.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static struct sc_option_item options[] = {
	{.letter = 'm', .name = NULL},
	{.letter = 'k', .name = "key"},
	{.letter = 'h', .name = "help"},
	{.letter = 's', .name = "server"},
	{.letter = '-', .name = "x"},
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf = malloc(size + 1);
	char **argv;
	int argc = 0;
	volatile size_t sink = 0;

	if (!buf) {
		return 0;
	}
	memcpy(buf, data, size);
	buf[size] = '\0';

	argv = malloc(sizeof(*argv) * (size + 2));
	if (!argv) {
		free(buf);
		return 0;
	}
	for (size_t off = 0; off <= size; off += strlen(buf + off) + 1) {
		argv[argc++] = buf + off;
	}
	argv[argc] = NULL;

	struct sc_option opt = {
		.options = options,
		.count = sizeof(options) / sizeof(options[0]),
		.argv = argv,
	};

	for (int i = 0; i < argc; i++) {
		char *value;
		sink += (unsigned char) sc_option_at(&opt, i, &value);
		if (value) {
			sink += strlen(value);
		}
	}

	free(argv);
	free(buf);
	return 0;
}
