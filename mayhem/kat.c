// Known-answer checks for the parsers the fuzz targets exercise. Prints one line
// per result; mayhem/test.sh diffs the output against mayhem/kat.expected.
#include "sc.h"
#include "sc_buf.h"
#include "sc_ini.h"
#include "sc_option.h"
#include "sc_str.h"
#include "sc_uri.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int ini_cb(void *arg, int line, const char *section, const char *key,
		  const char *value)
{
	(void) arg;
	printf("ini %d [%s] %s=%s\n", line, section, key, value);
	return 0;
}

#define S(x) ((x) ? (x) : "(null)")

int main(void)
{
	char buf[64];
	const char *uris[] = {
		"http://user:pass@example.com:8042/over/there?name=ferret#nose",
		"https://[2001:db8::7]:443/c=GB?objectClass?one",
		"http://host:65536/",
		"not a uri",
	};

	int rc = sc_ini_parse_string(NULL, ini_cb,
				     "[sec]\nkey = value\n;c\nk2=  v w  \n[s2]\nx=1\n");
	printf("ini rc=%d\n", rc);
	printf("ini bad rc=%d\n", sc_ini_parse_string(NULL, ini_cb, "[unterminated\n"));

	for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
		struct sc_uri *u = sc_uri_create(uris[i]);
		if (!u) {
			printf("uri %zu NULL\n", i);
			continue;
		}
		printf("uri %zu s=%s ui=%s h=%s p=%s path=%s q=%s f=%s\n", i,
		       S(u->scheme), S(u->userinfo), S(u->host), S(u->port),
		       S(u->path), S(u->query), S(u->fragment));
		sc_uri_destroy(u);
	}

	char *s = sc_str_create("  hello world hello  ");
	sc_str_trim(&s, " ");
	printf("str trim '%s' len=%" PRId64 "\n", s, sc_str_len(s));
	sc_str_replace(&s, "hello", "bye");
	printf("str replace '%s'\n", s);
	sc_str_replace(&s, "", "zz");
	printf("str empty-pattern '%s'\n", s);
	sc_str_append(&s, "!");
	sc_str_substring(&s, 4, 9);
	printf("str substring '%s'\n", s);
	sc_str_destroy(&s);

	s = sc_str_create("a,b;;c");
	char *save = NULL;
	const char *tok;
	while ((tok = sc_str_token_begin(s, &save, ",;")) != NULL) {
		printf("tok '%s'\n", tok);
	}
	sc_str_token_end(s, &save);
	printf("str after tokens '%s'\n", s);
	sc_str_destroy(&s);

	unsigned char raw[] = {0x2a, 0x34, 0x12, 0x05, 0, 0, 0, 0, 0, 0, 0,
			       'h',  'e',  'l',  'l',  'o', 0, 0xff};
	struct sc_buf b = sc_buf_wrap(raw, sizeof(raw), SC_BUF_READ);
	unsigned v8 = sc_buf_get_8(&b);
	unsigned v16 = sc_buf_get_16(&b);
	const char *str = sc_buf_get_str(&b);
	printf("buf %u %u '%s' valid=%d\n", v8, v16, S(str), sc_buf_valid(&b));
	sc_buf_get_32(&b);
	printf("buf overread valid=%d\n", sc_buf_valid(&b));

	const char *sizes[] = {"10mb", "123 kb", "1024", "5gb", "12xb", "abc"};
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		printf("size %s -> %" PRId64 "\n", sizes[i],
		       sc_size_to_bytes(sizes[i]));
	}
	printf("bytes %s\n", sc_bytes_to_size(buf, sizeof(buf), 1536));
	printf("bytes %s\n", sc_bytes_to_size(buf, sizeof(buf), 1000));
	printf("pow2 %" PRIu64 " %d\n", sc_to_pow2(1000), sc_is_pow2(1024));

	struct sc_option_item items[] = {{.letter = 'm', .name = NULL},
					 {.letter = 'k', .name = "key"},
					 {.letter = 'h', .name = "help"}};
	char *argv[] = {"prog", "-k=v", "--key=value", "--help", "-m", "--nope"};
	struct sc_option opt = {.options = items, .count = 3, .argv = argv};
	for (int i = 0; i < 6; i++) {
		char *value;
		char c = sc_option_at(&opt, i, &value);
		printf("opt %d %c %s\n", i, c, S(value));
	}
	return 0;
}
