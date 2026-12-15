// tests - Developed by acidvegas in C (https://github.com/acidvegas)
// test_core.c

/* Unit tests for the Zephyr-free protocol core. Built and run on the PC with
 * AddressSanitizer + UndefinedBehaviorSanitizer by `make` in this directory.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core.h"
#include "monocypher-ed25519.h"

static int failures, checks;

#define CHECK(cond) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static const uint8_t ID_A[ID_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
static const uint8_t ID_B[ID_LEN] = { 9, 9, 9, 9, 9, 9, 9, 9 };


static void test_frames(void)
{
	uint8_t buf[MAX_FRAME + 8] = { 0 };
	size_t  plen = 0;

	CHECK(frame_check(buf, 3, &plen) == FRAME_SHORT);
	CHECK(frame_check(NULL, 50, &plen) == FRAME_SHORT);
	CHECK(frame_check(buf, sizeof(struct zrc_hdr), &plen) == FRAME_MAGIC);
	frame_fill((struct zrc_hdr *)buf, T_IRC, 4, 7, ID_A);
	CHECK(frame_check(buf, sizeof(struct zrc_hdr) + 10, &plen) == FRAME_OK && plen == 10);
	CHECK(frame_check(buf, MAX_FRAME + 1, &plen) == FRAME_SHORT);
	((struct zrc_hdr *)buf)->proto = 3;
	CHECK(frame_check(buf, sizeof(struct zrc_hdr), &plen) == FRAME_PROTO && plen == 0);
}

static void test_dedup(void)
{
	static struct dedup d;
	static const uint8_t zero[ID_LEN] = { 0 };

	CHECK(!dedup_check(&d, zero, 0));     /* an empty cache must not match all-zero ids */
	CHECK(dedup_check(&d, zero, 0));
	CHECK(!dedup_check(&d, ID_A, 1));
	CHECK(dedup_check(&d, ID_A, 1));
	CHECK(!dedup_check(&d, ID_B, 1));
	for (int i = 0; i < DEDUP_N; i++) {   /* push ID_A/1 out of the cache */
		dedup_check(&d, ID_B, 100 + i);
	}
	CHECK(!dedup_check(&d, ID_A, 1));
}

static void test_rate(void)
{
	static struct ratelimit r;
	int allowed = 0;

	rate_init(&r, 5000, 6);
	for (int i = 0; i < 20; i++) {
		allowed += rate_allow(&r, ID_A, 0);
	}
	CHECK(allowed == 6);                          /* burst */
	CHECK(!rate_allow(&r, ID_A, 4000));
	CHECK(rate_allow(&r, ID_A, 5000));            /* refill one per 5 s */
	CHECK(!rate_allow(&r, ID_A, 5001));
	CHECK(rate_allow(&r, ID_B, 5001));            /* origins are independent */
	CHECK(rate_allow(&r, ID_A, 5000 + 6 * 5000)); /* a long silence restores the burst */

	/* many origins: the table recycles without growing or crashing */
	for (int i = 0; i < 1000; i++) {
		uint8_t id[ID_LEN] = { (uint8_t)i, (uint8_t)(i >> 8), 1, 2, 3, 4, 5, 6 };

		CHECK(rate_allow(&r, id, 100000 + i));
	}
}

static int sent_count;
static void count_send(const uint8_t *buf, size_t len, void *ctx) { (void)buf; (void)len; (void)ctx; sent_count++; }

static void test_relayq(void)
{
	static struct relayq q;
	uint8_t frame[40] = { 0 };
	uint32_t sent = 0, skipped = 0;

	CHECK(relayq_add(&q, ID_A, 1, frame, 0, 10) < 0);
	CHECK(relayq_add(&q, ID_A, 1, frame, MAX_FRAME + 1, 10) < 0);
	CHECK(relayq_add(&q, ID_A, 1, frame, sizeof(frame), 10) == 0);
	CHECK(relayq_add(&q, ID_B, 2, frame, sizeof(frame), 20) == 0);
	CHECK(relayq_run(&q, 5, 2, count_send, NULL, &sent, &skipped) == 10);
	relayq_copy(&q, ID_A, 1);
	relayq_copy(&q, ID_A, 1);
	CHECK(relayq_run(&q, 10, 2, count_send, NULL, &sent, &skipped) == 20);
	CHECK(sent == 0 && skipped == 1);           /* two copies heard: suppressed */
	CHECK(relayq_run(&q, 25, 2, count_send, NULL, &sent, &skipped) == INT64_MAX);
	CHECK(sent == 1 && sent_count == 1);

	for (int i = 0; i < RELAY_Q; i++) {
		CHECK(relayq_add(&q, ID_A, (uint16_t)i, frame, sizeof(frame), 100) == 0);
	}
	CHECK(relayq_add(&q, ID_A, 99, frame, sizeof(frame), 100) < 0);   /* full */
	relayq_run(&q, 100, 0, count_send, NULL, &sent, &skipped);       /* k = 0: flood, all sent */
	CHECK(sent == 1 + RELAY_Q);
}

static void test_irc(void)
{
	struct irc_msg m;
	char s[] = "a\"b\\c\x01\xff";

	CHECK(irc_parse(":lark PRIVMSG #local :hello there", &m) == 0);
	CHECK(!strcmp(m.nick, "lark") && !strcmp(m.cmd, "PRIVMSG") && !strcmp(m.target, "#local") && !strcmp(m.text, "hello there"));
	CHECK(irc_parse(":lark!abc@zerorelaychat JOIN #wide", &m) == 0 && !strcmp(m.nick, "lark") && !strcmp(m.target, "#wide") && !m.text);
	CHECK(irc_parse(":bob QUIT :gone home", &m) == 0 && !m.target[0] && !strcmp(m.text, "gone home"));
	CHECK(irc_parse("PRIVMSG #x :no prefix", &m) == -1);
	CHECK(irc_parse(":", &m) == -1);
	CHECK(irc_parse(":nick", &m) == -1);
	CHECK(irc_parse(NULL, &m) == -1);
	CHECK(irc_parse(":averyveryveryverylongnickname PRIVMSG #averyveryveryveryveryveryveryveryveryveryverylongchannel :x", &m) == 0);
	CHECK(strlen(m.nick) < sizeof(m.nick) && strlen(m.target) < sizeof(m.target));

	CHECK(irc_is_local(":a PRIVMSG #local :x"));
	CHECK(irc_is_local(":a PRIVMSG #LOCAL :x"));
	CHECK(!irc_is_local(":a PRIVMSG #localfoo :x"));
	CHECK(!irc_is_local(":a PRIVMSG #wide :x"));
	CHECK(!irc_is_local(":a PRIVMSG bob :x"));
	CHECK(irc_is_local(":a JOIN #local"));

	irc_sanitize(s);
	CHECK(!strcmp(s, "a'b'c''"));

	CHECK(chanlist_has("#local,#wide", "#wide"));
	CHECK(chanlist_has("#local,#wide", "#LOCAL"));
	CHECK(!chanlist_has("#local,#wide", "#wid"));
	CHECK(!chanlist_has("#local,#wide", ""));
	CHECK(!chanlist_has(NULL, "#x"));
	CHECK(!chanlist_has("#local,", "#x"));
}

static void test_admin(void)
{
	uint8_t seed[32], secret[64], pub[32], p[sizeof(struct admin_hdr) + 32], msg[64];
	struct admin_hdr *a = (struct admin_hdr *)p;
	struct admin_cmd out;
	const char *cmd = "relayk 2";
	size_t tag = strlen(ADMIN_TAG), clen = strlen(cmd);

	for (int i = 0; i < 32; i++) {
		seed[i] = (uint8_t)(i * 7 + 1);
	}
	crypto_ed25519_key_pair(secret, pub, seed);
	memset(a->target, 0xff, ID_LEN);
	a->counter = 42;
	memcpy(p + sizeof(*a), cmd, clen);
	memcpy(msg, ADMIN_TAG, tag);
	memcpy(msg + tag, a->target, ID_LEN);
	memcpy(msg + tag + ID_LEN, &a->counter, 4);
	memcpy(msg + tag + ID_LEN + 4, cmd, clen);
	crypto_ed25519_sign(a->sig, secret, msg, tag + ID_LEN + 4 + clen);

	CHECK(admin_open(p, sizeof(*a) + clen, pub, &out) == 0 && out.counter == 42 && !strcmp(out.cmd, cmd));
	CHECK(admin_open(p, sizeof(*a), pub, &out) == -1);
	CHECK(admin_open(NULL, 100, pub, &out) == -1);
	p[sizeof(*a)] ^= 1;                                   /* tampered command */
	CHECK(admin_open(p, sizeof(*a) + clen, pub, &out) == -2);
	p[sizeof(*a)] ^= 1;
	a->counter = 43;                                      /* tampered counter */
	CHECK(admin_open(p, sizeof(*a) + clen, pub, &out) == -2);
}

static uint8_t image[OTA_CHUNK * 100];
static int fail_at = -1;

static int img_write(uint32_t off, const uint8_t *data, size_t len, void *ctx)
{
	(void)ctx;
	if (fail_at >= 0 && off == (uint32_t)fail_at * OTA_CHUNK) {
		return -5;
	}
	if (off + len > sizeof(image)) {
		return -1;
	}
	memcpy(image + off, data, len);
	return 0;
}

static void test_otawin(void)
{
	static struct otawin w;
	uint8_t chunk[OTA_CHUNK];
	uint32_t total = 70;

	/* chunks arrive shuffled and duplicated; the image must still come out in order */
	otawin_start(&w, total);
	CHECK(otawin_missing(&w) == 0xffffffffu);
	srand(1);
	while (!otawin_done(&w)) {
		uint32_t idx = w.base + (uint32_t)(rand() % OTA_WIN);

		memset(chunk, (int)idx, sizeof(chunk));
		CHECK(otawin_put(&w, idx, chunk, img_write, NULL) >= 0);
	}
	for (uint32_t i = 0; i < total; i++) {
		CHECK(image[i * OTA_CHUNK] == (uint8_t)i && image[i * OTA_CHUNK + OTA_CHUNK - 1] == (uint8_t)i);
	}
	CHECK(otawin_missing(&w) == 0);
	CHECK(otawin_put(&w, total, chunk, img_write, NULL) == 0);   /* past the end: ignored */

	/* last partial window only asks for chunks that exist */
	otawin_start(&w, 3);
	CHECK(otawin_missing(&w) == 0x7);

	/* a flash write error stops the download instead of silently skipping data */
	otawin_start(&w, 10);
	fail_at = 2;
	CHECK(otawin_put(&w, 0, chunk, img_write, NULL) == 1);
	CHECK(otawin_put(&w, 1, chunk, img_write, NULL) == 1);
	CHECK(otawin_put(&w, 2, chunk, img_write, NULL) < 0);
	fail_at = -1;
}

static void test_crash(void)
{
	struct crash_rec c;

	memset(&c, 0, sizeof(c));
	CHECK(!crash_valid(&c));
	c.reason = 3;
	c.pc     = 0x12345;
	memcpy(c.thread, "zrc_rx_overflowing_name", sizeof(c.thread));   /* unterminated on purpose */
	crash_seal(&c);
	CHECK(crash_valid(&c));
	CHECK(c.thread[sizeof(c.thread) - 1] == 0);
	c.pc++;
	CHECK(!crash_valid(&c));
	CHECK(crc32_buf(0, (const uint8_t *)"123456789", 9) == 0xcbf43926u);   /* standard CRC-32 check value */
}
static void keypair(uint8_t fill, uint8_t seed[32], uint8_t secret[64], uint8_t pub[32])
{
	uint8_t tmp[32];

	memset(seed, fill, 32);
	memcpy(tmp, seed, 32);
	crypto_ed25519_key_pair(secret, pub, tmp);
}

static void test_identity(void)
{
	uint8_t seed_a[32], sec_a[64], pub_a[32], seed_b[32], sec_b[64], pub_b[32], id[ID_LEN], sig[SIG_LEN];
	uint8_t key_ab[32], key_ba[32], nonce[24], cipher[64], plain[64], mac[DM_MAC];
	uint8_t payload[MAX_PAYLOAD + 8];
	struct zrc_hdr h;
	const char *msg = "PRIVMSG bob :meet at the food court";
	size_t n = strlen(msg);

	keypair(1, seed_a, sec_a, pub_a);
	keypair(2, seed_b, sec_b, pub_b);

	/* ids: locally administered unicast, deterministic, distinct */
	id_from_pub(pub_a, id);
	CHECK((id[0] & 0x03) == 0x02);
	{
		uint8_t id2[ID_LEN], id3[ID_LEN];

		id_from_pub(pub_a, id2);
		id_from_pub(pub_b, id3);
		CHECK(!memcmp(id, id2, ID_LEN) && memcmp(id, id3, ID_LEN));
	}

	/* signatures cover type, origin, seq and payload but not ttl/hops */
	memset(payload, 'x', sizeof(payload));
	frame_fill(&h, T_IRC, WIDE_TTL, 77, id);
	frame_sign(sec_a, &h, payload, 50, sig);
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == 0);
	h.ttl = 3;
	h.hops = 9;
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == 0);
	CHECK(frame_verify(pub_b, &h, payload, 50, sig) == -1);
	payload[10] ^= 1;
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == -1);
	payload[10] ^= 1;
	h.seq = 78;
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == -1);
	h.seq = 77;
	h.type = T_PRES;
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == -1);
	h.type = T_IRC;
	h.origin[3] ^= 1;
	CHECK(frame_verify(pub_a, &h, payload, 50, sig) == -1);
	h.origin[3] ^= 1;
	CHECK(frame_verify(pub_a, &h, payload, MAX_PAYLOAD + 1, sig) == -1);   /* oversized: rejected, no overflow */
	frame_sign(sec_a, &h, payload, MAX_PAYLOAD, sig);
	CHECK(frame_verify(pub_a, &h, payload, MAX_PAYLOAD, sig) == 0);
	CHECK(frame_verify(pub_a, &h, NULL, 5, sig) == -1);

	/* DM key agreement is symmetric; seal/open round trip; any change is rejected */
	dm_key(seed_a, pub_b, key_ab);
	dm_key(seed_b, pub_a, key_ba);
	CHECK(!memcmp(key_ab, key_ba, 32));
	{
		uint8_t seed_c[32], sec_c[64], pub_c[32], key_ac[32];

		keypair(3, seed_c, sec_c, pub_c);
		dm_key(seed_a, pub_c, key_ac);
		CHECK(memcmp(key_ab, key_ac, 32));
	}
	memset(nonce, 7, sizeof(nonce));
	dm_seal(key_ab, nonce, ID_A, ID_B, (const uint8_t *)msg, n, cipher, mac);
	CHECK(memcmp(cipher, msg, n));
	memset(plain, 0, sizeof(plain));
	CHECK(dm_open(key_ba, nonce, ID_A, ID_B, cipher, n, mac, plain) == 0 && !memcmp(plain, msg, n));
	CHECK(dm_open(key_ba, nonce, ID_B, ID_A, cipher, n, mac, plain) == -1);   /* ids swapped */
	cipher[0] ^= 1;
	CHECK(dm_open(key_ba, nonce, ID_A, ID_B, cipher, n, mac, plain) == -1);
	cipher[0] ^= 1;
	mac[0] ^= 1;
	CHECK(dm_open(key_ba, nonce, ID_A, ID_B, cipher, n, mac, plain) == -1);
	mac[0] ^= 1;
	nonce[0] ^= 1;
	CHECK(dm_open(key_ba, nonce, ID_A, ID_B, cipher, n, mac, plain) == -1);

	/* gradient relaying */
	CHECK(dm_relay(DIST_NONE, DIST_NONE));
	CHECK(dm_relay(DIST_NONE, 3));
	CHECK(dm_relay(3, 2));
	CHECK(dm_relay(3, 3));
	CHECK(!dm_relay(3, 4));
	CHECK(!dm_relay(3, DIST_NONE));
}

static void test_peers(void)
{
	static struct peers t;
	uint8_t id[ID_LEN];
	struct peer *p;

	memset(&t, 0, sizeof(t));
	CHECK(peer_dist(&t, ID_A, 0) == DIST_NONE);
	CHECK(peer_find(&t, ID_A, 0) == NULL);
	p = peer_heard(&t, ID_A, 3, 1000);
	CHECK(p && peer_dist(&t, ID_A, 1000) == 3);
	peer_heard(&t, ID_A, 2, 2000);
	CHECK(peer_dist(&t, ID_A, 2000) == 2);
	CHECK(peer_dist(&t, ID_A, 2000 + PEER_TTL_MS + 1) == DIST_NONE);   /* stale */

	/* nick lookup needs a verified key, picks the freshest, ignores case */
	strcpy(p->nick, "Bob");
	CHECK(peer_by_nick(&t, "bob", 2000) == NULL);
	p->has_pub = true;
	CHECK(peer_by_nick(&t, "bob", 2000) == p);
	{
		struct peer *q = peer_heard(&t, ID_B, 1, 3000);

		strcpy(q->nick, "bob");
		q->has_pub = true;
		CHECK(peer_by_nick(&t, "BOB", 3000) == q);
	}
	CHECK(peer_by_nick(&t, "", 3000) == NULL && peer_by_nick(&t, NULL, 3000) == NULL);

	/* a peer silent past the TTL forgets its key and nick when heard again, and gets ours again */
	p->key_sent = true;
	peer_heard(&t, ID_A, 4, 2000 + PEER_TTL_MS + 5);
	p = peer_find(&t, ID_A, 2000 + PEER_TTL_MS + 5);
	CHECK(p && !p->has_pub && !p->nick[0] && !p->key_sent && p->dist == 4);

	/* table full: the stalest entry is replaced, nothing overflows */
	memset(&t, 0, sizeof(t));
	for (int i = 0; i < PEER_N + 10; i++) {
		memset(id, 0, sizeof(id));
		id[0] = (uint8_t)i;
		id[1] = (uint8_t)(i >> 8);
		peer_heard(&t, id, 1, 10000 + i);
	}
	memset(id, 0, sizeof(id));
	CHECK(peer_find(&t, id, 20000) == NULL);              /* first one evicted */
	id[0] = PEER_N + 9;
	CHECK(peer_find(&t, id, 20000) != NULL);              /* newest present */

	/* channel blooms */
	{
		uint64_t b = chan_bloom("#local,#wide,#Food");

		CHECK(bloom_has(b, "#local") && bloom_has(b, "#WIDE") && bloom_has(b, "#food"));
		CHECK(!bloom_has(b, "") && !bloom_has(b, NULL) && !bloom_has(0, "#local"));
		CHECK(chan_bloom("") == 0 && chan_bloom(NULL) == 0 && chan_bloom(",,") == 0);
		memset(&t, 0, sizeof(t));
		p = peer_heard(&t, ID_A, 1, 0);
		p->chans = chan_bloom("#food");
		CHECK(peers_listen(&t, "#food", NULL, 0));
		CHECK(!peers_listen(&t, "#food", ID_A, 0));   /* only the sender itself listens */
		CHECK(!peers_listen(&t, "#food", NULL, PEER_TTL_MS + 1));
	}
}

/* Packed lines round-trip exactly, are short for the common case, and bad input is refused */
static void test_lines(void)
{
	static const char *const ok[] = {
		":lark PRIVMSG #local :hello there", ":lark PRIVMSG #wide :hi", ":lark PRIVMSG #zrc :x y  z",
		":lark NOTICE luke :ping", ":lark PRIVMSG #local :", ":lark PRIVMSG #local : leading",
		":lark JOIN #zrc", ":n!u@h PRIVMSG #local :raw", ":lark PRIVMSG #local text-without-colon",
	};
	uint8_t pk[MAX_LINE];
	char    out[MAX_LINE + 1];
	size_t  n;

	for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
		n = line_pack(ok[i], pk, sizeof(pk));
		CHECK(n > 0);
		CHECK(!line_unpack(pk, n, out, sizeof(out)) && !strcmp(out, ok[i]));
	}
	n = line_pack(":lark PRIVMSG #local :hello there", pk, sizeof(pk));
	CHECK(n == 17 && pk[0] == 3);
	CHECK(line_pack("PRIVMSG #local :no prefix", pk, sizeof(pk)) == 0);
	CHECK(line_pack(":lark PRIVMSG #local :hello there", pk, 10) == 0);
	CHECK(line_pack(NULL, pk, sizeof(pk)) == 0);
	CHECK(line_unpack((const uint8_t *)"\x03lark", 5, out, sizeof(out)) == -1);       /* no text separator */
	CHECK(line_unpack((const uint8_t *)"\x01lark #c", 9, out, sizeof(out)) == -1);    /* no text */
	CHECK(line_unpack((const uint8_t *)"\x03 hi", 4, out, sizeof(out)) == -1);        /* empty nick */
	CHECK(line_unpack((const uint8_t *)"\x07lark hi", 8, out, sizeof(out)) == -1);    /* unknown marker */
	CHECK(line_unpack((const uint8_t *)"\x03la\0k hi", 8, out, sizeof(out)) == -1);   /* embedded NUL */
	CHECK(line_unpack((const uint8_t *)":lark JOIN #a", 13, out, 5) == -1);           /* output too small */
	CHECK(line_unpack(pk, 0, out, sizeof(out)) == -1);
}

/* The line cache pairs a line with its signature in either order and reuses the oldest slot */
static void test_linecache(void)
{
	static struct linecache c;
	struct lc_entry *a, *b;

	a = lc_get(&c, ID_A, 7, 100);
	a->has_line = true;
	b = lc_get(&c, ID_A, 7, 200);
	CHECK(a == b && b->has_line && b->at == 100);
	CHECK(lc_get(&c, ID_B, 7, 100) != a);
	CHECK(lc_get(&c, ID_A, 8, 100) != a);
	for (int i = 0; i < LC_N; i++) {
		lc_get(&c, ID_B, (uint16_t)(100 + i), 300);
	}
	b = lc_get(&c, ID_A, 7, 400);
	CHECK(!b->has_line && b->at == 400);   /* evicted, made fresh */
}

/* Crowd estimate tracks the number of distinct neighbours, and the scale stays within 1x..8x */
static void test_crowd(void)
{
	uint32_t bits[CROWD_BITS / 32] = { 0 };
	uint8_t  id[ID_LEN] = { 0 };
	unsigned seed = 1;

	CHECK(crowd_estimate(bits) == 0);
	for (int n = 1; n <= 150; n++) {
		for (int i = 0; i < ID_LEN; i++) {
			seed = seed * 1103515245u + 12345u;
			id[i] = (uint8_t)(seed >> 16);
		}
		crowd_mark(bits, id);
		crowd_mark(bits, id);   /* the same node again counts once */
		if (n == 12 || n == 48 || n == 96 || n == 150) {
			unsigned e = crowd_estimate(bits);

			CHECK(e * 10 >= (unsigned)n * 7 && e * 10 <= (unsigned)n * 13);   /* within 30% */
		}
	}
	memset(bits, 0xff, sizeof(bits));
	CHECK(crowd_estimate(bits) == 4 * CROWD_BITS);
	CHECK(crowd_scale16(0) == 16 && crowd_scale16(12) == 16 && crowd_scale16(24) == 32);
	CHECK(crowd_scale16(96) == 128 && crowd_scale16(5000) == 128);

	/* power: steps down in a crowd, back up when alone, stays inside its limits */
	CHECK(power_next(8, 8, 3, POWER_NONE) == 8);                        /* few around: full power */
	CHECK(power_next(8, 8, 20, POWER_NONE) == 8);                       /* in the band: no change */
	CHECK(power_next(8, 8, 50, POWER_NONE) == 4);
	CHECK(power_next(-20, 8, 500, POWER_NONE) == -20);                  /* floor */
	CHECK(power_next(-20, 8, 5, POWER_NONE) == -16);
	CHECK(power_next(4, 4, 5, POWER_NONE) == 4 && power_next(8, 0, 20, POWER_NONE) == 0);   /* never above the configured maximum */
	CHECK(power_next(-30, -30, 50, POWER_NONE) == -30);                 /* a maximum below the floor wins */
	CHECK(power_next(0, 8, 500, 8) == 4);                   /* a loud neighbour holds us within one step */
	CHECK(power_next(-12, 8, 500, 8) == 4);                 /* ... even pulling us back up */
	CHECK(power_next(-12, 8, 500, -12) == -16);             /* quiet neighbours: carry on down */
	CHECK(power_next(0, 0, 500, 8) == 0);                   /* but never above our maximum */
}

int main(void)
{
	test_frames();
	test_dedup();
	test_rate();
	test_relayq();
	test_irc();
	test_admin();
	test_otawin();
	test_crash();
	test_identity();
	test_lines();
	test_linecache();
	test_crowd();
	test_peers();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
