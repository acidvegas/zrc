// core - Developed by acidvegas in C (https://github.com/acidvegas)
// core.c

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "core.h"
#include "monocypher-ed25519.h"

#define MIN_(a, b) ((a) < (b) ? (a) : (b))
#define MAX_(a, b) ((a) > (b) ? (a) : (b))


/* ---- frames ---- */

int frame_check(const uint8_t *buf, size_t len, size_t *plen)
{
	const struct zrc_hdr *h = (const struct zrc_hdr *)buf;

	if (!buf || len < sizeof(*h) || len > MAX_FRAME) {
		return FRAME_SHORT;
	}
	if (h->magic[0] != 'Z' || h->magic[1] != 'R') {
		return FRAME_MAGIC;
	}
	*plen = len - sizeof(*h);
	return h->proto == ZRC_PROTO ? FRAME_OK : FRAME_PROTO;
}

void frame_fill(struct zrc_hdr *h, uint8_t type, uint8_t ttl, uint16_t seq, const uint8_t origin[ID_LEN])
{
	h->magic[0] = 'Z';
	h->magic[1] = 'R';
	h->proto    = ZRC_PROTO;
	h->type     = type;
	h->ttl      = ttl;
	h->hops     = 0;
	h->seq      = seq;
	memcpy(h->origin, origin, ID_LEN);
}

/* ---- duplicate cache ---- */

bool dedup_check(struct dedup *d, const uint8_t id[ID_LEN], uint16_t seq)
{
	for (int i = 0; i < DEDUP_N; i++) {
		if (d->e[i].used && d->e[i].seq == seq && !memcmp(d->e[i].id, id, ID_LEN)) {
			return true;
		}
	}
	memcpy(d->e[d->pos].id, id, ID_LEN);
	d->e[d->pos].seq  = seq;
	d->e[d->pos].used = true;
	d->pos = (d->pos + 1) % DEDUP_N;
	return false;
}

/* ---- rate limit: GCRA, each origin has a theoretical arrival time (tat) ---- */

void rate_init(struct ratelimit *r, int64_t every_ms, int burst)
{
	memset(r, 0, sizeof(*r));
	r->every_ms = every_ms > 0 ? every_ms : 1;
	r->burst    = burst > 0 ? burst : 1;
}

bool rate_allow(struct ratelimit *r, const uint8_t id[ID_LEN], int64_t now)
{
	int slot = -1, oldest = 0;

	for (int i = 0; i < RATE_N; i++) {
		if (r->e[i].used && !memcmp(r->e[i].id, id, ID_LEN)) {
			slot = i;
			break;
		}
		if (!r->e[i].used || (r->e[oldest].used && r->e[i].tat < r->e[oldest].tat)) {
			oldest = i;
		}
	}
	if (slot < 0) {     /* new origin replaces the least recently active one */
		slot = oldest;
		memcpy(r->e[slot].id, id, ID_LEN);
		r->e[slot].tat  = now;
		r->e[slot].used = true;
	}
	int64_t tat = MAX_(r->e[slot].tat, now);

	if (tat - now > (int64_t)(r->burst - 1) * r->every_ms) {
		return false;
	}
	r->e[slot].tat = tat + r->every_ms;
	return true;
}

/* ---- relay queue ---- */

int relayq_add(struct relayq *q, const uint8_t origin[ID_LEN], uint16_t seq, const uint8_t *buf, size_t len, int64_t due)
{
	if (!buf || len == 0 || len > MAX_FRAME) {
		return -1;
	}
	for (int i = 0; i < RELAY_Q; i++) {
		if (!q->e[i].used) {
			q->e[i].used   = true;
			q->e[i].copies = 0;
			q->e[i].seq    = seq;
			q->e[i].due    = due;
			q->e[i].len    = (uint16_t)len;
			memcpy(q->e[i].origin, origin, ID_LEN);
			memcpy(q->e[i].buf, buf, len);
			return 0;
		}
	}
	return -2;   /* full: caller sends right away */
}

void relayq_copy(struct relayq *q, const uint8_t origin[ID_LEN], uint16_t seq)
{
	for (int i = 0; i < RELAY_Q; i++) {
		if (q->e[i].used && q->e[i].seq == seq && !memcmp(q->e[i].origin, origin, ID_LEN) && q->e[i].copies < 255) {
			q->e[i].copies++;
		}
	}
}

int64_t relayq_run(struct relayq *q, int64_t now, unsigned k, relay_send_fn send, void *ctx, uint32_t *sent, uint32_t *skipped)
{
	int64_t next = INT64_MAX;

	for (int i = 0; i < RELAY_Q; i++) {
		if (!q->e[i].used) {
			continue;
		}
		if (now < q->e[i].due) {
			next = MIN_(next, q->e[i].due);
			continue;
		}
		if (!k || q->e[i].copies < k) {
			send(q->e[i].buf, q->e[i].len, ctx);
			(*sent)++;
		} else {
			(*skipped)++;
		}
		q->e[i].used = false;
	}
	return next;
}

/* ---- IRC lines ---- */

/* Copy one space-delimited word starting at *p into out (truncated to n-1), advance *p past it and its spaces */
static void take_word(const char **p, char *out, size_t n)
{
	size_t i = 0;

	while (**p && **p != ' ') {
		if (i + 1 < n) {
			out[i++] = **p;
		}
		(*p)++;
	}
	out[i] = 0;
	while (**p == ' ') {
		(*p)++;
	}
}

int irc_parse(const char *line, struct irc_msg *m)
{
	const char *p = line;

	memset(m, 0, sizeof(*m));
	if (!line || *p != ':') {
		return -1;
	}
	p++;
	take_word(&p, m->nick, sizeof(m->nick));
	char *bang = strchr(m->nick, '!');

	if (bang) {
		*bang = 0;
	}
	if (!m->nick[0] || !*p) {
		return -1;
	}
	take_word(&p, m->cmd, sizeof(m->cmd));
	if (!m->cmd[0]) {
		return -1;
	}
	if (*p && *p != ':') {
		take_word(&p, m->target, sizeof(m->target));
	}
	const char *colon = *p == ':' ? p : strstr(p, " :");

	if (colon) {
		m->text = colon + (*colon == ':' ? 1 : 2);
	}
	return 0;
}

bool irc_is_local(const char *line)
{
	struct irc_msg m;

	return !irc_parse(line, &m) && !strcasecmp(m.target, "#local");
}

void irc_sanitize(char *s)
{
	for (; s && *s; s++) {
		if (*s == '"' || *s == '\\' || *s < 32 || *s > 126) {
			*s = '\'';
		}
	}
}

/* Packed forms (marker byte, then fields split by single spaces):
 *   1 nick target text   ":nick PRIVMSG target :text"
 *   2 nick target text   ":nick NOTICE target :text"
 *   3 nick text          ":nick PRIVMSG #local :text"
 *   4 nick text          ":nick PRIVMSG #wide :text"
 * Anything else (JOIN, a prefix with !user@host, ...) goes as the raw line, which starts with ':'.
 */
size_t line_pack(const char *line, uint8_t *out, size_t cap)
{
	struct irc_msg m;
	char           canon[MAX_LINE + 2];
	int            n = -1;

	if (!line || !out) {
		return 0;
	}
	if (!irc_parse(line, &m) && m.text && m.target[0] && !strchr(m.target, ' ') &&
	    (!strcmp(m.cmd, "PRIVMSG") || !strcmp(m.cmd, "NOTICE")) &&
	    snprintf(canon, sizeof(canon), ":%s %s %s :%s", m.nick, m.cmd, m.target, m.text) < (int)sizeof(canon) &&
	    !strcmp(canon, line)) {
		bool msg = !strcmp(m.cmd, "PRIVMSG");

		if (msg && !strcmp(m.target, "#local")) {
			n = snprintf((char *)out, cap, "\x03%s %s", m.nick, m.text);
		} else if (msg && !strcmp(m.target, "#wide")) {
			n = snprintf((char *)out, cap, "\x04%s %s", m.nick, m.text);
		} else {
			n = snprintf((char *)out, cap, "%c%s %s %s", msg ? 1 : 2, m.nick, m.target, m.text);
		}
	} else if (*line == ':') {
		n = snprintf((char *)out, cap, "%s", line);
	}
	return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

int line_unpack(const uint8_t *p, size_t n, char *out, size_t cap)
{
	char        in[MAX_LINE + 1];
	const char *nick, *target, *text;
	char       *sp;
	int         r;

	if (!p || !out || !n || n > MAX_LINE || memchr(p, 0, n)) {
		return -1;
	}
	memcpy(in, p, n);
	in[n] = 0;
	if (in[0] == ':') {
		r = snprintf(out, cap, "%s", in);
		return r > 0 && (size_t)r < cap ? 0 : -1;
	}
	if (in[0] < 1 || in[0] > 4 || !(sp = strchr(in + 1, ' ')) || sp == in + 1) {
		return -1;
	}
	nick = in + 1;
	*sp  = 0;
	text = sp + 1;
	if (in[0] == 3) {
		target = "#local";
	} else if (in[0] == 4) {
		target = "#wide";
	} else {
		target = text;
		if (!(sp = strchr(text, ' ')) || sp == text) {
			return -1;
		}
		*sp  = 0;
		text = sp + 1;
	}
	r = snprintf(out, cap, ":%s %s %s :%s", nick, in[0] == 2 ? "NOTICE" : "PRIVMSG", target, text);
	return r > 0 && (size_t)r < cap ? 0 : -1;
}

void crowd_mark(uint32_t bits[CROWD_BITS / 32], const uint8_t id[ID_LEN])
{
	bits[id[1] / 32] |= 1u << (id[1] % 32);
}

unsigned crowd_estimate(const uint32_t bits[CROWD_BITS / 32])
{
	unsigned set = 0;

	for (int i = 0; i < CROWD_BITS / 32; i++) {
		set += (unsigned)__builtin_popcount(bits[i]);
	}
	if (set >= CROWD_BITS) {
		return 4 * CROWD_BITS;   /* saturated: far more than the scale cares about */
	}
	return (unsigned)lroundf(-(float)CROWD_BITS * logf((float)(CROWD_BITS - set) / CROWD_BITS));
}

unsigned crowd_scale16(unsigned heard)
{
	return heard <= 12 ? 16 : heard >= 96 ? 128 : heard * 16 / 12;
}

int power_next(int dbm, int max_dbm, unsigned heard, int loudest)
{
	if (heard > POWER_HIGH) {
		dbm -= POWER_STEP_DB;
	} else if (heard < POWER_LOW) {
		dbm += POWER_STEP_DB;
	}
	if (loudest != POWER_NONE && dbm < loudest - POWER_STEP_DB) {
		dbm = loudest - POWER_STEP_DB;
	}
	if (dbm > max_dbm) {
		dbm = max_dbm;
	}
	return dbm < POWER_MIN_DBM ? (max_dbm < POWER_MIN_DBM ? max_dbm : POWER_MIN_DBM) : dbm;
}

struct lc_entry *lc_get(struct linecache *c, const uint8_t origin[ID_LEN], uint16_t seq, int64_t now)
{
	struct lc_entry *e;

	for (int i = 0; i < LC_N; i++) {
		if (c->e[i].used && c->e[i].seq == seq && !memcmp(c->e[i].origin, origin, ID_LEN)) {
			return &c->e[i];
		}
	}
	e = &c->e[c->next++ % LC_N];
	memset(e, 0, sizeof(*e));
	memcpy(e->origin, origin, ID_LEN);
	e->seq  = seq;
	e->at   = now;
	e->used = true;
	return e;
}

bool chanlist_has(const char *list, const char *chan)
{
	size_t n = chan ? strlen(chan) : 0;

	if (!list || !n) {
		return false;
	}
	for (const char *p = list; *p; ) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len == n && !strncasecmp(p, chan, n)) {
			return true;
		}
		if (!end) {
			break;
		}
		p = end + 1;
	}
	return false;
}

/* ---- admin ---- */

int admin_open(const uint8_t *p, size_t len, const uint8_t pub[32], struct admin_cmd *out)
{
	const struct admin_hdr *a = (const struct admin_hdr *)p;
	uint8_t msg[sizeof(ADMIN_TAG) - 1 + ID_LEN + 4 + MAX_LINE];
	size_t  clen, tag = sizeof(ADMIN_TAG) - 1;

	if (!p || len <= sizeof(*a)) {
		return -1;
	}
	clen = len - sizeof(*a);
	if (clen > MAX_LINE) {
		return -1;
	}
	/* signed message = tag || target || counter || command */
	memcpy(msg, ADMIN_TAG, tag);
	memcpy(msg + tag, a->target, ID_LEN);
	memcpy(msg + tag + ID_LEN, &a->counter, 4);
	memcpy(msg + tag + ID_LEN + 4, p + sizeof(*a), clen);
	if (crypto_ed25519_check(a->sig, pub, msg, tag + ID_LEN + 4 + clen)) {
		return -2;
	}
	memcpy(out->target, a->target, ID_LEN);
	out->counter = a->counter;
	memcpy(out->cmd, p + sizeof(*a), clen);
	out->cmd[clen] = 0;
	irc_sanitize(out->cmd);
	return 0;
}

/* ---- identity, signed frames, encrypted DMs ---- */

void id_from_pub(const uint8_t pub[32], uint8_t id[ID_LEN])
{
	uint8_t hash[32];

	crypto_blake2b(hash, sizeof(hash), pub, 32);
	memcpy(id, hash, ID_LEN);
	id[0] = (id[0] & ~0x01) | 0x02;   /* unicast, locally administered */
}

/* SIG_TAG || type || origin || seq || payload */
static size_t sig_msg(uint8_t *msg, const struct zrc_hdr *h, const uint8_t *p, size_t plen)
{
	size_t tag = sizeof(SIG_TAG) - 1;

	memcpy(msg, SIG_TAG, tag);
	msg[tag] = h->type;
	memcpy(msg + tag + 1, h->origin, ID_LEN);
	memcpy(msg + tag + 1 + ID_LEN, &h->seq, 2);
	memcpy(msg + tag + 3 + ID_LEN, p, plen);
	return tag + 3 + ID_LEN + plen;
}

void frame_sign(const uint8_t secret[64], const struct zrc_hdr *h, const uint8_t *p, size_t plen, uint8_t sig[SIG_LEN])
{
	uint8_t msg[sizeof(SIG_TAG) + 3 + ID_LEN + MAX_PAYLOAD];

	plen = MIN_(plen, MAX_PAYLOAD);
	crypto_ed25519_sign(sig, secret, msg, sig_msg(msg, h, p, plen));
}

int frame_verify(const uint8_t pub[32], const struct zrc_hdr *h, const uint8_t *p, size_t plen, const uint8_t sig[SIG_LEN])
{
	uint8_t msg[sizeof(SIG_TAG) + 3 + ID_LEN + MAX_PAYLOAD];

	if (!pub || !h || !sig || (plen && !p) || plen > MAX_PAYLOAD) {
		return -1;
	}
	return crypto_ed25519_check(sig, pub, msg, sig_msg(msg, h, p, plen)) ? -1 : 0;
}

void dm_key(const uint8_t my_seed[32], const uint8_t their_pub[32], uint8_t key[32])
{
	uint8_t hash[64], their_x[32], shared[32];

	crypto_sha512(hash, my_seed, 32);   /* the Ed25519 scalar is the low half of SHA-512(seed); x25519 clamps it */
	crypto_eddsa_to_x25519(their_x, their_pub);
	crypto_x25519(shared, hash, their_x);
	crypto_blake2b(key, 32, shared, sizeof(shared));
	crypto_wipe(hash, sizeof(hash));
	crypto_wipe(shared, sizeof(shared));
}

void dm_seal(const uint8_t key[32], const uint8_t nonce[24], const uint8_t from[ID_LEN], const uint8_t to[ID_LEN],
	     const uint8_t *plain, size_t len, uint8_t *cipher, uint8_t mac[DM_MAC])
{
	uint8_t ad[2 * ID_LEN];

	memcpy(ad, from, ID_LEN);
	memcpy(ad + ID_LEN, to, ID_LEN);
	crypto_aead_lock(cipher, mac, key, nonce, ad, sizeof(ad), plain, len);
}

int dm_open(const uint8_t key[32], const uint8_t nonce[24], const uint8_t from[ID_LEN], const uint8_t to[ID_LEN],
	    const uint8_t *cipher, size_t len, const uint8_t mac[DM_MAC], uint8_t *plain)
{
	uint8_t ad[2 * ID_LEN];

	memcpy(ad, from, ID_LEN);
	memcpy(ad + ID_LEN, to, ID_LEN);
	return crypto_aead_unlock(plain, mac, key, nonce, ad, sizeof(ad), cipher, len) ? -1 : 0;
}

bool dm_relay(uint8_t frame_dist, uint8_t my_dist)
{
	/* "not farther" rather than "closer": a flaky one-hop link can make the sender and every relay look
	 * equally close, and the message must still get through the solid two-hop path */
	return frame_dist == DIST_NONE || (my_dist != DIST_NONE && my_dist <= frame_dist);
}

/* ---- peers ---- */

static bool peer_fresh(const struct peer *p, int64_t now)
{
	return p->used && now - p->seen <= PEER_TTL_MS;
}

struct peer *peer_find(struct peers *t, const uint8_t id[ID_LEN], int64_t now)
{
	for (int i = 0; i < PEER_N; i++) {
		if (peer_fresh(&t->e[i], now) && !memcmp(t->e[i].id, id, ID_LEN)) {
			return &t->e[i];
		}
	}
	return NULL;
}

struct peer *peer_heard(struct peers *t, const uint8_t id[ID_LEN], uint8_t hops, int64_t now)
{
	struct peer *p = NULL, *old = &t->e[0];

	for (int i = 0; i < PEER_N; i++) {
		struct peer *e = &t->e[i];

		if (e->used && !memcmp(e->id, id, ID_LEN)) {
			p = e;
			break;
		}
		if (!e->used ? old->used : (old->used && e->seen < old->seen)) {
			old = e;   /* a free slot, else the stalest */
		}
	}
	if (!p) {
		p = old;
		memset(p, 0, sizeof(*p));
		memcpy(p->id, id, ID_LEN);
		p->used = true;
	} else if (now - p->seen > PEER_TTL_MS) {
		p->has_pub  = false;   /* gone a long time: learn it again */
		p->key_sent = false;
		p->chans    = 0;
		p->nick[0]  = 0;
	}
	p->dist = hops ? hops : DIST_NONE;
	p->seen = now;
	return p;
}

uint8_t peer_dist(struct peers *t, const uint8_t id[ID_LEN], int64_t now)
{
	const struct peer *p = peer_find(t, id, now);

	return p ? p->dist : DIST_NONE;
}

struct peer *peer_by_nick(struct peers *t, const char *nick, int64_t now)
{
	struct peer *best = NULL;

	if (!nick || !nick[0]) {
		return NULL;
	}
	for (int i = 0; i < PEER_N; i++) {
		struct peer *e = &t->e[i];

		if (peer_fresh(e, now) && e->has_pub && !strcasecmp(e->nick, nick) && (!best || e->seen > best->seen)) {
			best = e;
		}
	}
	return best;
}

bool peers_listen(struct peers *t, const char *chan, const uint8_t skip[ID_LEN], int64_t now)
{
	for (int i = 0; i < PEER_N; i++) {
		const struct peer *e = &t->e[i];

		if (peer_fresh(e, now) && (!skip || memcmp(e->id, skip, ID_LEN)) && bloom_has(e->chans, chan)) {
			return true;
		}
	}
	return false;
}

/* FNV-1a over the lowercased name: two bits per channel */
static uint64_t chan_bits(const char *s, size_t n)
{
	uint32_t h = 2166136261u;

	for (size_t i = 0; i < n; i++) {
		char c = s[i];

		h = (h ^ (uint8_t)(c >= 'A' && c <= 'Z' ? c + 32 : c)) * 16777619u;
	}
	return (1ull << (h & 63)) | (1ull << ((h >> 6) & 63));
}

uint64_t chan_bloom(const char *list)
{
	uint64_t b = 0;

	for (const char *p = list; p && *p; ) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len) {
			b |= chan_bits(p, len);
		}
		if (!end) {
			break;
		}
		p = end + 1;
	}
	return b;
}

bool bloom_has(uint64_t bloom, const char *chan)
{
	uint64_t bits = chan && *chan ? chan_bits(chan, strlen(chan)) : 0;

	return bits && (bloom & bits) == bits;
}

/* ---- OTA receive window ---- */

void otawin_start(struct otawin *w, uint32_t total)
{
	w->total = total;
	w->base  = 0;
	w->have  = 0;
}

int otawin_put(struct otawin *w, uint32_t idx, const uint8_t *chunk, ota_write_fn write, void *ctx)
{
	if (idx < w->base || idx >= w->base + OTA_WIN || idx >= w->total) {
		return 0;
	}
	uint32_t bit = 1u << (idx - w->base);

	if (w->have & bit) {
		return 0;
	}
	memcpy(w->buf[idx % OTA_WIN], chunk, OTA_CHUNK);
	w->have |= bit;

	/* write out whatever is now contiguous from the bottom of the window */
	while (w->have & 1) {
		int err = write(w->base * OTA_CHUNK, w->buf[w->base % OTA_WIN], OTA_CHUNK, ctx);

		if (err) {
			return err < 0 ? err : -1;
		}
		w->base++;
		w->have >>= 1;
	}
	return 1;
}

uint32_t otawin_missing(const struct otawin *w)
{
	uint32_t left = w->total > w->base ? w->total - w->base : 0;
	uint32_t mask = ~w->have;

	if (left < OTA_WIN) {
		mask &= left ? (1u << left) - 1 : 0;
	}
	return mask;
}

bool otawin_done(const struct otawin *w)
{
	return w->total && w->base >= w->total;
}

/* ---- crash record ---- */

uint32_t crc32_buf(uint32_t crc, const uint8_t *p, size_t n)
{
	crc = ~crc;
	while (n--) {
		crc ^= *p++;
		for (int i = 0; i < 8; i++) {
			crc = (crc >> 1) ^ (0xedb88320u & -(crc & 1));
		}
	}
	return ~crc;
}

void crash_seal(struct crash_rec *c)
{
	c->magic = CRASH_MAGIC;
	c->thread[sizeof(c->thread) - 1] = 0;
	c->check = crc32_buf(0, (const uint8_t *)c, offsetof(struct crash_rec, check));
}

bool crash_valid(const struct crash_rec *c)
{
	return c->magic == CRASH_MAGIC && c->check == crc32_buf(0, (const uint8_t *)c, offsetof(struct crash_rec, check)) &&
	       memchr(c->thread, 0, sizeof(c->thread));
}
