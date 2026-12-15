// core - Developed by acidvegas in C (https://github.com/acidvegas)
// core.h

/* Protocol logic with no Zephyr dependency: frame checks, duplicate cache, relay queue,
 * per-origin rate limits, IRC line parsing, admin command verification, the OTA receive
 * window and the crash record. Built into the firmware and into the host unit tests/fuzzers.
 * Every function validates its input and never reads or writes outside the given buffers.
 */

#ifndef ZRC_CORE_H
#define ZRC_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "wire.h"

/* ---- frames ---- */

enum frame_err { FRAME_OK = 0, FRAME_SHORT = -1, FRAME_MAGIC = -2, FRAME_PROTO = -3 };

/* Check a received frame. On FRAME_OK or FRAME_PROTO (valid frame from another protocol version)
 * *plen is the payload length after the header. */
int  frame_check(const uint8_t *buf, size_t len, size_t *plen);
void frame_fill(struct zrc_hdr *h, uint8_t type, uint8_t ttl, uint16_t seq, const uint8_t origin[ID_LEN]);

/* ---- duplicate cache ---- */

#define DEDUP_N 96

struct dedup {
	struct { uint8_t id[ID_LEN]; uint16_t seq; bool used; } e[DEDUP_N];
	int pos;
};

/* true if (id, seq) was seen before; records it otherwise */
bool dedup_check(struct dedup *d, const uint8_t id[ID_LEN], uint16_t seq);

/* ---- per-origin rate limit (GCRA token bucket) ---- */

#define RATE_N 24

struct ratelimit {
	struct { uint8_t id[ID_LEN]; int64_t tat; bool used; } e[RATE_N];
	int64_t every_ms;   /* one frame per every_ms ... */
	int     burst;      /* ... after a burst of this many */
};

void rate_init(struct ratelimit *r, int64_t every_ms, int burst);
bool rate_allow(struct ratelimit *r, const uint8_t id[ID_LEN], int64_t now);

/* ---- relay queue (counter-based suppression) ---- */

#define RELAY_Q 12

struct relayq {
	struct {
		bool     used;
		uint8_t  origin[ID_LEN];
		uint16_t seq;
		uint8_t  copies;   /* repeats heard while waiting */
		int64_t  due;
		uint16_t len;
		uint8_t  buf[MAX_FRAME];
	} e[RELAY_Q];
};

typedef void (*relay_send_fn)(const uint8_t *buf, size_t len, void *ctx);

int     relayq_add(struct relayq *q, const uint8_t origin[ID_LEN], uint16_t seq, const uint8_t *buf, size_t len, int64_t due);
void    relayq_copy(struct relayq *q, const uint8_t origin[ID_LEN], uint16_t seq);
/* Send due entries that heard fewer than k copies (k = 0: always). Returns the next due time, or INT64_MAX. */
int64_t relayq_run(struct relayq *q, int64_t now, unsigned k, relay_send_fn send, void *ctx, uint32_t *sent, uint32_t *skipped);

/* ---- IRC lines ---- */

struct irc_msg {
	char        nick[16];
	char        cmd[16];
	char        target[48];
	const char *text;       /* trailing ":text" without the colon, inside the parsed line, or NULL */
};

int  irc_parse(const char *line, struct irc_msg *m);   /* 0 ok, -1 malformed */
bool irc_is_local(const char *line);                    /* addressed to #local: stays within LOCAL_TTL */
void irc_sanitize(char *s);                             /* printable ASCII only, no quotes/backslashes */
bool chanlist_has(const char *list, const char *chan);  /* "a,b,c" contains chan (case-insensitive) */

/* ---- chat lines on air ----
 * A line goes out as two frames so the text alone fits one radio packet: T_IRC with the packed
 * line, then T_SIG with the next sequence number, carrying the Ed25519 signature of that T_IRC frame.
 * Packing turns ":nick PRIVMSG #local :text" into "\x03nick text" (other forms in core.c).
 */
size_t line_pack(const char *line, uint8_t *out, size_t cap);           /* bytes written, 0 if it does not fit */
int    line_unpack(const uint8_t *p, size_t n, char *out, size_t cap);  /* 0 ok, -1 malformed */

/* ---- crowd ----
 * How many nodes a node hears directly, estimated by linear counting: each direct neighbour sets
 * one bit of a 256-bit map (picked by a byte of its random id). In a crowd, beacons and relay
 * waits stretch by crowd_scale16()/16 (1x..8x, over 12..96 heard) so the shared air is not swamped. */
#define CROWD_BITS 256

void     crowd_mark(uint32_t bits[CROWD_BITS / 32], const uint8_t id[ID_LEN]);
unsigned crowd_estimate(const uint32_t bits[CROWD_BITS / 32]);   /* distinct ids marked (about) */
unsigned crowd_scale16(unsigned heard);                           /* 16 = 1x ... 128 = 8x */

/* Transmit power for the crowd: one POWER_STEP_DB step down while hearing more than POWER_HIGH
 * nodes, one up while hearing fewer than POWER_LOW, within POWER_MIN_DBM..max_dbm. A quieter
 * node is heard by fewer, so a packed room splits into many small neighbourhoods that each
 * carry their own traffic instead of everyone sharing one channel's airtime. Never more than one
 * step below the loudest neighbour heard (loudest, dBm; POWER_NONE if none): a node we hear must
 * hear us too, or replies and DMs (routed by hop counts learned one way) get lost. */
#define POWER_HIGH    32
#define POWER_LOW     12
#define POWER_STEP_DB 4
#define POWER_MIN_DBM -20

#define POWER_NONE    (-128)

int power_next(int dbm, int max_dbm, unsigned heard, int loudest);

/* Lines waiting for their signature (or a signature for its line), keyed by origin and the line's sequence */
#define LC_N 32

struct lc_entry {
	uint8_t        origin[ID_LEN];
	uint16_t       seq;
	bool           used, has_line, has_sig, done, relayed;
	int64_t        at;             /* when the entry was made */
	struct zrc_hdr h;              /* the line's header as received (signed fields: type, origin, seq) */
	uint8_t        len;
	uint8_t        line[MAX_LINE];
	uint8_t        sig[SIG_LEN];
};

struct linecache {
	struct lc_entry e[LC_N];
	unsigned        next;
};

/* The entry for (origin, seq): found, or made by reusing the oldest slot */
struct lc_entry *lc_get(struct linecache *c, const uint8_t origin[ID_LEN], uint16_t seq, int64_t now);

/* ---- signed admin commands ---- */

#define ADMIN_TAG "ZRCADM"

struct admin_cmd {
	uint8_t  target[ID_LEN];
	uint32_t counter;
	char     cmd[MAX_LINE + 1];
};

/* Verify an admin payload against the operator public key. 0 ok, -1 malformed, -2 bad signature. */
int admin_open(const uint8_t *p, size_t len, const uint8_t pub[32], struct admin_cmd *out);

/* ---- identity, signed frames, encrypted DMs ---- */

#define SIG_TAG "ZRCSIG"

/* Node id = BLAKE2b(pub)[0:8] with the locally administered bit set (also the 802.15.4 address) */
void id_from_pub(const uint8_t pub[32], uint8_t id[ID_LEN]);
/* Sign / check a frame payload: SIG_TAG || type || origin || seq || payload (ttl and hops change in flight) */
void frame_sign(const uint8_t secret[64], const struct zrc_hdr *h, const uint8_t *p, size_t plen, uint8_t sig[SIG_LEN]);
int  frame_verify(const uint8_t pub[32], const struct zrc_hdr *h, const uint8_t *p, size_t plen, const uint8_t sig[SIG_LEN]); /* 0 ok */
/* Shared DM key between our Ed25519 seed and their Ed25519 public key (X25519, then BLAKE2b) */
void dm_key(const uint8_t my_seed[32], const uint8_t their_pub[32], uint8_t key[32]);
/* XChaCha20-Poly1305. The associated data binds the ciphertext to sender and receiver ids. */
void dm_seal(const uint8_t key[32], const uint8_t nonce[24], const uint8_t from[ID_LEN], const uint8_t to[ID_LEN],
	     const uint8_t *plain, size_t len, uint8_t *cipher, uint8_t mac[DM_MAC]);
int  dm_open(const uint8_t key[32], const uint8_t nonce[24], const uint8_t from[ID_LEN], const uint8_t to[ID_LEN],
	     const uint8_t *cipher, size_t len, const uint8_t mac[DM_MAC], uint8_t *plain);   /* 0 ok, -1 forged/corrupt */
/* Relay a DM only if we are no farther from its destination than whoever sent this copy */
bool dm_relay(uint8_t frame_dist, uint8_t my_dist);

/* ---- peers: every node heard (directly or through floods) ---- */

#define PEER_N      48
#define PEER_TTL_MS (35 * 60 * 1000)   /* forgotten after this long without a frame from it (far nodes announce every 30 min) */

struct peer {
	uint8_t  id[ID_LEN];
	uint8_t  pub[32];
	bool     has_pub;    /* pub came from a verified presence frame */
	bool     key_sent;   /* our key went with a DM to it since it last (as far as we know) booted */
	bool     used;
	uint8_t  dist;       /* hops taken by the first copy of its latest flood */
	uint64_t chans;      /* bloom of its joined channels (from presence) */
	int64_t  seen;
	char     nick[11];
};

struct peers {
	struct peer e[PEER_N];
};

struct peer *peer_find(struct peers *t, const uint8_t id[ID_LEN], int64_t now);     /* fresh entry or NULL */
/* Note a first copy of a frame from id that took hops hops; adds the peer (evicting the stalest) */
struct peer *peer_heard(struct peers *t, const uint8_t id[ID_LEN], uint8_t hops, int64_t now);
uint8_t      peer_dist(struct peers *t, const uint8_t id[ID_LEN], int64_t now);     /* DIST_NONE if unknown */
/* Freshest peer using nick (case-insensitive) whose key we know, or NULL */
struct peer *peer_by_nick(struct peers *t, const char *nick, int64_t now);
/* Does any fresh peer other than skip listen on chan? */
bool         peers_listen(struct peers *t, const char *chan, const uint8_t skip[ID_LEN], int64_t now);

uint64_t chan_bloom(const char *list);           /* "a,b,c" -> bloom (case-insensitive) */
bool     bloom_has(uint64_t bloom, const char *chan);

/* ---- OTA receive window ---- */

#define OTA_CHUNK 64
#define OTA_WIN   32

struct otawin {
	uint32_t total;                 /* chunks in the image */
	uint32_t base;                  /* first chunk not yet written */
	uint32_t have;                  /* bit n = chunk base + n is buffered */
	uint8_t  buf[OTA_WIN][OTA_CHUNK];
};

typedef int (*ota_write_fn)(uint32_t off, const uint8_t *data, size_t len, void *ctx);

void     otawin_start(struct otawin *w, uint32_t total);
/* Take one chunk: 1 accepted, 0 ignored (outside window / duplicate), <0 write error (download must be dropped) */
int      otawin_put(struct otawin *w, uint32_t idx, const uint8_t *chunk, ota_write_fn write, void *ctx);
uint32_t otawin_missing(const struct otawin *w);   /* request bitmap for the current window */
bool     otawin_done(const struct otawin *w);

/* ---- crash record (kept in RAM across a soft reset) ---- */

#define CRASH_MAGIC 0x5a524343u

struct crash_rec {
	uint32_t magic;
	uint32_t reason;
	uint32_t pc;
	uint32_t lr;
	uint32_t uptime_s;
	char     thread[12];
	uint32_t check;
};

void crash_seal(struct crash_rec *c);
bool crash_valid(const struct crash_rec *c);

/* ---- small helpers ---- */

uint32_t crc32_buf(uint32_t crc, const uint8_t *p, size_t n);

#endif
