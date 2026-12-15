// src - Developed by acidvegas in C (https://github.com/acidvegas)
// mesh.c

/* The mesh layer. Frames are UDP datagrams sent to the IPv6 link-local
 * all-nodes group (one 802.15.4 broadcast), so each hop is a local broadcast
 * and the mesh is built on top by re-flooding with a TTL and a duplicate cache.
 *
 * Relaying is counter-based: a node that hears a new frame waits a random
 * moment before repeating it, counts how many neighbours repeat it meanwhile,
 * and skips its own repeat once it has heard relay_k copies. In a dense area
 * most nodes stay quiet, in a sparse one everyone relays. relay_k = 0 is plain
 * flooding. Wide frames get a per-origin relay budget. Link quality is learned
 * from HELLO sequence gaps.
 *
 * Chat is IRC (RFC 1459) lines carried as-is. #local stays within LOCAL_TTL
 * hops (the people around you); #wide, every other channel and DMs travel WIDE_TTL hops.
 *
 * The previous hop of every frame is known from its IPv6 source address (the
 * link-local address is built from the sender's key-derived 802.15.4 address),
 * which the link filter uses to fake walls for multi-hop tests on a desk.
 *
 * The protocol logic itself (frame checks, dedup, relay queue, rate limit, IRC
 * parsing, admin verification) lives in core/, which is unit tested and fuzzed.
 */

#include <zephyr/kernel.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/net/ieee802154_mgmt.h>
#include <zephyr/net/ieee802154_radio.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/net/socket.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/reboot.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "zrc.h"
#include "admin_key.h"
#include "monocypher.h"

#define GATE_AFTER_MS (35 * 60 * 1000) /* channel-aware relaying starts once a full round of mesh-wide presence has been heard */
#define PRES_WIDE_EVERY 6              /* every 6th presence (about every 30 min) floods the whole mesh, the rest stay local */
#define RATE_BURST    6
#define RATE_EVERY_MS 5000 /* one wide frame per origin per 5 s after the burst */
#define RX_TIMEOUT_MS 1000 /* the radio thread wakes at least this often to prove it is alive */
#define DEAF_S        180  /* heard frames earlier this boot, then nothing this long: the radio is stuck, reboot */

struct nbr     nbrs[MAX_NBRS];
char           msg_lines[MSG_LINES][17];
char           status_line[17];
struct stats   stats;
atomic_t       rx_alive;
K_MUTEX_DEFINE(state_lock);
K_MUTEX_DEFINE(relay_lock);
K_MUTEX_DEFINE(tx_lock);

#define STAT_PARTS    4
#define STAT_SPREAD   2000   /* ms: random start, so every node does not answer at once */
#define STAT_GAP      300    /* ms between parts, plus up to as much again */
#define SIG_WAIT_MS   1500   /* how long a line waits for its signature before it is shown unverified */
#define CROWD_MS      30000  /* crowd counting period */
#define CHAN_DELAY_MS 15000  /* an ordered channel change waits this long, so the order spreads before we leave */
#define LONELY_MS     60000  /* nothing heard this long (beacons are at most 24 s apart): hunt for the mesh */
#define HUNT_DWELL_MS 20000  /* listen this long on each channel while hunting */
#define SCAN_SAMPLES  20     /* energy readings per channel */
#define SCAN_MS       5      /* each reading's length */
#define SCAN_BUSY_DBM (-75)  /* a reading above this counts as busy (the usual CCA threshold) */
#define DMQ_N         4      /* DMs waiting for the receiver's key */
#define DMQ_WAIT_MS   15000  /* then they fail: a DM is never sent in the clear */
#define CROWD_FEWER_K 64     /* from this scale (4x, 48 heard) relays skip after 2 copies: every node hears them all */

static int              sock = -1;
static atomic_t         heard_at;     /* uptime (s) a frame last arrived from the radio, 0 = none yet this boot */
static uint16_t         self_seq;
static uint16_t         ping_seq;
static int64_t          ping_sent;
static int              msg_n;
static uint32_t         admin_last;   /* newest admin counter accepted (replay guard) */
static struct dedup     dedup;
static struct ratelimit rate;
static struct relayq    relayq;
static struct peers     peers;        /* every node heard: distance, key, nick, channels (state_lock) */
static struct linecache lines;        /* chat lines waiting for their signature frame (state_lock) */
static struct {
	char    line[MAX_LINE + 1];
	char    to[48];   /* struct irc_msg target */
	int64_t at;
	bool    used;
} dmq[DMQ_N];                         /* DMs waiting for the receiver's key (state_lock) */
static int              loudest[2] = { POWER_NONE, POWER_NONE };   /* loudest neighbour's power: this and the last period (state_lock) */
static uint32_t         crowd_bits[2][CROWD_BITS / 32];   /* direct neighbours heard: this and the last period (state_lock) */
static int64_t          crowd_at;     /* main thread only: when the period last turned */
static atomic_t         crowd_heard;  /* direct neighbours heard over the last 30-60 s (estimate) */
static atomic_t         crowd_x16 = ATOMIC_INIT(16);   /* crowd_scale16() of it */
static atomic_t         txp_now = ATOMIC_INIT(8);      /* transmit power in use (dBm): self.txpwr is its maximum */
static atomic_t         chan_now = ATOMIC_INIT(25);    /* channel in use: self.chan, or another while hunting */
static atomic_t         chan_order;   /* channel ordered by an admin command, applied CHAN_DELAY_MS later (0 = none) */
static atomic_t         chan_adopt;   /* heard the mesh on a hunted channel: make it ours */
static atomic_t         scan_req;     /* an energy scan of all channels was asked for */
static atomic_t         pres_req;     /* an early presence was asked for */
static unsigned         pres_count;   /* presence frames sent since boot */
static atomic_t         stat_req;     /* a stat reply was asked for */
static int64_t          stat_at;      /* main thread only: when the next stat part goes out */
static int              stat_part = STAT_PARTS;   /* main thread only: next stat part, STAT_PARTS = idle */
static atomic_t         pres_wide;    /* the next presence goes mesh-wide (something about us changed) */

#if DT_NODE_EXISTS(DT_ALIAS(led0))
static const struct gpio_dt_spec led = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);
#endif


static void blink(void)
{
#if DT_NODE_EXISTS(DT_ALIAS(led0))
	gpio_pin_toggle_dt(&led);
#endif
}

void push_line(const char *s)
{
	memmove(msg_lines[0], msg_lines[1], sizeof(msg_lines[0]) * (MSG_LINES - 1));
	snprintf(msg_lines[MSG_LINES - 1], sizeof(msg_lines[0]), "%.16s", s);
}

/* Nick for a node id: its advertised nick if it is a neighbour, then one learned from its IRC lines, else derived from the id.
 * Call with state_lock held. */
void nick_for(const uint8_t id[ID_LEN], char out[11])
{
	for (int i = 0; i < MAX_NBRS; i++) {
		if (nbrs[i].used && !memcmp(nbrs[i].id, id, ID_LEN)) {
			strcpy(out, nbrs[i].nick);
			return;
		}
	}
	const struct peer *p = peer_find(&peers, id, k_uptime_get());

	if (p && p->nick[0]) {
		strcpy(out, p->nick);
		return;
	}
	id_to_nick(id, out);
}

/* Remember the nick an IRC line was sent under, unless a signed presence already told us. Call with state_lock held. */
static void nick_learn(const uint8_t id[ID_LEN], const char *nick)
{
	struct peer *p = peer_find(&peers, id, k_uptime_get());

	if (p && nick[0] && !p->has_pub) {
		snprintf(p->nick, sizeof(p->nick), "%.10s", nick);
	}
}

/* Add a channel to our joined list (RAM only: a JOIN from the console or IRC bridge). Call with state_lock held. */
static void chan_add(const char *chan)
{
	size_t n = strlen(self.chans), c = strlen(chan);

	if (chan[0] != '#' || c < 2 || chanlist_has(self.chans, chan) || n + c + 2 > sizeof(self.chans)) {
		return;
	}
	if (n) {
		self.chans[n++] = ',';
	}
	memcpy(self.chans + n, chan, c + 1);
}

bool chan_joined(const char *chan)
{
	return chanlist_has(self.chans, chan);
}

static void send_raw(const uint8_t *buf, size_t len)
{
	struct sockaddr_in6 dst = { .sin6_family = AF_INET6, .sin6_port = htons(ZRC_PORT) };

	if (sock < 0) {
		return;
	}
	zsock_inet_pton(AF_INET6, "ff02::1", &dst.sin6_addr);
	if (zsock_sendto(sock, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		return;   /* out of buffers or radio busy: the mesh tolerates a lost frame */
	}
	stats.tx++;
}

static void relay_send(const uint8_t *buf, size_t len, void *ctx)
{
	ARG_UNUSED(ctx);
	send_raw(buf, len);
}

/* Build and send a frame; sign appends our Ed25519 signature (T_PRES) */
static void send_frame(uint8_t type, uint8_t ttl, const void *payload, size_t plen, bool sign)
{
	uint8_t buf[MAX_FRAME];
	struct zrc_hdr *h = (struct zrc_hdr *)buf;
	uint16_t seq;

	plen = MIN(plen, sizeof(buf) - sizeof(*h) - (sign ? SIG_LEN : 0));
	k_mutex_lock(&tx_lock, K_FOREVER);
	/* OTA frames are never relayed or deduped, so they skip the sequence (keeps HELLO gaps meaningful) */
	seq = type == T_OTA_REQ || type == T_OTA_DATA ? 0 : ++self_seq;
	frame_fill(h, type, ttl, sys_cpu_to_le16(seq), self.id);
	if (plen) {
		memcpy(buf + sizeof(*h), payload, plen);
	}
	if (ttl > 1) {
		dedup_check(&dedup, self.id, seq);
	}
	k_mutex_unlock(&tx_lock);
	if (sign) {
		frame_sign(sys_secret(), h, buf + sizeof(*h), plen, buf + sizeof(*h) + plen);
		plen += SIG_LEN;
	}
	send_raw(buf, sizeof(*h) + plen);
}

void send_pkt(uint8_t type, uint8_t ttl, const void *payload, size_t plen)
{
	send_frame(type, ttl, payload, plen, false);
}

/* Encrypt an IRC line for one node and send it toward it. with_key: carry our key too (the
 * receiver may not know it yet); without it a short DM fits one radio packet. */
static void send_dm(const uint8_t dst[ID_LEN], const uint8_t pub[32], uint8_t dist, bool with_key, const char *line)
{
	uint8_t        pl[sizeof(struct dm_hdr) + 32 + MAX_LINE + 1 + DM_MAC], key[32], nonce[24] = { 0 }, packed[MAX_LINE + 1];
	struct dm_hdr *d   = (struct dm_hdr *)pl;
	size_t         n   = line_pack(line, packed, sizeof(packed)), off = sizeof(*d);

	if (!n) {
		return;
	}
	memcpy(d->dst, dst, ID_LEN);
	d->dist  = dist;
	d->flags = with_key ? DM_KEY : 0;
	sys_csrand_get(d->nonce, DM_NONCE);
	memcpy(nonce, d->nonce, DM_NONCE);
	if (with_key) {
		memcpy(pl + off, self.pub, sizeof(self.pub));
		off += sizeof(self.pub);
	}
	dm_key(sys_seed(), pub, key);
	dm_seal(key, nonce, self.id, dst, packed, n, pl + off, pl + off + n);
	crypto_wipe(key, sizeof(key));
	send_pkt(T_DM, WIDE_TTL, pl, off + n + DM_MAC);
}

/* A chat line goes out as two frames: the packed text (one radio packet for most lines), then its
 * signature under the next sequence number. Losing the signature only costs the verified tag. */
static void send_line(const char *line)
{
	uint8_t         buf[sizeof(struct zrc_hdr) + MAX_LINE + 1], sbuf[sizeof(struct zrc_hdr) + SIG_LEN];
	struct zrc_hdr *h   = (struct zrc_hdr *)buf, *sh = (struct zrc_hdr *)sbuf;
	uint8_t         ttl = irc_is_local(line) ? LOCAL_TTL : WIDE_TTL;
	size_t          n   = line_pack(line, buf + sizeof(*h), MAX_LINE + 1);
	uint16_t        seq;

	if (!n) {
		return;
	}
	k_mutex_lock(&tx_lock, K_FOREVER);
	seq = ++self_seq;
	++self_seq;   /* taken by the signature frame */
	frame_fill(h, T_IRC, ttl, sys_cpu_to_le16(seq), self.id);
	frame_fill(sh, T_SIG, ttl, sys_cpu_to_le16((uint16_t)(seq + 1)), self.id);
	dedup_check(&dedup, self.id, seq);
	dedup_check(&dedup, self.id, (uint16_t)(seq + 1));
	k_mutex_unlock(&tx_lock);
	send_raw(buf, sizeof(*h) + n);
	frame_sign(sys_secret(), h, buf + sizeof(*h), n, sbuf + sizeof(*sh));
	send_raw(sbuf, sizeof(sbuf));
}

/* Send an IRC line from this node. A line without a prefix gets ":ournick ". */
void mesh_send_line(const char *line)
{
	char           out[MAX_LINE + 1];
	struct irc_msg m;
	uint8_t        dst[ID_LEN], pub[32], dist = DIST_NONE;
	bool           with_key = false;

	if (*line == ':') {
		snprintf(out, sizeof(out), "%s", line);
	} else {
		snprintf(out, sizeof(out), ":%s %s", self.nick, line);
	}
	irc_sanitize(out);
	if (!irc_parse(out, &m)) {
		bool dm = (!strcmp(m.cmd, "PRIVMSG") || !strcmp(m.cmd, "NOTICE")) && m.target[0] && m.target[0] != '#';

		k_mutex_lock(&state_lock, K_FOREVER);
		if (dm) {
			struct peer *p = peer_by_nick(&peers, m.target, k_uptime_get());

			if (p && memcmp(p->id, self.id, ID_LEN)) {
				memcpy(dst, p->id, ID_LEN);
				memcpy(pub, p->pub, sizeof(pub));
				dist        = p->dist;
				with_key    = !p->key_sent;
				p->key_sent = true;
			} else if (!p) {
				/* We do not know that nick's key: hold the DM, ask the nick to announce itself */
				int slot = -1;

				for (int i = 0; i < DMQ_N && slot < 0; i++) {
					slot = dmq[i].used ? -1 : i;
				}
				if (slot >= 0) {
					snprintf(dmq[slot].line, sizeof(dmq[slot].line), "%s", out);
					snprintf(dmq[slot].to, sizeof(dmq[slot].to), "%s", m.target);
					dmq[slot].at   = k_uptime_get();
					dmq[slot].used = true;
				}
				k_mutex_unlock(&state_lock);
				if (slot >= 0) {
					send_pkt(T_KEYREQ, WIDE_TTL, m.target, strlen(m.target));
					emit("{\"t\":\"dm_wait\",\"from\":\"%s\",\"to\":\"%s\"}\n", m.nick, m.target);
				} else {
					emit("{\"t\":\"dm_fail\",\"from\":\"%s\",\"to\":\"%s\",\"why\":\"busy\"}\n", m.nick, m.target);
				}
				return;
			} else {
				dm = false;   /* to ourselves: nothing to hide */
			}
		} else if (!strcmp(m.cmd, "JOIN") && !chan_joined(m.target)) {
			chan_add(m.target);
			mesh_presence_soon();
		}
		k_mutex_unlock(&state_lock);
		if (dm) {
			send_dm(dst, pub, dist, with_key, out);
			emit("{\"t\":\"sent\",\"enc\":1,\"line\":\"%s\"}\n", out);
			return;
		}
	}
	send_line(out);
	emit("{\"t\":\"sent\",\"line\":\"%s\"}\n", out);
}

/* Say something on our main channel (the first one joined) */
void mesh_send_msg(const char *text)
{
	char chan[CHANS_LEN], line[MAX_LINE + 1], out[17];
	const char *comma = strchr(self.chans, ',');

	snprintf(chan, sizeof(chan), "%.*s", comma ? (int)(comma - self.chans) : (int)strlen(self.chans), self.chans);
	snprintf(line, sizeof(line), "PRIVMSG %s :%s", chan, text);
	mesh_send_line(line);
	k_mutex_lock(&state_lock, K_FOREVER);
	snprintf(out, sizeof(out), ">%s", text);
	push_line(out);
	k_mutex_unlock(&state_lock);
	ui_dirty(false);
}

void mesh_send_hi(void)
{
	char text[24];

	snprintf(text, sizeof(text), "hi #%d", ++msg_n);
	mesh_send_msg(text);
}

/* Flood who we are, so nodes beyond our neighbours (and the gateway's user list) know us by name */
void mesh_presence(void)
{
	uint8_t      pl[sizeof(struct pres) + CHANS_LEN];
	struct pres *pr = (struct pres *)pl;
	size_t       n;

	memset(pr, 0, sizeof(*pr));
	pr->run_ver = ota_run_ver();
	pr->batt    = self.batt;
	pr->rst     = self.rst;
	pr->flags   = self.safe ? HELLO_SAFE : 0;
	memcpy(pr->pub, self.pub, sizeof(pr->pub));
	k_mutex_lock(&state_lock, K_FOREVER);
	strncpy(pr->nick, self.nick, sizeof(pr->nick));
	n = strnlen(self.chans, CHANS_LEN - 1);
	memcpy(pl + sizeof(*pr), self.chans, n);
	k_mutex_unlock(&state_lock);
	/* Presence stays in the neighbourhood (#local range) except at boot, after a join or nick change, and every
	 * PRES_WIDE_EVERY-th time: flooding everyone's presence mesh-wide every few minutes would take a large share
	 * of the air in a big crowd */
	bool wide = pres_count++ % PRES_WIDE_EVERY == 0 || atomic_cas(&pres_wide, 1, 0);

	send_frame(T_PRES, wide ? WIDE_TTL : LOCAL_TTL, pl, sizeof(*pr) + n, true);
}

/* Ask the main loop for an early presence (after joining a channel or changing nick) */
void mesh_presence_soon(void)
{
	atomic_set(&pres_wide, 1);
	atomic_set(&pres_req, 1);
	zrc_wake();
}

bool mesh_presence_wanted(void)
{
	return atomic_cas(&pres_req, 1, 0);
}

/* Announce our channels, like a client joining after connecting */
void mesh_join_all(void)
{
	char line[MAX_LINE + 1];

	if (self.safe) {
		return;
	}
	for (const char *p = self.chans; *p; ) {
		const char *end = strchr(p, ',');
		int len = end ? (int)(end - p) : (int)strlen(p);

		if (len > 0) {
			snprintf(line, sizeof(line), "JOIN %.*s", len, p);
			mesh_send_line(line);
		}
		if (!end) {
			break;
		}
		p = end + 1;
	}
}

void mesh_send_ping(void)
{
	k_mutex_lock(&state_lock, K_FOREVER);
	ping_seq  = self_seq + 1;
	ping_sent = k_uptime_get();
	snprintf(status_line, sizeof(status_line), "ping...");
	k_mutex_unlock(&state_lock);
	send_pkt(T_PING, WIDE_TTL, NULL, 0);
	emit("{\"t\":\"ping\",\"from\":\"%s\",\"seq\":%u}\n", self.nick, ping_seq);
	ui_dirty(false);
}

int link_quality(const struct nbr *n)
{
	return __builtin_popcount(n->window) * 100 / 8;
}

static int peer_count(void)
{
	int     count = 0;
	int64_t now   = k_uptime_get();

	k_mutex_lock(&state_lock, K_FOREVER);
	for (int i = 0; i < PEER_N; i++) {
		count += peers.e[i].used && now - peers.e[i].seen <= PEER_TTL_MS;
	}
	k_mutex_unlock(&state_lock);
	return count;
}

/* Beacon interval for this crowd: neighbours' beacons slow down alike, so timeouts scale the same way */
int mesh_hello_ms(void)
{
	return HELLO_MS * (int)atomic_get(&crowd_x16) / 16;
}

int mesh_nbr_count(void)
{
	int count = 0;

	for (int i = 0; i < MAX_NBRS; i++) {
		count += nbrs[i].used;
	}
	return count;
}

/* This node's counters, flooded back so the operator can collect them from every node.
 * Sent as STAT_PARTS short replies, each fitting one radio packet: a reply split into
 * fragments is lost if any fragment is, and the loss compounds at every hop.
 */
void mesh_stat(void)
{
	atomic_set(&stat_req, 1);
	zrc_wake();
}

static void stat_send(int part)
{
	char text[96], v[16];
	bool crashed = crash_valid(&self.crash);

	switch (part) {
	case 0:
		ver_str(ota_run_ver(), v);
		snprintf(text, sizeof(text), "%s v=%s b=%d r=%s up=%lld n=%d peers=%d", self.nick, v,
			 self.batt == 0xff ? -1 : self.batt == 0xfe ? 101 : self.batt, rst_name(self.rst), k_uptime_get() / 1000,
			 mesh_nbr_count(), peer_count());
		break;
	case 1:
		snprintf(text, sizeof(text), "%s rx=%u tx=%u dup=%u rl=%u sup=%u lim=%u", self.nick,
			 stats.rx, stats.tx, stats.dups, stats.relayed, stats.suppressed, stats.limited);
		break;
	case 2:
		snprintf(text, sizeof(text), "%s k=%u w=%u txp=%d ch=%d bad=%u sig=%u gate=%u dm=%u c=%d", self.nick,
			 self.relay_k, self.relay_wait, (int)atomic_get(&txp_now), (int)atomic_get(&chan_now), stats.bad_frames + stats.bad_admin,
			 stats.bad_sig, stats.gated, stats.dm_rx, (int)atomic_get(&crowd_heard));
		break;
	default:
		snprintf(text, sizeof(text), "%s drop=%u safe=%u boots=%u crash=%u@%x/%x/%.11s", self.nick, self.ndrops, self.safe, self.boots,
			 crashed ? self.crash.reason : 0, crashed ? self.crash.pc : 0, crashed ? self.crash.lr : 0,
			 crashed ? self.crash.thread : "-");
		break;
	}
	send_pkt(T_STAT, WIDE_TTL, text, strlen(text));
	emit("{\"t\":\"stat\",\"hops\":0,\"text\":\"%s\"}\n", text);
}

/* Main thread: send the due stat part. Returns ms until the next one. */
static int stat_tick(int64_t now)
{
	if (atomic_cas(&stat_req, 1, 0)) {
		stat_part = 0;
		stat_at   = now + sys_rand32_get() % STAT_SPREAD;
	}
	if (stat_part >= STAT_PARTS) {
		return 60000;
	}
	if (now >= stat_at) {
		stat_send(stat_part++);
		stat_at = now + STAT_GAP + sys_rand32_get() % STAT_GAP;
	}
	return (int)CLAMP(stat_at - now, 1, 60000);
}

/* HELLO bookkeeping: slide the 8-slot receive window to estimate link quality. Call with state_lock held. */
static void on_hello(const struct zrc_hdr *h, const struct hello *hl)
{
	struct nbr *n = NULL, *free_slot = NULL;
	uint16_t seq = sys_le16_to_cpu(h->seq);

	for (int i = 0; i < MAX_NBRS; i++) {
		if (nbrs[i].used && !memcmp(nbrs[i].id, h->origin, ID_LEN)) {
			n = &nbrs[i];
		} else if (!nbrs[i].used && !free_slot) {
			free_slot = &nbrs[i];
		}
	}
	if (!n) {
		if (!free_slot) {
			return;   /* table full: the strongest neighbours are already known */
		}
		n = free_slot;
		memset(n, 0, sizeof(*n));
		n->used = true;
		memcpy(n->id, h->origin, ID_LEN);
		n->window = 1;
	} else {
		uint16_t gap = seq - n->last_seq;

		n->window = gap >= 8 ? 1 : (uint8_t)((n->window << gap) | 1);
	}
	n->last_seq  = seq;
	n->last_seen = k_uptime_get();
	n->run_ver   = hl->run_ver;
	n->dl_pct    = hl->dl_pct;
	n->batt      = hl->batt;
	n->rst       = hl->rst;
	n->flags     = hl->flags;
	memcpy(n->nick, hl->nick, sizeof(hl->nick));
	n->nick[sizeof(hl->nick)] = 0;
	irc_sanitize(n->nick);
	if (!n->nick[0]) {
		id_to_nick(n->id, n->nick);
	}
}

/* Debug commands to prove the fault handling works: they deliberately break the node. */
static void self_test(const char *what)
{
	if (!strcmp(what, "crash")) {
		k_oops();                       /* fatal error in this thread: crash record + reboot */
	} else if (!strcmp(what, "hang")) {
		k_sched_lock();                 /* starve everything: only the watchdog can recover */
		while (1) {
		}
	} else if (!strcmp(what, "rxhang")) {
		k_sleep(K_FOREVER);             /* the radio thread stops: the main loop must notice and stop feeding the watchdog */
	}
}

/* Run an admin command (verified, or from the trusted console). Returns false if unknown or rejected. */
static bool admin_exec(char *cmd)
{
	char *arg = strchr(cmd, ' ');

	if (arg) {
		*arg++ = 0;
	}
	if (!strcmp(cmd, "stat")) {
		mesh_stat();
	} else if (!strcmp(cmd, "scan")) {
		atomic_set(&scan_req, 1);
		zrc_wake();
	} else if (!strcmp(cmd, "chan") && arg) {
		int c = atoi(arg);

		if (c < 11 || c > 26) {
			return false;
		}
		atomic_set(&chan_order, c);   /* applied later: we still have to relay this order */
		zrc_wake();
	} else if (!strcmp(cmd, "reboot")) {
		sys_reboot(SYS_REBOOT_COLD);
	} else if (!strcmp(cmd, "safe") && arg && !strcmp(arg, "off")) {
		sys_safe_off();
	} else if (!strcmp(cmd, "test") && arg) {
		self_test(arg);
	} else if (!strcmp(cmd, "drop") && arg) {
		/* "drop -" clears; "drop <16 hex id>[,<id>...]" sets the list */
		uint8_t list[MAX_DROPS][ID_LEN];
		int     n = 0;

		for (char *p = arg; *p && *p != '-' && n < MAX_DROPS; ) {
			if (hex2bin(p, 2 * ID_LEN, list[n], ID_LEN) == ID_LEN) {
				n++;
			}
			p = strchr(p, ',');
			if (!p) {
				break;
			}
			p++;
		}
		k_mutex_lock(&state_lock, K_FOREVER);
		memcpy(self.drops, list, sizeof(list));
		self.ndrops = n;
		for (int i = 0; i < MAX_NBRS; i++) {      /* forget dropped neighbours right away */
			for (int d = 0; d < n; d++) {
				if (nbrs[i].used && !memcmp(nbrs[i].id, self.drops[d], ID_LEN)) {
					nbrs[i].used = false;
				}
			}
		}
		k_mutex_unlock(&state_lock);
	} else if (arg && (!strcmp(cmd, "txpwr") || !strcmp(cmd, "nick") || !strcmp(cmd, "chans") ||
			   !strcmp(cmd, "relayk") || !strcmp(cmd, "relaywait"))) {
		if (sys_set(cmd, arg)) {
			return false;
		}
		if (!strcmp(cmd, "nick") || !strcmp(cmd, "chans")) {
			mesh_presence_soon();
		}
		if (!strcmp(cmd, "nick") || !strcmp(cmd, "chans")) {
			mesh_presence_soon();
		}
	} else if (!strcmp(cmd, "rejoin")) {
		k_msleep(sys_rand32_get() % 1500); /* spread the answers */
		atomic_set(&pres_wide, 1);
		mesh_presence();
		mesh_join_all();
	} else if (!strcmp(cmd, "say") && arg) {
		mesh_send_msg(arg);
	} else if (!strcmp(cmd, "irc") && arg) {
		mesh_send_line(arg);   /* any IRC line from this node, e.g. a DM: "irc PRIVMSG bob :hi" */
	} else {
		return false;
	}
	ui_dirty(false);
	return true;
}

/* Verify and (if it is for us) run an admin frame. Returns true if it should be relayed further. */
static bool on_admin(const uint8_t *p, size_t len)
{
	static const uint8_t all[ID_LEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	static struct admin_cmd a;   /* static: keeps the radio thread's stack small */
	bool for_all, for_us;

	if (admin_open(p, len, admin_pub, &a)) {
		stats.bad_admin++;
		emit("{\"t\":\"admin_bad\"}\n");
		return false;   /* never relay something that is not signed by the operator */
	}
	for_all = !memcmp(a.target, all, ID_LEN);
	for_us  = !memcmp(a.target, self.id, ID_LEN);
	if ((for_all || for_us) && a.counter > admin_last) {
		admin_last = a.counter;
		emit("{\"t\":\"admin\",\"cmd\":\"%s\",\"ok\":%s}\n", a.cmd, admin_exec(a.cmd) ? "true" : "false");
	}
	return !for_us;
}

/* Report an IRC line from the mesh on the console. ok: 1 signature checked, 0 sender's key not known yet. */
static void emit_irc(const struct zrc_hdr *h, const char *line, int ok, bool enc)
{
	char id[17];

	id_hex(h->origin, id);
	emit("{\"t\":\"irc\",\"from\":\"%s\",\"hops\":%u,\"ok\":%d,\"enc\":%d,\"line\":\"%s\"}\n", id, h->hops, ok, enc, line);
}

/* Show an incoming PRIVMSG/NOTICE on the screen if it is for us. Call with state_lock held. */
static bool show_line(const struct irc_msg *m)
{
	char out[MAX_LINE + 24];

	if ((strcmp(m->cmd, "PRIVMSG") && strcmp(m->cmd, "NOTICE")) || !m->text) {
		return false;
	}
	if (!strcasecmp(m->target, self.nick)) {
		snprintf(out, sizeof(out), "*%s:%s", m->nick, m->text);     /* DM */
	} else if (chan_joined(m->target)) {
		snprintf(out, sizeof(out), "%s:%s", m->nick, m->text);
	} else {
		return false;
	}
	push_line(out);
	return true;
}

/* Log and show a received chat line. ok: 1 signature checked, 0 unverified. Call with state_lock held. */
static bool line_emit(const struct zrc_hdr *h, const uint8_t *packed, size_t n, int ok)
{
	static char           text[MAX_LINE + 1];   /* static: callers hold state_lock */
	static struct irc_msg m;

	if (line_unpack(packed, n, text, sizeof(text))) {
		return false;
	}
	irc_sanitize(text);
	if (irc_parse(text, &m)) {
		return false;
	}
	nick_learn(h->origin, m.nick);
	emit_irc(h, text, ok, false);
	return show_line(&m);
}

/* Check a line against its signature, then show it. Call with state_lock held: it is let go during
 * the check. A bad signature only counts: the line then shows unverified once SIG_WAIT_MS is up,
 * as it would without one, so a forged signature frame cannot suppress a real line. */
static bool line_check(struct lc_entry *e, const uint8_t key[32])
{
	struct zrc_hdr h = e->h;
	uint8_t        packed[MAX_LINE], sig[SIG_LEN], pub[32];
	size_t         n = e->len;
	int            err;

	e->done = true;   /* claimed: the main loop's timeout leaves it alone */
	memcpy(packed, e->line, n);
	memcpy(sig, e->sig, sizeof(sig));
	memcpy(pub, key, sizeof(pub));
	k_mutex_unlock(&state_lock);
	err = frame_verify(pub, &h, packed, n, sig);
	k_mutex_lock(&state_lock, K_FOREVER);
	if (err) {
		stats.bad_sig++;
		e->has_sig = false;
		e->done    = false;
		return false;
	}
	return line_emit(&h, packed, n, 1);
}

/* Queue a relay; if the queue is full send it right away (never drop silently) */
static void relay_enqueue(const struct zrc_hdr *h, const uint8_t *buf, int len)
{
	int err;

	k_mutex_lock(&relay_lock, K_FOREVER);
	err = relayq_add(&relayq, h->origin, h->seq, buf, len,
			 k_uptime_get() + sys_rand32_get() % MAX(self.relay_wait * (uint32_t)atomic_get(&crowd_x16) / 16, 1));
	k_mutex_unlock(&relay_lock);
	if (err) {
		send_raw(buf, len);
		stats.relayed++;
	}
	zrc_wake();
}

/* A copy of something already seen: if we are waiting to relay it, count the copy */
static void relay_heard_copy(const struct zrc_hdr *h)
{
	k_mutex_lock(&relay_lock, K_FOREVER);
	relayq_copy(&relayq, h->origin, h->seq);
	k_mutex_unlock(&relay_lock);
}

/* Main loop: send due relays unless enough neighbours already repeated them. Returns ms until the next one. */
static void radio_channel(uint16_t chan)
{
	struct net_if *iface = net_if_get_default();

	atomic_set(&chan_now, chan);
	if (iface) {
		net_mgmt(NET_REQUEST_IEEE802154_SET_CHANNEL, iface, &chan, sizeof(chan));
	}
}

static void radio_power(int16_t dbm)
{
	struct net_if *iface = net_if_get_default();

	atomic_set(&txp_now, dbm);
	if (iface) {
		net_mgmt(NET_REQUEST_IEEE802154_SET_TX_POWER, iface, &dbm, sizeof(dbm));
	}
}

static K_SEM_DEFINE(ed_sem, 0, 1);
static int16_t ed_dbm;

static void ed_done(const struct device *dev, int16_t max_ed)
{
	ARG_UNUSED(dev);
	ed_dbm = max_ed;
	k_sem_give(&ed_sem);
}

/* Main thread: measure how busy every channel is (share of readings above SCAN_BUSY_DBM, and the peak),
 * report it here and flood it back like stat. We are off our channel for about 2 s. */
static void scan_run(void)
{
	struct net_if                          *iface = net_if_get_default();
	const struct device                    *dev   = iface ? net_if_get_device(iface) : NULL;
	const struct ieee802154_radio_driver_api *api  = dev ? dev->api : NULL;
	uint8_t                                 busy[16] = { 0 };
	int8_t                                  peak[16];
	char                                    text[96], js[200];
	int                                     len, ok = 0;

	if (!api || !api->ed_scan) {
		emit("{\"t\":\"scan\",\"error\":\"unsupported\"}\n");
		return;
	}
	for (int c = 0; c < 16; c++) {
		uint16_t chan = 11 + c;

		peak[c] = -128;
		net_mgmt(NET_REQUEST_IEEE802154_SET_CHANNEL, iface, &chan, sizeof(chan));
		for (int s = 0; s < SCAN_SAMPLES; s++) {
			k_sem_reset(&ed_sem);
			if (api->ed_scan(dev, SCAN_MS, ed_done) || k_sem_take(&ed_sem, K_MSEC(50)) || ed_dbm == SHRT_MAX) {
				continue;
			}
			ok++;
			busy[c] += ed_dbm > SCAN_BUSY_DBM;
			peak[c]  = (int8_t)CLAMP(ed_dbm, -128, 127) > peak[c] ? (int8_t)CLAMP(ed_dbm, -128, 127) : peak[c];
		}
	}
	radio_channel((uint16_t)atomic_get(&chan_now));
	if (!ok) {
		emit("{\"t\":\"scan\",\"error\":\"no readings\"}\n");
		return;
	}
	len = snprintf(js, sizeof(js), "{\"t\":\"scan\",\"busy\":[");
	for (int c = 0; c < 16; c++) {
		len += snprintf(js + len, sizeof(js) - len, "%d%s", busy[c] * 100 / SCAN_SAMPLES, c < 15 ? "," : "],\"peak\":[");
	}
	for (int c = 0; c < 16; c++) {
		len += snprintf(js + len, sizeof(js) - len, "%d%s", peak[c], c < 15 ? "," : "]}");
	}
	emit("%s\n", js);
	/* flood it back in four one-packet parts: b<chan>= busy %, p<chan>= peak dBm */
	for (int part = 0; part < 4; part++) {
		int n = snprintf(text, sizeof(text), "%s", self.nick);

		for (int c = (part % 2) * 8; c < (part % 2) * 8 + 8; c++) {
			n += snprintf(text + n, sizeof(text) - n, part < 2 ? " b%d=%d" : " p%d=%d", 11 + c,
				      part < 2 ? busy[c] * 100 / SCAN_SAMPLES : peak[c]);
		}
		k_msleep(STAT_GAP + sys_rand32_get() % STAT_GAP);
		send_pkt(T_STAT, WIDE_TTL, text, strlen(text));
		emit("{\"t\":\"stat\",\"hops\":0,\"text\":\"%s\"}\n", text);
	}
}

/* Main thread: ordered channel changes, the hunt for the mesh when nothing is heard, the scan.
 * Returns ms until it needs to run again. */
static int radio_tick(int64_t now)
{
	static int64_t order_at, moved_at;
	atomic_val_t   order = atomic_get(&chan_order);
	int64_t        heard = (int64_t)atomic_get(&heard_at) * 1000;
	int            cur   = (int)atomic_get(&chan_now);
	char           v[4];

	if (atomic_cas(&scan_req, 1, 0)) {
		scan_run();
	}
	if (order) {
		if (!order_at) {
			order_at = now + CHAN_DELAY_MS;
		} else if (now >= order_at) {
			atomic_set(&chan_order, 0);
			order_at = 0;
			snprintf(v, sizeof(v), "%d", (int)order);
			if (!sys_set("chan", v)) {
				moved_at = now;
				emit("{\"t\":\"chan\",\"chan\":%d,\"why\":\"ordered\"}\n", (int)order);
			}
		}
	}
	if (atomic_cas(&chan_adopt, 1, 0) && cur != self.chan) {
		snprintf(v, sizeof(v), "%d", cur);
		if (!sys_set("chan", v)) {
			emit("{\"t\":\"chan\",\"chan\":%d,\"why\":\"found the mesh\"}\n", cur);
		}
	} else if (now - MAX(heard, moved_at) >= (cur == self.chan ? LONELY_MS : HUNT_DWELL_MS)) {
		/* Nobody heard: maybe the mesh moved channel while we were off or missed the order. Try ours,
		 * the default, and 25 in turn (a node that is simply alone just keeps cycling, harmlessly). */
		static const uint16_t ring[] = { 26, 25 };
		uint16_t              next   = self.chan;

		if (cur == self.chan) {
			next = ring[0] != self.chan ? ring[0] : ring[1];
		} else if (cur == ring[0] && ring[1] != self.chan) {
			next = ring[1];
		}
		radio_channel(next);
		moved_at = now;
		emit("{\"t\":\"hunt\",\"chan\":%u}\n", next);
	}
	return order ? 1000 : 5000;
}

/* Main thread: send held DMs whose receiver's key has arrived, fail the ones that waited too long.
 * Returns ms until the next check. */
static int dmq_tick(int64_t now)
{
	static char line[MAX_LINE + 1];
	bool        pending = false;

	for (int i = 0; i < DMQ_N; i++) {
		bool send = false;

		k_mutex_lock(&state_lock, K_FOREVER);
		if (dmq[i].used) {
			if (peer_by_nick(&peers, dmq[i].to, now)) {
				memcpy(line, dmq[i].line, sizeof(line));
				dmq[i].used = false;
				send        = true;
			} else if (now - dmq[i].at >= DMQ_WAIT_MS) {
				struct irc_msg m;

				dmq[i].used = false;
				if (!irc_parse(dmq[i].line, &m)) {
					emit("{\"t\":\"dm_fail\",\"from\":\"%s\",\"to\":\"%s\",\"why\":\"nokey\"}\n", m.nick, dmq[i].to);
				}
			} else {
				pending = true;
			}
		}
		k_mutex_unlock(&state_lock);
		if (send) {
			mesh_send_line(line);   /* finds the key now */
		}
	}
	return pending ? 250 : 60000;
}

/* Main thread: show lines whose signature did not arrive in time, unverified. Returns ms until the next is due. */
static int lines_tick(int64_t now)
{
	int64_t next = INT64_MAX;
	bool    wake = false;

	k_mutex_lock(&state_lock, K_FOREVER);
	for (int i = 0; i < LC_N; i++) {
		struct lc_entry *e = &lines.e[i];

		if (!e->used || !e->has_line || e->done) {
			continue;
		}
		if (now - e->at >= SIG_WAIT_MS) {
			e->done = true;
			wake |= line_emit(&e->h, e->line, e->len, 0);
		} else {
			next = MIN(next, e->at + SIG_WAIT_MS);
		}
	}
	k_mutex_unlock(&state_lock);
	if (wake) {
		ui_dirty(true);
	}
	return next == INT64_MAX ? 60000 : (int)CLAMP(next - now, 1, 60000);
}

int mesh_tick(int64_t now)
{
	int64_t next;
	atomic_val_t heard = atomic_get(&heard_at);

	if (heard && now / 1000 - heard > DEAF_S) {
		struct k_mem_slab *rx, *tx;
		struct net_buf_pool *rx_data, *tx_data;

		/* record whether the network buffers ran dry (stack backlog or leak) or not (radio driver stuck) */
		net_pkt_get_info(&rx, &tx, &rx_data, &tx_data);
		emit("{\"t\":\"deaf\"}\n");
		sys_fail(FAIL_DEAF, k_mem_slab_num_free_get(rx), k_mem_slab_num_free_get(tx));
	}

	k_mutex_lock(&relay_lock, K_FOREVER);
	next = relayq_run(&relayq, now, atomic_get(&crowd_x16) >= CROWD_FEWER_K && self.relay_k > 2 ? 2 : self.relay_k,
			  relay_send, NULL, &stats.relayed, &stats.suppressed);
	k_mutex_unlock(&relay_lock);
	next = next == INT64_MAX ? 60000 : CLAMP(next - now, 1, 60000);
	return MIN(MIN(MIN(MIN((int)next, stat_tick(now)), lines_tick(now)), dmq_tick(now)), radio_tick(now));
}

static bool dropped(const uint8_t prev[ID_LEN])
{
	for (int i = 0; i < self.ndrops; i++) {
		if (!memcmp(self.drops[i], prev, ID_LEN)) {
			return true;
		}
	}
	return false;
}

/* Frames from another protocol version: only the never-changing OTA parts are understood */
static void handle_other_proto(const struct zrc_hdr *h, const uint8_t *p, size_t plen)
{
	if (h->type == T_OTA_REQ) {
		ota_on_req(p, plen);
		zrc_wake();
	} else if (h->type == T_OTA_DATA) {
		ota_on_data(p, plen);
	} else if (h->type == T_OTA_CTL) {
		ota_on_ctl(p, plen);   /* so a staged rollout also works across a protocol change */
	} else if (h->type == T_HELLO && plen >= offsetof(struct hello, batt)) {
		struct hello hl = { 0 };

		memcpy(&hl, p, offsetof(struct hello, batt));
		ota_on_hello(h->origin, &hl);
	}
}

static void handle(uint8_t *buf, size_t len, const uint8_t prev[ID_LEN])
{
	struct zrc_hdr *h = (struct zrc_hdr *)buf;
	const uint8_t  *p = buf + sizeof(*h);
	static struct irc_msg m;          /* static: the radio thread is the only caller */
	static char line[MAX_LINE + 1];
	char   nick[11];
	size_t  plen;
	bool    wake = false, relay = true, gate = false, queued = false, sig_follow = false;
	uint8_t sig_frame[sizeof(struct zrc_hdr) + SIG_LEN];
	int64_t now  = k_uptime_get();
	int     rc   = frame_check(buf, len, &plen);

	if (rc != FRAME_OK && rc != FRAME_PROTO) {
		stats.bad_frames++;
		return;
	}
	if (dropped(prev)) {
		return;
	}
	if (rc == FRAME_PROTO) {
		handle_other_proto(h, p, plen);
		return;
	}
	if (!memcmp(h->origin, self.id, ID_LEN)) {
		relay_heard_copy(h);   /* a neighbour repeating our own frame counts too */
		return;
	}
	if (h->type == T_OTA_REQ) {
		ota_on_req(p, plen);
		zrc_wake();
		return;
	}
	if (h->type == T_OTA_DATA) {
		ota_on_data(p, plen);
		return;
	}
	/* HELLOs are never relayed, so they skip the dedup cache (it would also hide a node that just
	 * rebooted, if its new sequence numbers happened to match ones cached from before) */
	k_mutex_lock(&tx_lock, K_FOREVER);   /* the dedup cache is shared with send_pkt() */
	bool dup = h->type != T_HELLO && dedup_check(&dedup, h->origin, sys_le16_to_cpu(h->seq));

	k_mutex_unlock(&tx_lock);
	if (dup) {
		stats.dups++;
		relay_heard_copy(h);
		return;
	}

	h->hops++;
	blink();

	/* Learn where the origin is, then decide whether this frame is worth relaying at all:
	 * a DM only moves toward its destination, a channel line only if someone else listens there. */
	k_mutex_lock(&state_lock, K_FOREVER);
	peer_heard(&peers, h->origin, h->hops, now);
	if (h->hops == 1) {
		crowd_mark(crowd_bits[0], h->origin);
	}
	if (h->type == T_DM && plen >= sizeof(struct dm_hdr) + DM_MAC) {
		struct dm_hdr *d = (struct dm_hdr *)p;
		uint8_t mine = peer_dist(&peers, d->dst, now);

		if (!memcmp(d->dst, self.id, ID_LEN) || !dm_relay(d->dist, mine)) {
			gate = true;
		} else if (mine != DIST_NONE) {
			d->dist = mine;   /* the next relay must be no farther */
		}
	} else if (h->type == T_IRC && now >= GATE_AFTER_MS) {
		if (!line_unpack(p, plen, line, sizeof(line)) && !irc_parse(line, &m) && m.target[0] == '#' &&
		    strcasecmp(m.target, "#local") && strcasecmp(m.target, "#wide") && !peers_listen(&peers, m.target, h->origin, now)) {
			gate = true;   /* nobody else is in that channel */
		}
	} else if (h->type == T_SIG) {
		const struct lc_entry *e = lc_get(&lines, h->origin, (uint16_t)(sys_le16_to_cpu(h->seq) - 1), now);

		/* a signature follows only the lines we pass on; one that overtook its line waits for it (below) */
		gate = !e->has_line || !e->relayed;
	}
	k_mutex_unlock(&state_lock);
	if (gate && h->type != T_SIG) {
		stats.gated++;
	}

	/* Queue the relay first, so the random wait starts when the frame arrived (not after logging it).
	 * Admin frames are relayed only after their signature checks out, below. In safe mode we do not relay. */
	if (!self.safe && !gate && h->ttl > 1 && h->type != T_HELLO && h->type != T_ADMIN) {
		if (h->ttl <= LOCAL_TTL || h->type == T_STAT || h->type == T_OTA_CTL || h->type == T_SIG ||
		    rate_allow(&rate, h->origin, k_uptime_get())) {
			h->ttl--;
			relay_enqueue(h, buf, len);
			h->ttl++;
			queued = true;
		} else {
			stats.limited++;
		}
	}

	k_mutex_lock(&state_lock, K_FOREVER);
	stats.rx++;
	nick_for(h->origin, nick);

	switch (h->type) {
	case T_HELLO:
		if (h->hops == 1 && plen >= offsetof(struct hello, txp)) {
			struct hello hl = { .txp = POWER_NONE };   /* older nodes do not send txp */

			if (memcmp(prev, h->origin, ID_LEN)) {
				stats.prev_bad++;   /* previous-hop decoding is off: the link filter would not work */
			}
			memcpy(&hl, p, MIN(plen, sizeof(hl)));
			loudest[0] = MAX(loudest[0], hl.txp);
			on_hello(h, &hl);
			k_mutex_unlock(&state_lock);
			ota_on_hello(h->origin, &hl);
			k_mutex_lock(&state_lock, K_FOREVER);
		}
		break;
	case T_IRC: {
		const struct peer *pe = peer_find(&peers, h->origin, now);
		struct lc_entry   *e;

		if (self.safe) {
			break;
		}
		if (plen > MAX_LINE || line_unpack(p, plen, line, sizeof(line))) {
			stats.bad_frames++;
			break;
		}
		e = lc_get(&lines, h->origin, sys_le16_to_cpu(h->seq), now);
		e->has_line = true;
		e->relayed  = queued;
		e->h        = *h;
		e->len      = (uint8_t)plen;
		memcpy(e->line, p, plen);
		if (queued && e->has_sig) {
			/* its signature overtook it here and was held back: pass it on behind the line */
			struct zrc_hdr *sh = (struct zrc_hdr *)sig_frame;

			*sh      = *h;
			sh->type = T_SIG;
			sh->ttl--;
			sh->seq  = sys_cpu_to_le16((uint16_t)(sys_le16_to_cpu(h->seq) + 1));
			memcpy(sig_frame + sizeof(*sh), e->sig, SIG_LEN);
			sig_follow = true;
		}
		if (!pe || !pe->has_pub) {
			e->done = true;   /* no key to check it with yet: show it now, unverified */
			wake    = line_emit(h, p, plen, 0);
		} else if (e->has_sig) {
			wake = line_check(e, pe->pub);
		}
		break;
	}
	case T_SIG: {
		const struct peer *pe = peer_find(&peers, h->origin, now);
		struct lc_entry   *e;

		if (self.safe || plen != SIG_LEN) {
			break;
		}
		e = lc_get(&lines, h->origin, (uint16_t)(sys_le16_to_cpu(h->seq) - 1), now);
		memcpy(e->sig, p, SIG_LEN);
		e->has_sig = true;
		if (e->has_line && !e->done && pe && pe->has_pub) {
			wake = line_check(e, pe->pub);
		}
		break;
	}
	case T_DM: {
		const struct dm_hdr *d = (const struct dm_hdr *)p;
		struct peer         *pe;
		uint8_t              id[ID_LEN], key[32], pub[32], nonce[24] = { 0 }, packed[MAX_LINE];
		size_t               off = sizeof(*d), n;
		int                  err;

		if (self.safe || plen < sizeof(*d) + DM_MAC + 1 || memcmp(d->dst, self.id, ID_LEN)) {
			break;
		}
		pe = peer_find(&peers, h->origin, now);
		if (d->flags & DM_KEY) {
			if (plen < off + sizeof(pub) + DM_MAC + 1) {
				stats.bad_frames++;
				break;
			}
			memcpy(pub, p + off, sizeof(pub));
			off += sizeof(pub);
			id_from_pub(pub, id);
			if (memcmp(id, h->origin, ID_LEN)) {
				stats.bad_sig++;   /* the key is not the sender's */
				break;
			}
		} else if (pe && pe->has_pub) {
			memcpy(pub, pe->pub, sizeof(pub));
		} else {
			/* We do not know the sender's key (we rebooted, or never heard its presence). Announce
			 * ourselves mesh-wide: hearing that, the sender carries its key in the next DM. */
			emit("{\"t\":\"dm_nokey\",\"from\":\"%s\"}\n", nick);
			mesh_presence_soon();
			break;
		}
		n = plen - off - DM_MAC;
		if (n > MAX_LINE) {
			stats.bad_frames++;
			break;
		}
		memcpy(nonce, d->nonce, DM_NONCE);
		k_mutex_unlock(&state_lock);
		dm_key(sys_seed(), pub, key);
		err = dm_open(key, nonce, h->origin, self.id, p + off, n, p + off + n, packed);
		crypto_wipe(key, sizeof(key));
		k_mutex_lock(&state_lock, K_FOREVER);
		if (err) {
			stats.bad_sig++;
			break;
		}
		if (line_unpack(packed, n, line, sizeof(line))) {
			stats.bad_frames++;
			break;
		}
		irc_sanitize(line);
		if (irc_parse(line, &m)) {
			stats.bad_frames++;
			break;
		}
		pe = peer_find(&peers, h->origin, now);
		if (pe && !pe->has_pub) {
			memcpy(pe->pub, pub, sizeof(pub));   /* the key hashes to its id and opened the message */
			pe->has_pub = true;
		}
		nick_learn(h->origin, m.nick);
		stats.dm_rx++;
		emit_irc(h, line, 1, true);
		wake = show_line(&m);
		break;
	}
	case T_PRES:
		if (plen >= sizeof(struct pres) + SIG_LEN && plen - SIG_LEN - sizeof(struct pres) < CHANS_LEN) {
			struct pres  pr;
			struct peer *pe;
			char         pnick[11], v[16], id[17], chans[CHANS_LEN];
			uint8_t      idc[ID_LEN];
			size_t       cn = plen - SIG_LEN - sizeof(pr);
			int          err;

			memcpy(&pr, p, sizeof(pr));
			id_from_pub(pr.pub, idc);
			if (memcmp(idc, h->origin, ID_LEN)) {
				stats.bad_sig++;   /* the key is not this node's */
				break;
			}
			k_mutex_unlock(&state_lock);
			err = frame_verify(pr.pub, h, p, plen - SIG_LEN, p + plen - SIG_LEN);
			k_mutex_lock(&state_lock, K_FOREVER);
			if (err) {
				stats.bad_sig++;
				break;
			}
			memcpy(pnick, pr.nick, sizeof(pr.nick));
			pnick[sizeof(pr.nick)] = 0;
			irc_sanitize(pnick);
			memcpy(chans, p + sizeof(pr), cn);
			chans[cn] = 0;
			irc_sanitize(chans);
			pe = peer_find(&peers, h->origin, now);
			if (pe) {
				memcpy(pe->pub, pr.pub, sizeof(pe->pub));
				pe->has_pub = true;
				if (h->ttl + h->hops - 1 > LOCAL_TTL) {
					pe->key_sent = false;   /* sent at boot (and now and then): it may have lost our key */
				}
				pe->chans   = chan_bloom(chans);
				snprintf(pe->nick, sizeof(pe->nick), "%s", pnick);
			}
			ver_str(pr.run_ver, v);
			id_hex(h->origin, id);
			emit("{\"t\":\"pres\",\"nick\":\"%s\",\"id\":\"%s\",\"hops\":%u,\"v\":\"%s\",\"b\":%d,\"r\":\"%s\",\"safe\":%d,\"chans\":\"%s\"}\n",
			     pnick, id, h->hops, v, pr.batt == 0xff ? -1 : pr.batt == 0xfe ? 101 : pr.batt, rst_name(pr.rst),
			     !!(pr.flags & HELLO_SAFE), chans);
		}
		break;
	case T_PING: {
		uint8_t pong[ID_LEN + 2];

		memcpy(pong, h->origin, ID_LEN);
		memcpy(pong + ID_LEN, &h->seq, 2);
		emit("{\"t\":\"ping\",\"from\":\"%s\",\"hops\":%u}\n", nick, h->hops);
		k_mutex_unlock(&state_lock);
		k_msleep(sys_rand32_get() % 100);
		send_pkt(T_PONG, WIDE_TTL, pong, sizeof(pong));
		k_mutex_lock(&state_lock, K_FOREVER);
		break;
	}
	case T_PONG:
		if (plen < ID_LEN + 2) {
			break;
		}
		if (!memcmp(p, self.id, ID_LEN) && sys_get_le16(p + ID_LEN) == ping_seq) {
			int rtt = (int)(k_uptime_get() - ping_sent);

			emit("{\"t\":\"pong\",\"from\":\"%s\",\"hops\":%u,\"rtt\":%d}\n", nick, h->hops, rtt);
			snprintf(status_line, sizeof(status_line), "%.7s %uh %dms", nick, h->hops, rtt);
			wake = true;
		} else {
			char to[11];

			nick_for(p, to);
			emit("{\"t\":\"pong\",\"from\":\"%s\",\"to\":\"%s\",\"hops\":%u}\n", nick, to, h->hops);
		}
		break;
	case T_ADMIN:
		k_mutex_unlock(&state_lock);
		relay = on_admin(p, plen);
		k_mutex_lock(&state_lock, K_FOREVER);
		break;
	case T_STAT: {
		static char text[MAX_PAYLOAD + 1];   /* counters run longer than an IRC line */

		plen = MIN(plen, MAX_PAYLOAD);
		memcpy(text, p, plen);
		text[plen] = 0;
		irc_sanitize(text);
		emit("{\"t\":\"stat\",\"hops\":%u,\"text\":\"%s\"}\n", h->hops, text);
		break;
	}
	case T_KEYREQ:
		if (plen && plen < sizeof(self.nick) && !strncasecmp((const char *)p, self.nick, plen) && !self.nick[plen]) {
			mesh_presence_soon();   /* mesh-wide; at most one per PRES_GAP_MS however many ask */
		}
		break;
	case T_OTA_CTL:
		k_mutex_unlock(&state_lock);
		ota_on_ctl(p, plen);
		k_mutex_lock(&state_lock, K_FOREVER);
		break;
	}
	k_mutex_unlock(&state_lock);
	ui_dirty(wake);

	if (h->type == T_ADMIN && relay && h->ttl > 1) {
		h->ttl--;
		relay_enqueue(h, buf, len);
	}
	if (sig_follow) {
		relay_enqueue((const struct zrc_hdr *)sig_frame, sig_frame, sizeof(sig_frame));
	}
}

static void rx_thread(void)
{
	static uint8_t buf[MAX_FRAME + 16];

	while (1) {
		struct sockaddr_in6 src;
		socklen_t slen = sizeof(src);
		uint8_t   prev[ID_LEN];
		int       len  = zsock_recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);

		atomic_set(&rx_alive, (atomic_val_t)(k_uptime_get() / 1000));
		if (len <= 0 || len > (int)MAX_FRAME) {
			continue;   /* timeout (heartbeat only), error, or oversized */
		}
		atomic_set(&heard_at, (atomic_val_t)MAX(1, k_uptime_get() / 1000));
		if (atomic_get(&chan_now) != self.chan) {
			atomic_set(&chan_adopt, 1);   /* found the mesh while hunting */
		}
		/* fe80::IID, where the IID is our 8-byte id with the universal/local bit flipped (EUI-64 rule) */
		memcpy(prev, &src.sin6_addr.s6_addr[8], ID_LEN);
		prev[0] ^= 0x02;
		handle(buf, len, prev);
	}
}
K_THREAD_DEFINE(rx_tid, 6144, rx_thread, NULL, NULL, NULL, 5, 0, SYS_FOREVER_MS);

/* Expire silent neighbours, send our HELLO and report the neighbour table on the console. */
void mesh_hello(void)
{
	static char out[700];
	struct hello hl = { 0 };
	int64_t now = k_uptime_get();
	int     len;

	ota_hello_fill(&hl);
	hl.batt  = self.batt;
	hl.rst   = self.rst;
	hl.flags = self.safe ? HELLO_SAFE : 0;
	hl.txp   = (int8_t)atomic_get(&txp_now);
	strncpy(hl.nick, self.nick, sizeof(hl.nick));
	send_pkt(T_HELLO, 1, &hl, sizeof(hl));

	k_mutex_lock(&state_lock, K_FOREVER);
	if (now - crowd_at >= CROWD_MS) {
		uint32_t both[CROWD_BITS / 32];
		int      pwr;
		unsigned heard;

		for (int i = 0; i < CROWD_BITS / 32; i++) {
			both[i] = crowd_bits[0][i] | crowd_bits[1][i];
		}
		heard = crowd_estimate(both);
		atomic_set(&crowd_heard, (atomic_val_t)heard);
		atomic_set(&crowd_x16, (atomic_val_t)crowd_scale16(heard));
		pwr = power_next((int)atomic_get(&txp_now), self.txpwr, heard, MAX(loudest[0], loudest[1]));
		loudest[1] = loudest[0];
		loudest[0] = POWER_NONE;
		memcpy(crowd_bits[1], crowd_bits[0], sizeof(crowd_bits[0]));
		memset(crowd_bits[0], 0, sizeof(crowd_bits[0]));
		crowd_at = now;
		if (pwr != (int)atomic_get(&txp_now)) {
			radio_power((int16_t)pwr);   /* net_mgmt only takes the interface lock: fine under state_lock */
			emit("{\"t\":\"txpwr\",\"dbm\":%d,\"heard\":%u}\n", pwr, heard);
		}
	}
	len = snprintf(out, sizeof(out), "{\"t\":\"nbrs\",\"self\":\"%s\",\"list\":[", self.nick);
	for (int i = 0; i < MAX_NBRS; i++) {
		if (nbrs[i].used && now - nbrs[i].last_seen > (int64_t)NBR_TIMEOUT * atomic_get(&crowd_x16) / 16) {
			nbrs[i].used = false;
		}
		if (nbrs[i].used && len > 0 && len < (int)sizeof(out) - 1) {
			char v[16], id[17];

			ver_str(nbrs[i].run_ver, v);
			id_hex(nbrs[i].id, id);
			len += snprintf(out + len, sizeof(out) - len,
					"%s{\"nick\":\"%s\",\"id\":\"%s\",\"q\":%d,\"v\":\"%s\",\"dl\":%d,\"b\":%d,\"r\":\"%s\",\"safe\":%d}",
					out[len - 1] == '[' ? "" : ",", nbrs[i].nick, id, link_quality(&nbrs[i]), v,
					nbrs[i].dl_pct == 0xff ? -1 : nbrs[i].dl_pct, nbrs[i].batt == 0xff ? -1 : nbrs[i].batt == 0xfe ? 101 : nbrs[i].batt,
					rst_name(nbrs[i].rst), nbrs[i].flags & HELLO_SAFE ? 1 : 0);
		}
	}
	k_mutex_unlock(&state_lock);
	if (len > 0 && len < (int)sizeof(out)) {
		emit("%s]}\n", out);
	}
	ui_dirty(false);
}

/* Console "do <cmd>": run an admin command on this node itself (the console is trusted) */
bool mesh_admin_local(char *cmd)
{
	return admin_exec(cmd);
}

/* Gateway console "admin <hex>": flood a signed admin frame prepared by the host */
bool mesh_admin(const uint8_t *p, int len)
{
	if (len <= (int)sizeof(struct admin_hdr) || len > MAX_PAYLOAD) {
		return false;
	}
	send_pkt(T_ADMIN, WIDE_TTL, p, len);
	return true;
}

void mesh_apply_radio(void)
{
	struct net_if *iface = net_if_get_default();
	uint16_t chan = self.chan;
	int16_t  pwr  = self.txpwr;

	atomic_set(&chan_now, chan);
	atomic_set(&txp_now, pwr);   /* a new maximum: start from it, the crowd brings it down again */
	if (!iface) {
		return;
	}
	net_mgmt(NET_REQUEST_IEEE802154_SET_CHANNEL, iface, &chan, sizeof(chan));
	net_mgmt(NET_REQUEST_IEEE802154_SET_TX_POWER, iface, &pwr, sizeof(pwr));
}

void mesh_init(void)
{
	struct sockaddr_in6 addr = { .sin6_family = AF_INET6, .sin6_port = htons(ZRC_PORT) };
	struct zsock_timeval tv  = { .tv_sec = RX_TIMEOUT_MS / 1000, .tv_usec = (RX_TIMEOUT_MS % 1000) * 1000 };
	struct net_if *iface     = net_if_get_default();
	uint8_t ext[ID_LEN];

	rate_init(&rate, RATE_EVERY_MS, RATE_BURST);
	self_seq = (uint16_t)sys_rand32_get();   /* random start: neighbours still remember our sequence numbers from before a reboot */

	/* Our 802.15.4 address (and so the IPv6 link-local address) is the key-derived node id */
	if (iface) {
		memcpy(ext, self.id, sizeof(ext));
		net_if_down(iface);
		net_mgmt(NET_REQUEST_IEEE802154_SET_EXT_ADDR, iface, ext, sizeof(ext));
		net_if_up(iface);
	}
	mesh_apply_radio();

#if DT_NODE_EXISTS(DT_ALIAS(led0))
	gpio_pin_configure_dt(&led, GPIO_OUTPUT_INACTIVE);
#endif

	sock = zsock_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0 || zsock_bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		emit("{\"t\":\"error\",\"what\":\"socket\"}\n");   /* no radio: the watchdog check on rx_alive will reboot us */
		return;
	}
	zsock_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	atomic_set(&rx_alive, (atomic_val_t)(k_uptime_get() / 1000));
	k_thread_name_set(rx_tid, "zrc_rx");
	k_thread_start(rx_tid);
}
