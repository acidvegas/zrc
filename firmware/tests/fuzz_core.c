// tests - Developed by acidvegas in C (https://github.com/acidvegas)
// fuzz_core.c

/* libFuzzer target: throws arbitrary bytes at every parser a radio frame can reach
 * (frame header, IRC line, admin payload, OTA window, presence, DM, peer table). Any out-of-bounds access or
 * undefined behaviour is caught by the sanitizers. Run with `make fuzz`.
 */

#include <stdint.h>
#include <string.h>

#include "core.h"

static void sink_send(const uint8_t *buf, size_t len, void *ctx)
{
	(void)buf;
	(void)len;
	(void)ctx;
}

static int sink_write(uint32_t off, const uint8_t *data, size_t len, void *ctx)
{
	(void)ctx;
	(void)data;
	return off + len > 400 * OTA_CHUNK ? -1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct dedup     d;
	static struct relayq    q;
	static struct ratelimit r;
	static struct otawin    w;
	static struct peers     t;
	static uint8_t pub[32] = { 1 };
	uint32_t sent = 0, skipped = 0;
	size_t   plen = 0;
	char     line[MAX_LINE + 1];
	struct irc_msg   m;
	struct admin_cmd a;

	if (!r.every_ms) {
		rate_init(&r, 5000, 6);
	}

	int rc = frame_check(data, size, &plen);

	if (rc == FRAME_OK || rc == FRAME_PROTO) {
		const struct zrc_hdr *h = (const struct zrc_hdr *)data;
		const uint8_t *p = data + sizeof(*h);

		dedup_check(&d, h->origin, h->seq);
		peer_heard(&t, h->origin, h->hops, h->seq * 1000);
		rate_allow(&r, h->origin, h->seq * 100);
		if (relayq_add(&q, h->origin, h->seq, data, size, h->ttl) < 0) {
			relayq_run(&q, 1000, h->hops % 4, sink_send, NULL, &sent, &skipped);
		}
		relayq_copy(&q, h->origin, h->seq);

		/* chat line on air: unpack it, then pack what came out (must succeed for a sane line) */
		static struct linecache lc;
		struct lc_entry *e = lc_get(&lc, h->origin, h->seq, h->seq);
		uint8_t pk[MAX_LINE];

		e->has_line = true;
		if (!line_unpack(p, plen, line, sizeof(line)) && !irc_parse(line, &m)) {
			line_pack(line, pk, sizeof(pk));
		}

		switch (h->type) {
		case T_IRC:
			plen = plen > MAX_LINE ? MAX_LINE : plen;
			memcpy(line, p, plen);
			line[plen] = 0;
			irc_sanitize(line);
			irc_parse(line, &m);
			irc_is_local(line);
			chanlist_has("#local,#wide", m.target);
			break;
		case T_ADMIN:
			admin_open(p, plen, pub, &a);
			break;
		case T_PRES:
			if (plen >= sizeof(struct pres) + SIG_LEN && plen - SIG_LEN - sizeof(struct pres) < sizeof(line)) {
				size_t cn = plen - SIG_LEN - sizeof(struct pres);

				frame_verify(((const struct pres *)p)->pub, h, p, plen - SIG_LEN, p + plen - SIG_LEN);
				memcpy(line, p + sizeof(struct pres), cn);
				line[cn] = 0;
				irc_sanitize(line);
				peers_listen(&t, "#food", h->origin, h->seq * 1000);
				bloom_has(chan_bloom(line), "#food");
			}
			break;
		case T_DM:
			if (plen >= sizeof(struct dm_hdr) + DM_MAC + 1) {
				const struct dm_hdr *dm = (const struct dm_hdr *)p;
				size_t  off = sizeof(*dm) + (dm->flags & DM_KEY ? 32 : 0);
				uint8_t key[32] = { 0 }, nonce[24] = { 0 }, out[MAX_LINE], id[ID_LEN];

				if (plen < off + DM_MAC + 1 || plen - off - DM_MAC > MAX_LINE) {
					break;
				}
				size_t n = plen - off - DM_MAC;

				if (dm->flags & DM_KEY) {
					id_from_pub(p + sizeof(*dm), id);
				}
				memcpy(nonce, dm->nonce, DM_NONCE);
				if (!dm_open(key, nonce, h->origin, dm->dst, p + off, n, p + off + n, out)) {
					line_unpack(out, n, line, sizeof(line));
				}
				dm_relay(dm->dist, peer_dist(&t, dm->dst, h->seq * 1000));
				peer_by_nick(&t, "bob", h->seq * 1000);
			}
			break;
		case T_OTA_DATA:
			if (plen >= 6 + OTA_CHUNK) {
				uint16_t idx;

				memcpy(&idx, p + 4, 2);
				if (!w.total || otawin_done(&w)) {
					otawin_start(&w, 1 + idx % 400);
				}
				otawin_put(&w, idx, p + 6, sink_write, NULL);
				otawin_missing(&w);
			}
			break;
		}
	}
	return 0;
}
