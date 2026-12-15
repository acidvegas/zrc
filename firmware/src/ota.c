// src - Developed by acidvegas in C (https://github.com/acidvegas)
// ota.c

/* Mesh firmware update, spread node to node (Deluge style), rolled out in stages.
 *
 * Every HELLO advertises the newest complete image a node holds. A node that
 * hears of a newer one erases MCUboot's secondary slot, then asks that
 * neighbour for a 32-chunk window at a time (T_OTA_REQ carries a bitmap of
 * the chunks still missing). Chunks (T_OTA_DATA, 64 bytes) are broadcast, so
 * any other node working on the same window takes them too, and they may
 * arrive out of order: the window is buffered in RAM (core/otawin) and written
 * to flash as it fills from the bottom. When the image is complete and its CRC
 * matches the advert, the node asks MCUboot for a test swap and reboots.
 * MCUboot checks the signature. The new image confirms itself only after
 * CONFIRM_AFTER_MS with a working radio and a neighbour heard; otherwise it
 * reboots at CONFIRM_DEADLINE_MS and MCUboot rolls back. A source whose image
 * fails the CRC is ignored for BAD_SRC_MS. A flash error drops the download.
 *
 * Staged rollout: the gateway floods T_OTA_CTL naming one canary node for a new
 * version. Only the canary takes it; everyone else waits until the gateway
 * marks the version released (after the canary has run it healthily). Nodes
 * that never hear a T_OTA_CTL for a version (no gateway around) take it after
 * CTL_GRACE_MS, so gateway-less meshes still update.
 *
 * The gateway has no MCUboot. It receives the node image over USB serial
 * (ota_begin / ota_data / ota_end) into ota_partition and only serves it.
 */

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/sys/util.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zrc.h"

#if PARTITION_EXISTS(slot1_partition)
#include <zephyr/dfu/mcuboot.h>
#define OTA_NODE   1
#define RUN_AREA   PARTITION_ID(slot0_partition)
#define STORE_AREA PARTITION_ID(slot1_partition)
#else
#define OTA_NODE   0
#define STORE_AREA PARTITION_ID(ota_partition)
#endif

#define PAGE                4096   /* nRF52840 flash erase page */
#define SERVE_MS            8      /* gap between chunks we send (~125/s, about half the channel) */
#define REQ_GAP_MS          60     /* re-request once the source has been quiet this long */
#define REQ_SLOW_MS         1000   /* ... or this long once it has stopped answering */
#define SRC_STALE_MS        10000
#define SRC_STALL_MS        5000   /* requests going unanswered this long: try another node holding the image */
#define STALL_BAN_MS        30000
#define CONFIRM_AFTER_MS    60000  /* a trial image must run this long, radio alive, neighbour heard */
#define CONFIRM_DEADLINE_MS 180000 /* ... or it reboots and MCUboot rolls back */
#define CTL_GRACE_MS        300000
#define CTL_EVERY_MS        15000  /* gateway: how often to flood the rollout state */
#define BAD_SRCS            4
#define BAD_SRC_MS          600000
#define IMG_MAGIC           0x96f3b83d
#define TLV_INFO_MAGIC      0x6907

struct img {
	uint8_t  area;
	uint32_t ver, size, crc;
};

struct __packed req {
	uint8_t  target[ID_LEN];
	uint32_t ver;
	uint16_t base;  /* first chunk of the window */
	uint32_t mask;  /* chunks wanted, bit n = chunk base + n */
};

struct __packed data_hdr {
	uint32_t ver;
	uint16_t idx;
};

static struct img run, store;
static struct ota_ctl ctl;          /* rollout state for ctl.ver (node: last heard; gateway: what we flood) */
static int        serve_ms = SERVE_MS;   /* gap between chunks we send ("ota_gap <ms>" on the gateway console) */
#if !OTA_NODE
static bool       req_log;               /* "ota_log 1": log incoming download requests */

/* The rollout state is kept in flash, so a gateway reboot neither forgets a release nor drops a canary */
static int ctl_load(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg, void *param)
{
	struct ota_ctl c;

	ARG_UNUSED(key);
	ARG_UNUSED(param);
	if (len == sizeof(c) && read_cb(cb_arg, &c, sizeof(c)) == sizeof(c) && c.ver == store.ver) {
		ctl = c;
	}
	return 0;
}

static void ctl_save(void)
{
	settings_save_one("zrc/otactl", &ctl, sizeof(ctl));
}
#endif
static const struct flash_area *store_fa;

/* Windows we are serving. Requesters on the same window share a job; different windows take turns,
 * so two nodes downloading at once both make progress instead of overwriting each other's request. */
#define SRV_JOBS 4

static struct {
	struct {
		const struct img *img;
		uint32_t base, mask;
		int64_t  at;     /* last request */
	} job[SRV_JOBS];
	int     turn;
	int64_t next;
} srv;

static void srv_drop(const struct img *img)
{
	for (int i = 0; i < SRV_JOBS; i++) {
		if (!img || srv.job[i].img == img) {
			srv.job[i].img  = NULL;
			srv.job[i].mask = 0;
		}
	}
}

#if OTA_NODE
static struct {
	bool     valid;
	uint8_t  src[ID_LEN];
	uint32_t ver, size, crc;
	int64_t  seen, first;   /* last advert, and when we first heard of this version */
} best;

static struct {
	bool          active;
	bool          erased;   /* chunks are taken only once the slot is erased */
	uint32_t      ver, size, crc;
	int64_t       last_req, last_rx, stalled_at;
	struct otawin win;
} dl;

static struct {
	uint8_t id[ID_LEN];
	int64_t until;
} bad[BAD_SRCS];

static bool    confirmed = true;
static int64_t reboot_at;
#else
static uint32_t up_off;   /* gateway upload write offset */
static int64_t  ctl_next;
#endif

K_MUTEX_DEFINE(ota_lock);


/* Find an MCUboot image's full size (header + body + TLVs) and CRC it. */
static void img_probe(uint8_t area, struct img *out)
{
	struct __packed {
		uint32_t magic, load_addr;
		uint16_t hdr_size, protect_tlv_size;
		uint32_t img_size, flags;
		uint8_t  major, minor;
		uint16_t revision;
		uint32_t build;
	} h;
	const struct flash_area *fa;
	uint16_t info[2];
	uint8_t  buf[256];

	memset(out, 0, sizeof(*out));
	out->area = area;
	if (flash_area_open(area, &fa)) {
		return;
	}
	if (!flash_area_read(fa, 0, &h, sizeof(h)) && h.magic == IMG_MAGIC) {
		uint32_t off = (uint32_t)h.hdr_size + h.img_size + h.protect_tlv_size;

		if (off + sizeof(info) <= fa->fa_size && !flash_area_read(fa, off, info, sizeof(info)) &&
		    info[0] == TLV_INFO_MAGIC && off + info[1] <= fa->fa_size) {
			uint32_t size = off + info[1], crc = 0;
			bool     ok   = true;

			for (uint32_t pos = 0; pos < size && ok; pos += sizeof(buf)) {
				uint32_t n = MIN(sizeof(buf), size - pos);

				ok  = !flash_area_read(fa, pos, buf, n);
				crc = crc32_buf(crc, buf, n);
			}
			if (ok) {
				out->ver  = (uint32_t)h.major << 24 | (uint32_t)h.minor << 16 | h.revision;
				out->size = size;
				out->crc  = crc;
			}
		}
	}
	flash_area_close(fa);
}

/* Newest complete image held, or NULL. */
static const struct img *held(void)
{
	if (OTA_NODE && run.size && (!store.size || run.ver >= store.ver)) {
		return &run;
	}
	return store.size ? &store : NULL;
}

static const struct img *img_for(uint32_t ver)
{
	if (OTA_NODE && run.size && run.ver == ver) {
		return &run;
	}
	return store.size && store.ver == ver ? &store : NULL;
}

uint32_t ota_run_ver(void)
{
	return run.ver;
}

void ota_init(void)
{
	char a[16], b[16];

#if OTA_NODE
	img_probe(RUN_AREA, &run);
	confirmed = mcuboot_swap_type() != BOOT_SWAP_TYPE_REVERT;
#endif
	img_probe(STORE_AREA, &store);
#if !OTA_NODE
	ctl.ver = store.ver;   /* held back until a canary is named or it is released ... */
	settings_load_subtree_direct("zrc/otactl", ctl_load, NULL);   /* ... unless that already happened before a reboot */
#endif
	if (flash_area_open(STORE_AREA, &store_fa)) {
		store_fa = NULL;
		memset(&store, 0, sizeof(store));
		emit("{\"t\":\"error\",\"what\":\"ota_flash\"}\n");
	}
	ver_str(run.ver, a);
	ver_str(store.ver, b);
#if OTA_NODE
	emit("{\"t\":\"ota\",\"run\":\"%s\",\"store\":\"%s\",\"trial\":%s}\n", a, b, confirmed ? "false" : "true");
#else
	emit("{\"t\":\"ota\",\"run\":\"%s\",\"store\":\"%s\",\"trial\":false,\"released\":%s}\n", a, b, ctl.released ? "true" : "false");
#endif
}

void ota_hello_fill(struct hello *h)
{
	const struct img *img;

	k_mutex_lock(&ota_lock, K_FOREVER);
	img         = held();
	h->run_ver  = run.ver;
	h->img_ver  = img ? img->ver : 0;
	h->img_size = img ? img->size : 0;
	h->img_crc  = img ? img->crc : 0;
	h->dl_pct   = 0xff;
#if OTA_NODE
	if (dl.active && dl.win.total) {
		h->dl_pct = dl.win.base * 100 / dl.win.total;
	}
#endif
	k_mutex_unlock(&ota_lock);
}

#if OTA_NODE
static bool is_bad(const uint8_t id[ID_LEN], int64_t now)
{
	for (int i = 0; i < BAD_SRCS; i++) {
		if (bad[i].until > now && !memcmp(bad[i].id, id, ID_LEN)) {
			return true;
		}
	}
	return false;
}

static void mark_bad(const uint8_t id[ID_LEN], int64_t now, int64_t for_ms)
{
	int slot = 0;

	for (int i = 1; i < BAD_SRCS; i++) {
		if (bad[i].until < bad[slot].until) {
			slot = i;
		}
	}
	memcpy(bad[slot].id, id, ID_LEN);
	bad[slot].until = now + for_ms;
}

/* Staged rollout: may this node take version ver now? */
static bool may_take(uint32_t ver, int64_t now)
{
	if (ctl.ver == ver) {
		return ctl.released || !memcmp(ctl.canary, self.id, ID_LEN);
	}
	if (ctl.ver > ver) {
		return false;   /* a newer version is being rolled out: wait for it instead of grabbing an older one */
	}
	return now - best.first >= CTL_GRACE_MS;   /* no rollout control heard: a gateway-less mesh still updates */
}
#endif

void ota_on_hello(const uint8_t id[ID_LEN], const struct hello *h)
{
#if OTA_NODE
	const struct img *img;
	int64_t now = k_uptime_get();

	if (!h->img_ver || !h->img_size || !store_fa || h->img_size > store_fa->fa_size) {
		return;
	}
	k_mutex_lock(&ota_lock, K_FOREVER);
	img = held();
	if (h->img_ver > (img ? img->ver : 0) && !is_bad(id, now)) {
		bool same = best.valid && best.ver == h->img_ver && best.size == h->img_size && best.crc == h->img_crc;

		/* Take a newer image, refresh the current source, or switch away from a source gone quiet. */
		if (!best.valid || h->img_ver > best.ver || (same && (!memcmp(best.src, id, ID_LEN) || now - best.seen > SRC_STALE_MS || is_bad(best.src, now)))) {
			if (!best.valid || best.ver != h->img_ver) {
				best.first = now;
			}
			best.valid = true;
			memcpy(best.src, id, ID_LEN);
			best.ver  = h->img_ver;
			best.size = h->img_size;
			best.crc  = h->img_crc;
			best.seen = now;
		}
	}
	k_mutex_unlock(&ota_lock);
#else
	ARG_UNUSED(id);
	ARG_UNUSED(h);
#endif
}

/* T_OTA_CTL from the gateway: remember the rollout state of a version */
void ota_on_ctl(const uint8_t *p, int len)
{
#if OTA_NODE
	struct ota_ctl c;

	if (len < (int)sizeof(c)) {
		return;
	}
	memcpy(&c, p, sizeof(c));
	k_mutex_lock(&ota_lock, K_FOREVER);
	if (c.ver >= ctl.ver) {
		ctl = c;
	}
	k_mutex_unlock(&ota_lock);
#else
	ARG_UNUSED(p);
	ARG_UNUSED(len);
#endif
}

void ota_on_req(const uint8_t *p, int len)
{
	const struct req *r = (const struct req *)p;
	const struct img *img;

	if (len < (int)sizeof(*r) || memcmp(r->target, self.id, ID_LEN)) {
		return;
	}
	k_mutex_lock(&ota_lock, K_FOREVER);
	img = img_for(r->ver);
#if !OTA_NODE
	if (req_log) {   /* "ota_log 1": show what a downloader still misses (when it changes, or every 2 s) */
		static uint16_t last_base;
		static uint32_t last_mask;
		static int64_t  last_at;
		int64_t now = k_uptime_get();

		if (r->base != last_base || r->mask != last_mask || now - last_at > 2000) {
			emit("{\"t\":\"ota_req\",\"ver\":%u,\"base\":%u,\"mask\":\"%08x\",\"have\":%s}\n", r->ver, r->base, r->mask,
			     img ? "true" : "false");
			last_base = r->base;
			last_mask = r->mask;
			last_at   = now;
		}
	}
#endif
	if (img) {
		uint32_t total = DIV_ROUND_UP(img->size, OTA_CHUNK);
		uint32_t mask  = r->mask;

		if (r->base >= total) {
			mask = 0;
		} else if (total - r->base < OTA_WIN) {
			mask &= BIT(total - r->base) - 1;
		}
		int slot = -1, idle = -1, oldest = 0;

		for (int i = 0; i < SRV_JOBS; i++) {
			if (srv.job[i].img == img && srv.job[i].base == r->base) {
				slot = i;
			} else if (idle < 0 && (!srv.job[i].img || !srv.job[i].mask)) {
				idle = i;
			}
			if (srv.job[i].at < srv.job[oldest].at) {
				oldest = i;
			}
		}
		if (slot < 0) {
			slot = idle >= 0 ? idle : oldest;
			srv.job[slot].img  = img;
			srv.job[slot].base = r->base;
			srv.job[slot].mask = 0;
		}
		srv.job[slot].mask |= mask;
		srv.job[slot].at    = k_uptime_get();
	}
	k_mutex_unlock(&ota_lock);
}

#if OTA_NODE
static int store_write(uint32_t off, const uint8_t *data, size_t len, void *ctx)
{
	ARG_UNUSED(ctx);
	if (off + len > store_fa->fa_size) {
		return -EINVAL;
	}
	return flash_area_write(store_fa, off, data, len);
}

static void dl_abort(const char *why)
{
	char v[16];

	dl.active  = false;
	best.valid = false;
	ver_str(dl.ver, v);
	emit("{\"t\":\"ota_abort\",\"ver\":\"%s\",\"why\":\"%s\"}\n", v, why);
}

static void finish_download(int64_t now)
{
	struct img got;
	char v[16];

	dl.active = false;
	img_probe(STORE_AREA, &got);
	ver_str(dl.ver, v);
	if (got.ver != dl.ver || got.size != dl.size || got.crc != dl.crc) {
		char n[11];

		k_mutex_lock(&state_lock, K_FOREVER);
		nick_for(best.src, n);
		k_mutex_unlock(&state_lock);
		emit("{\"t\":\"ota_bad\",\"ver\":\"%s\",\"from\":\"%s\"}\n", v, n);
		mark_bad(best.src, now, BAD_SRC_MS);
		best.valid = false;
		return;
	}
	store = got;
	if (boot_request_upgrade(BOOT_UPGRADE_TEST)) {
		emit("{\"t\":\"ota_bad\",\"ver\":\"%s\",\"from\":\"mcuboot\"}\n", v);
		return;
	}
	emit("{\"t\":\"ota_done\",\"ver\":\"%s\"}\n", v);
	reboot_at = now + 2000;
}
#endif

void ota_on_data(const uint8_t *p, int len)
{
#if OTA_NODE
	const struct data_hdr *d = (const struct data_hdr *)p;

	if (len < (int)(sizeof(*d) + OTA_CHUNK)) {
		return;
	}
	k_mutex_lock(&ota_lock, K_FOREVER);
	if (dl.active && dl.erased && d->ver == dl.ver) {
		int rc = otawin_put(&dl.win, d->idx, p + sizeof(*d), store_write, NULL);

		if (rc > 0) {
			dl.last_rx = k_uptime_get();
			if (otawin_done(&dl.win)) {
				finish_download(dl.last_rx);
			}
		} else if (rc < 0) {
			dl_abort("flash");
		}
	}
	k_mutex_unlock(&ota_lock);
#else
	ARG_UNUSED(p);
	ARG_UNUSED(len);
#endif
}

#if OTA_NODE
static void start_download(void)
{
	char v[16], n[11];

	dl.active = true;
	dl.ver    = best.ver;
	dl.size   = best.size;
	dl.crc    = best.crc;
	otawin_start(&dl.win, DIV_ROUND_UP(best.size, OTA_CHUNK));
	memset(&store, 0, sizeof(store));
	srv_drop(&store);

	/* Erase everything up front (a few seconds) so no page erase stalls the radio mid-transfer, plus the old MCUboot trailer.
	 * Between pages the lock is let go and we sleep a moment: the radio thread (lower priority than this one) must keep
	 * draining the socket, or what arrives during the erase uses up the network buffers and the stack deadlocks. */
	dl.erased = false;
	for (uint32_t off = 0; off <= ROUND_UP(dl.size, PAGE); off += PAGE) {
		uint32_t at = off < ROUND_UP(dl.size, PAGE) ? off : store_fa->fa_size - PAGE;
		int      err;

		k_mutex_unlock(&ota_lock);
		err = flash_area_erase(store_fa, at, PAGE);
		k_msleep(5);
		k_mutex_lock(&ota_lock, K_FOREVER);
		if (err) {
			dl_abort("erase");
			return;
		}
	}
	dl.erased = true;
	dl.last_req = 0;
	dl.last_rx  = k_uptime_get();
	ver_str(dl.ver, v);
	k_mutex_lock(&state_lock, K_FOREVER);
	nick_for(best.src, n);
	k_mutex_unlock(&state_lock);
	emit("{\"t\":\"ota_start\",\"ver\":\"%s\",\"from\":\"%s\"}\n", v, n);
}
#endif

/* Called from the main loop. Returns ms until OTA needs to run again. */
int ota_tick(int64_t now, bool have_nbr)
{
	uint8_t buf[sizeof(struct data_hdr) + OTA_CHUNK];
	int     next = 1000;

	k_mutex_lock(&ota_lock, K_FOREVER);

	/* Serve the lowest wanted chunk of the next job with work, taking turns */
	if (now >= srv.next) {
		for (int n = 0; n < SRV_JOBS; n++) {
			int j = (srv.turn + n) % SRV_JOBS;

			if (srv.job[j].img && srv.job[j].mask) {
				struct data_hdr *d = (struct data_hdr *)buf;
				const struct flash_area *fa;
				int bit = __builtin_ctz(srv.job[j].mask);

				srv.job[j].mask &= ~BIT(bit);
				d->ver = srv.job[j].img->ver;
				d->idx = srv.job[j].base + bit;
				if (!flash_area_open(srv.job[j].img->area, &fa)) {
					if (!flash_area_read(fa, d->idx * OTA_CHUNK, buf + sizeof(*d), OTA_CHUNK)) {
						send_pkt(T_OTA_DATA, 1, buf, sizeof(buf));
					}
					flash_area_close(fa);
				}
				srv.turn = (j + 1) % SRV_JOBS;
				srv.next = now + serve_ms;
				break;
			}
		}
	}
	for (int j = 0; j < SRV_JOBS; j++) {
		if (srv.job[j].img && srv.job[j].mask) {
			next = (int)MAX(1, srv.next - now);
			break;
		}
	}

#if OTA_NODE
	if (reboot_at) {
		if (now >= reboot_at) {
			sys_reboot(SYS_REBOOT_COLD);
		}
		next = MIN(next, (int)(reboot_at - now));
		goto out;
	}

	/* A trial image keeps itself only after running a while with a working radio and a neighbour */
	if (!confirmed) {
		bool radio = now / 1000 - (int64_t)atomic_get(&rx_alive) <= 5;

		if (now >= CONFIRM_AFTER_MS && have_nbr && radio) {
			if (!boot_write_img_confirmed()) {
				confirmed = true;
				emit("{\"t\":\"ota_confirmed\"}\n");
			}
		} else if (now > CONFIRM_DEADLINE_MS) {
			emit("{\"t\":\"ota_revert\"}\n");
			sys_reboot(SYS_REBOOT_COLD);
		}
		goto out;
	}

	if (best.valid && (!dl.active || best.ver != dl.ver)) {
		const struct img *img = held();

		if (best.ver > (img ? img->ver : 0) && may_take(best.ver, now)) {
			start_download();
			now = k_uptime_get();
		}
	}

	/* A source that hears our requests badly (or not at all) never answers: let the next HELLO from another holder take over */
	if (dl.active && dl.erased && now - dl.last_rx > SRC_STALL_MS && now - dl.stalled_at > STALL_BAN_MS) {
		mark_bad(best.src, now, STALL_BAN_MS);
		dl.stalled_at = now;
		emit("{\"t\":\"ota_stall\"}\n");
	}

	/* Ask for the missing chunks of the window once the source has gone quiet. A source that has not
	 * answered for a while is asked only once a second: hammering it would only bury its radio. */
	if (dl.active && dl.erased) {
		int     gap = now - dl.last_rx > SRC_STALL_MS ? REQ_SLOW_MS : REQ_GAP_MS;
		int64_t due = MAX(dl.last_req, dl.last_rx) + gap;

		if (now >= due) {
			struct req r = { .ver = dl.ver, .base = (uint16_t)dl.win.base, .mask = otawin_missing(&dl.win) };

			memcpy(r.target, best.src, ID_LEN);
			send_pkt(T_OTA_REQ, 1, &r, sizeof(r));
			dl.last_req = now;
			due = now + gap;
		}
		next = MIN(next, (int)MAX(1, due - now));
	}
out:
#else
	ARG_UNUSED(have_nbr);
	/* Gateway: keep flooding the rollout state of the image it offers */
	if (store.size && ctl.ver == store.ver && now >= ctl_next) {
		send_pkt(T_OTA_CTL, WIDE_TTL, &ctl, sizeof(ctl));
		ctl_next = now + CTL_EVERY_MS;
	}
	if (store.size) {
		next = MIN(next, (int)MAX(1, ctl_next - now));
	}
#endif
	k_mutex_unlock(&ota_lock);
	return next;
}

/* Gateway: take the node image from the host. Each line is acked so the host never overruns the console.
 * Rollout: "ota_canary <16 hex id>" lets one node try it first, "ota_release" lets everyone take it. */
bool ota_cmd(const char *line)
{
#if OTA_NODE
	ARG_UNUSED(line);
	return false;
#else
	if (!store_fa) {
		return false;
	}
	if (!strcmp(line, "ota_begin")) {
		k_mutex_lock(&ota_lock, K_FOREVER);
		memset(&store, 0, sizeof(store));
		memset(&ctl, 0, sizeof(ctl));
		srv_drop(NULL);
		up_off  = 0;
		k_mutex_unlock(&ota_lock);
		emit("{\"t\":\"ota_ack\",\"off\":0}\n");
	} else if (!strncmp(line, "ota_data ", 9)) {
		uint8_t chunk[OTA_CHUNK];

		memset(chunk, 0xff, sizeof(chunk));
		if (!hex2bin(line + 9, strlen(line + 9), chunk, sizeof(chunk)) || up_off + OTA_CHUNK > store_fa->fa_size ||
		    (up_off % PAGE == 0 && flash_area_erase(store_fa, up_off, PAGE)) || flash_area_write(store_fa, up_off, chunk, OTA_CHUNK)) {
			emit("{\"t\":\"ota_nak\",\"off\":%u}\n", up_off);
			return true;
		}
		up_off += OTA_CHUNK;
		emit("{\"t\":\"ota_ack\",\"off\":%u}\n", up_off);
	} else if (!strcmp(line, "ota_end")) {
		char v[16];

		k_mutex_lock(&ota_lock, K_FOREVER);
		img_probe(STORE_AREA, &store);
		memset(&ctl, 0, sizeof(ctl));
		ctl.ver  = store.ver;      /* held back until a canary is named or it is released */
		ctl_next = 0;
		k_mutex_unlock(&ota_lock);
		ctl_save();
		ver_str(store.ver, v);
		if (store.size) {
			emit("{\"t\":\"ota_ready\",\"ver\":\"%s\",\"size\":%u,\"crc\":%u}\n", v, store.size, store.crc);
		} else {
			emit("{\"t\":\"ota_bad\",\"ver\":\"\"}\n");
		}
	} else if (!strncmp(line, "ota_canary ", 11)) {
		uint8_t id[ID_LEN];

		if (hex2bin(line + 11, strlen(line + 11), id, sizeof(id)) != sizeof(id)) {
			emit("{\"t\":\"ota_ctl\",\"ok\":false}\n");
			return true;
		}
		k_mutex_lock(&ota_lock, K_FOREVER);
		memcpy(ctl.canary, id, ID_LEN);
		ctl.released = 0;
		ctl_next     = 0;
		k_mutex_unlock(&ota_lock);
		ctl_save();
		emit("{\"t\":\"ota_ctl\",\"ok\":true,\"canary\":\"%s\"}\n", line + 11);
	} else if (!strcmp(line, "ota_state")) {
		char v[16], id[17];

		k_mutex_lock(&ota_lock, K_FOREVER);
		ver_str(ctl.ver, v);
		id_hex(ctl.canary, id);
		emit("{\"t\":\"ota_state\",\"ver\":\"%s\",\"canary\":\"%s\",\"released\":%s}\n", v, id, ctl.released ? "true" : "false");
		k_mutex_unlock(&ota_lock);
	} else if (!strncmp(line, "ota_log ", 8)) {
		req_log = atoi(line + 8) != 0;
		emit("{\"t\":\"ota_log\",\"on\":%s}\n", req_log ? "true" : "false");
	} else if (!strncmp(line, "ota_gap ", 8)) {
		int ms = atoi(line + 8);

		if (ms >= 2 && ms <= 500) {
			k_mutex_lock(&ota_lock, K_FOREVER);
			serve_ms = ms;
			k_mutex_unlock(&ota_lock);
		}
		emit("{\"t\":\"ota_gap\",\"ms\":%d}\n", serve_ms);
	} else if (!strcmp(line, "ota_release")) {
		k_mutex_lock(&ota_lock, K_FOREVER);
		ctl.released = 1;
		ctl_next     = 0;
		k_mutex_unlock(&ota_lock);
		ctl_save();
		emit("{\"t\":\"ota_ctl\",\"ok\":true,\"released\":true}\n");
	} else {
		return false;
	}
	return true;
#endif
}

/* One OLED status line while an update is in progress. */
bool ota_status(char *out, size_t len)
{
	bool busy = false;

#if OTA_NODE
	char v[16];

	k_mutex_lock(&ota_lock, K_FOREVER);
	if (reboot_at) {
		snprintf(out, len, "ota installing");
		busy = true;
	} else if (dl.active && dl.win.total) {
		ver_str(dl.ver, v);
		snprintf(out, len, "ota %s %u%%", v, dl.win.base * 100 / dl.win.total);
		busy = true;
	}
	k_mutex_unlock(&ota_lock);
#else
	ARG_UNUSED(out);
	ARG_UNUSED(len);
#endif
	return busy;
}
