// src - Developed by acidvegas in C (https://github.com/acidvegas)
// zrc.h

#ifndef ZRC_H
#define ZRC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <zephyr/kernel.h>

#include "core/core.h"

#define MAX_NBRS    8
#define MAX_DROPS   8
#define HELLO_MS    3000
#define NBR_TIMEOUT 15000
#define MSG_LINES   7
#define CHANS_LEN   48
#define FAIL_DEAF   100  /* crash record reason: the radio stopped delivering frames (pc/lr: free rx/tx packets) */

struct nbr {
	uint8_t  id[ID_LEN];
	char     nick[11];
	uint16_t last_seq;
	uint8_t  window;   /* last 8 HELLO slots, 1 bit each */
	int64_t  last_seen;
	uint32_t run_ver;
	uint8_t  dl_pct;
	uint8_t  batt;
	uint8_t  rst;
	uint8_t  flags;    /* HELLO_* */
	bool     used;
};

/* This node */
struct self {
	uint8_t  id[ID_LEN]; /* from the public key: also the 802.15.4 address, so the IPv6 link-local address is key-derived */
	uint8_t  pub[32];    /* Ed25519 public key */
	char     nick[11];
	uint8_t  chan;
	int8_t   txpwr;      /* dBm */
	uint8_t  rst;        /* RST_* */
	uint16_t batt_mv;    /* 0 when not measured */
	uint8_t  batt;       /* same encoding as struct hello */
	char     chans[CHANS_LEN]; /* joined channels, comma separated; the first is the button's channel */
	uint8_t  relay_k;    /* skip a relay after hearing this many copies; 0 = always relay (plain flooding) */
	uint16_t relay_wait; /* relays are spread over 0..relay_wait ms */
	uint32_t rst_raw;    /* raw reset cause bits, for diagnosing reboots */
	struct crash_rec crash; /* last crash (valid if crash.magic is set), kept in flash */
	uint8_t  boots;      /* boots in a row that did not reach a healthy state */
	bool     safe;       /* safe mode: too many failed boots, only HELLO/OTA/admin run */
	uint8_t  drops[MAX_DROPS][ID_LEN]; /* link filter: frames from these neighbours are ignored */
	uint8_t  ndrops;
};

/* Counters for experiments */
struct stats {
	uint32_t rx, tx, dups, relayed, suppressed, prev_bad, limited, bad_admin, bad_frames, bad_sig, gated, dm_rx;
};

extern struct self     self;
extern struct nbr      nbrs[MAX_NBRS];
extern struct k_mutex  state_lock;
extern char            msg_lines[MSG_LINES][17];
extern char            status_line[17];
extern struct stats    stats;
extern atomic_t        rx_alive;   /* uptime (s) the radio thread last proved it is alive */

/* main.c */
void zrc_wake(void);

/* sys.c: settings, identity, battery, watchdog, crash record, boot guard, console output */
void        sys_init(void);
int         sys_tick(int64_t now);
int         sys_set(const char *key, const char *val);
void        sys_healthy(void);
void        sys_safe_off(void);
void        sys_fail(uint32_t reason, uint32_t a, uint32_t b);
const uint8_t *sys_secret(void);
const uint8_t *sys_seed(void);
const char *rst_name(uint8_t rst);
void        emit(const char *fmt, ...);
void        ver_str(uint32_t ver, char out[16]);
void        id_to_nick(const uint8_t id[ID_LEN], char out[8]);
void        id_hex(const uint8_t id[ID_LEN], char out[17]);

/* mesh.c */
void mesh_init(void);
void mesh_hello(void);
void mesh_send_line(const char *line);
void mesh_send_msg(const char *text);
void mesh_send_ping(void);
void mesh_send_hi(void);
void mesh_join_all(void);
void mesh_presence(void);
void mesh_presence_soon(void);
bool mesh_presence_wanted(void);
int  mesh_tick(int64_t now);
void mesh_stat(void);
bool mesh_admin(const uint8_t *p, int len);
bool mesh_admin_local(char *cmd);
void mesh_apply_radio(void);
int  mesh_nbr_count(void);
int  mesh_hello_ms(void);    /* beacon interval, stretched in a crowd */
int  link_quality(const struct nbr *n);
void send_pkt(uint8_t type, uint8_t ttl, const void *payload, size_t plen);
bool chan_joined(const char *chan);
void push_line(const char *s);
void nick_for(const uint8_t id[ID_LEN], char out[11]);

/* ui.c */
void ui_init(void);
int  ui_tick(int64_t now);
void ui_dirty(bool wake_screen);

/* ota.c */
void     ota_init(void);
void     ota_hello_fill(struct hello *h);
void     ota_on_hello(const uint8_t id[ID_LEN], const struct hello *h);
void     ota_on_req(const uint8_t *p, int len);
void     ota_on_data(const uint8_t *p, int len);
void     ota_on_ctl(const uint8_t *p, int len);
int      ota_tick(int64_t now, bool have_nbr);
bool     ota_cmd(const char *line);
bool     ota_status(char *out, size_t len);
uint32_t ota_run_ver(void);

#endif
