// core - Developed by acidvegas in C (https://github.com/acidvegas)
// wire.h

/* On-air formats. Everything here is plain C (no Zephyr) so it can be unit tested
 * and fuzzed on a PC. All multi-byte fields are little-endian (both ends are nRF52).
 */

#ifndef ZRC_WIRE_H
#define ZRC_WIRE_H

#include <stdint.h>

#define ZRC_PORT    6667
#define ZRC_PROTO   7      /* bump when frames change; other versions only share OTA */
#define LOCAL_TTL   4      /* #local: your area (floods take longer paths than the shortest one) */
#define WIDE_TTL    15     /* #wide (any other channel), DMs, admin: as far as the mesh reaches */
#define MAX_LINE    160    /* IRC line on air (6LoWPAN fragments anything over one frame) */
#define MAX_PAYLOAD 248    /* an IRC line plus its signature, or an encrypted DM */
#define SIG_LEN     64     /* Ed25519 signature: appended to T_PRES, sent in its own T_SIG frame for T_IRC */
#define DIST_NONE   0xff   /* hop distance unknown */
#define DM_NONCE    8      /* random nonce bytes on air (per sender/receiver pair: collisions need ~2^32 DMs) */
#define DM_KEY      0x01   /* dm_hdr.flags: the sender's key follows the header */
#define ID_LEN      8

enum {
	T_HELLO    = 1,
	T_PING     = 3,
	T_PONG     = 4,
	T_OTA_REQ  = 5,
	T_OTA_DATA = 6,
	T_IRC      = 7,
	T_ADMIN    = 8,
	T_STAT     = 9,
	T_OTA_CTL  = 10,  /* staged rollout: which node may try an image first, and when it is released */
	T_PRES     = 11,  /* presence: flooded now and then so nodes beyond the neighbours are known by name */
	T_DM       = 12,  /* encrypted direct message, relayed only by nodes closer to the destination */
	T_SIG      = 13,  /* signature of the T_IRC frame one sequence number earlier from the same origin */
	T_KEYREQ   = 14,  /* "whoever is this nick, announce yourself": someone wants to DM it but lacks its key */
};

/* Why a node last booted, carried in its HELLO */
enum { RST_POWER = 0, RST_PIN, RST_SOFT, RST_WDT, RST_CRASH, RST_LOCKUP, RST_BROWNOUT };

struct __attribute__((packed)) zrc_hdr {
	char     magic[2];      /* "ZR" */
	uint8_t  proto;         /* ZRC_PROTO */
	uint8_t  type;
	uint8_t  ttl;           /* hops left */
	uint8_t  hops;          /* hops taken */
	uint16_t seq;           /* per-origin sequence */
	uint8_t  origin[ID_LEN];
};

#define MAX_FRAME (sizeof(struct zrc_hdr) + MAX_PAYLOAD)

/* HELLO payload. Compatibility rule: the fields up to dl_pct, the "ZR" magic, the header
 * layout and the OTA frames (REQ, DATA, CTL) must never change, so nodes on any protocol version can update each other.
 */
struct __attribute__((packed)) hello {
	uint32_t run_ver;   /* running image version, 0 if not an MCUboot image */
	uint32_t img_ver;   /* version of the complete image it serves, 0 if none */
	uint32_t img_size;
	uint32_t img_crc;
	uint8_t  dl_pct;    /* OTA download progress, 0xff when idle */
	uint8_t  batt;      /* battery %, 0xfe on USB power, 0xff unknown */
	uint8_t  rst;       /* RST_* */
	uint8_t  flags;     /* HELLO_SAFE ... */
	char     nick[10];  /* not NUL-terminated when all 10 are used */
	int8_t   txp;       /* transmit power in use, dBm (older nodes send the HELLO without it) */
};

#define HELLO_SAFE 0x01     /* node is in safe mode after repeated failed boots */

/* Presence payload (T_PRES), followed by the joined channels ("#a,#b", no NUL) and the signature */
struct __attribute__((packed)) pres {
	uint32_t run_ver;
	uint8_t  batt;      /* same encoding as struct hello */
	uint8_t  rst;       /* RST_* */
	uint8_t  flags;     /* HELLO_SAFE ... */
	char     nick[10];  /* not NUL-terminated when all 10 are used */
	uint8_t  pub[32];   /* Ed25519 key: hashes to the origin id, verifies the signature */
};

/* Direct message (T_DM), followed by the sender's Ed25519 key if flags has DM_KEY, then the
 * encrypted packed line (line_pack) and its 16-byte MAC. The key goes along only until the
 * receiver should know it, so a short DM fits one radio packet.
 * Only nodes no farther from dst than the previous relay forward it (dist is rewritten at each hop). */
struct __attribute__((packed)) dm_hdr {
	uint8_t  dst[ID_LEN];
	uint8_t  dist;              /* sender's (or last relay's) hop distance to dst, DIST_NONE = flood */
	uint8_t  flags;             /* DM_KEY */
	uint8_t  nonce[DM_NONCE];   /* random; zero-padded to XChaCha20's 24 bytes */
};

#define DM_MAC 16

/* Admin payload: target (all 0xff = every node), counter, signature, then the command text */
struct __attribute__((packed)) admin_hdr {
	uint8_t  target[ID_LEN];
	uint32_t counter;
	uint8_t  sig[64];
};

/* Staged rollout control, flooded by the gateway while it offers an image */
struct __attribute__((packed)) ota_ctl {
	uint32_t ver;
	uint8_t  canary[ID_LEN];   /* the one node allowed to try ver before release (all zero = none) */
	uint8_t  released;         /* 1 = every node may take ver */
};

#endif
