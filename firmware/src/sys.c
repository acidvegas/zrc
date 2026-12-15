// src - Developed by acidvegas in C (https://github.com/acidvegas)
// sys.c

/* Node housekeeping: persistent settings, key-derived identity, battery level,
 * paced console output, and the fault handling:
 *
 *  - Watchdog: fed by the main loop only while the radio thread is also alive,
 *    so a hang in either one reboots the node within ~15 s.
 *  - Crash record: the fatal error handler writes reason, code address and thread
 *    into a RAM area outside the app (kept through the soft reset), then reboots.
 *    At boot it is moved to flash and reported in stats.
 *  - Boot guard: boots that do not reach a healthy state (60 s up, radio alive)
 *    are counted in flash. After BOOT_LIMIT in a row the node starts in safe mode:
 *    no relaying, no chat, only HELLO, OTA and admin, so a fixed image can still
 *    be pushed to it over the air. A new firmware version gets a fresh count.
 */

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/adc.h>
#include <zephyr/drivers/entropy.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/fatal.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>
#include <hal/nrf_power.h>
#include <zephyr/app_version.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zrc.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "names.h"

#define BATT_EVERY_MS 60000
#define WDT_MS        10000
#define RX_STALE_S    5      /* stop feeding the watchdog if the radio thread is silent this long */
#define BOOT_LIMIT    3      /* failed boots in a row before safe mode */
#define APP_VER       ((uint32_t)APP_VERSION_MAJOR << 24 | (uint32_t)APP_VERSION_MINOR << 16 | APP_PATCHLEVEL)

/* Crash record lives in the last 8 KB of RAM, which the app does not use (sram0 is shrunk in the
 * board overlays). MCUboot only uses the bottom of RAM and the UF2 bootloader's stack stays above it. */
#define CRASH_REC ((struct crash_rec *)0x2003e000)

#define HAS_BATT DT_PROP_OR(DT_PATH(zephyr_user), zrc_vddh_battery, 0)

struct self self = { .chan = 25, .txpwr = 8, .batt = 0xff, .chans = "#local,#wide", .relay_k = 3, .relay_wait = 300 };

static uint8_t  seed[32];   /* Ed25519 secret seed */
static uint8_t  secret_key[64];
static bool     have_seed;
static bool     loaded_old, loaded_new; /* settings found under the old "brc" / current "zrc" names */
static uint32_t boot_ver;
static int64_t  next_batt;
static bool     healthy;

static const struct device *const wdt = DEVICE_DT_GET(DT_NODELABEL(wdt0));
static int wdt_ch = -1;

#if HAS_BATT
#include <zephyr/dt-bindings/adc/nrf-saadc.h>
static const struct device *const adc = DEVICE_DT_GET(DT_NODELABEL(adc));
#endif

K_MUTEX_DEFINE(out_lock);


void id_to_nick(const uint8_t id[ID_LEN], char out[8])
{
	snprintf(out, 8, "n%02x%02x", id[6], id[7]);
}

void id_hex(const uint8_t id[ID_LEN], char out[17])
{
	for (int i = 0; i < ID_LEN; i++) {
		snprintf(out + i * 2, 3, "%02x", id[i]);
	}
}

void ver_str(uint32_t ver, char out[16])
{
	snprintf(out, 16, "%u.%u.%u", (unsigned)(ver >> 24), (unsigned)(ver >> 16 & 0xff), (unsigned)(ver & 0xffff));
}

const char *rst_name(uint8_t rst)
{
	static const char *const names_[] = { "power", "pin", "soft", "wdt", "crash", "lockup", "brownout" };

	return rst < ARRAY_SIZE(names_) ? names_[rst] : "?";
}

/* Print to the USB console in small slices. The CDC ACM driver drops bytes when
 * more than one 64-byte USB buffer is written per millisecond, and its flow
 * control mode can deadlock when the host stops reading, so pace it instead.
 */
void emit(const char *fmt, ...)
{
	char    buf[448];
	va_list ap;
	int     n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	n = MIN(n, (int)sizeof(buf) - 1);

	k_mutex_lock(&out_lock, K_FOREVER);
	for (int i = 0; i < n; i += 48) {
		printk("%.*s", MIN(48, n - i), buf + i);
		if (n - i > 48) {
			k_msleep(2);
		}
	}
	k_mutex_unlock(&out_lock);
}

/* Read one setting value of exactly (or at most, for strings) the expected size */
static void read_value(settings_read_cb read_cb, void *cb_arg, void *dst, size_t len, size_t want, bool string)
{
	if (string ? len >= want : len != want) {
		return;   /* wrong size: keep the default rather than load garbage */
	}
	ssize_t n = read_cb(cb_arg, dst, len);

	if (string) {
		((char *)dst)[n > 0 ? n : 0] = 0;
	}
}

static int settings_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	if (settings_name_steq(name, "key", NULL)) {
		if (len == sizeof(seed)) {
			have_seed = read_cb(cb_arg, seed, len) == (ssize_t)len;
		}
	} else if (settings_name_steq(name, "nick", NULL)) {
		read_value(read_cb, cb_arg, self.nick, len, sizeof(self.nick), true);
	} else if (settings_name_steq(name, "chans", NULL)) {
		read_value(read_cb, cb_arg, self.chans, len, sizeof(self.chans), true);
	} else if (settings_name_steq(name, "chan", NULL)) {
		read_value(read_cb, cb_arg, &self.chan, len, 1, false);
	} else if (settings_name_steq(name, "txpwr", NULL)) {
		read_value(read_cb, cb_arg, &self.txpwr, len, 1, false);
	} else if (settings_name_steq(name, "relayk", NULL)) {
		read_value(read_cb, cb_arg, &self.relay_k, len, 1, false);
	} else if (settings_name_steq(name, "relaywait", NULL)) {
		read_value(read_cb, cb_arg, &self.relay_wait, len, 2, false);
	} else if (settings_name_steq(name, "boots", NULL)) {
		read_value(read_cb, cb_arg, &self.boots, len, 1, false);
	} else if (settings_name_steq(name, "bootver", NULL)) {
		read_value(read_cb, cb_arg, &boot_ver, len, 4, false);
	} else if (settings_name_steq(name, "crash", NULL)) {
		read_value(read_cb, cb_arg, &self.crash, len, sizeof(self.crash), false);
	}
	return 0;
}

static int settings_set_old(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	loaded_old = true;
	return settings_set(name, len, read_cb, cb_arg);
}

static int settings_set_new(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	loaded_new = true;
	return settings_set(name, len, read_cb, cb_arg);
}
/* "brc" is the project's old name: read once and moved to "zrc" so identities survive the rename */
SETTINGS_STATIC_HANDLER_DEFINE(zrc_old, "brc", NULL, settings_set_old, NULL, NULL);
SETTINGS_STATIC_HANDLER_DEFINE(zrc, "zrc", NULL, settings_set_new, NULL, NULL);

/* The node id is the first 8 bytes of BLAKE2b(public key). It is also used as
 * the 802.15.4 extended address, which makes the IPv6 link-local address key-derived.
 */
/* Our Ed25519 keys, for signing frames and DM key agreement */
const uint8_t *sys_secret(void)
{
	return secret_key;
}

const uint8_t *sys_seed(void)
{
	return seed;
}

static void identity_init(void)
{
	uint8_t tmp[32];

	if (!have_seed) {
		const struct device *rng = DEVICE_DT_GET(DT_CHOSEN(zephyr_entropy));

		if (!device_is_ready(rng) || entropy_get_entropy(rng, seed, sizeof(seed))) {
			emit("{\"t\":\"error\",\"what\":\"entropy\"}\n");
			sys_reboot(SYS_REBOOT_COLD);   /* never run with a predictable key */
		}
		settings_save_one("zrc/key", seed, sizeof(seed));
	}
	memcpy(tmp, seed, sizeof(tmp));
	crypto_ed25519_key_pair(secret_key, self.pub, tmp);  /* RFC 8032 Ed25519 */
	id_from_pub(self.pub, self.id);
	if (!self.nick[0]) {
		strcpy(self.nick, names[self.id[7]]);
	}
}

static void reset_init(void)
{
	uint32_t cause = 0;

	hwinfo_get_reset_cause(&cause);
	hwinfo_clear_reset_cause();
	self.rst_raw = cause;

	if (crash_valid(CRASH_REC)) {
		/* We crashed just before this boot: keep the record in flash and report it */
		self.crash = *CRASH_REC;
		self.rst   = RST_CRASH;
		settings_save_one("zrc/crash", &self.crash, sizeof(self.crash));
	} else if (cause & RESET_WATCHDOG) {
		self.rst = RST_WDT;
	} else if (cause & RESET_CPU_LOCKUP) {
		self.rst = RST_LOCKUP;
	} else if (cause & RESET_BROWNOUT) {
		self.rst = RST_BROWNOUT;
	} else if (cause & RESET_SOFTWARE) {
		self.rst = RST_SOFT;
	} else if (cause & RESET_PIN) {
		self.rst = RST_PIN;
	} else {
		self.rst = RST_POWER;
	}
	memset(CRASH_REC, 0, sizeof(*CRASH_REC));
}

/* Count this boot; too many unhealthy boots in a row puts the node in safe mode */
static void boot_guard(void)
{
	if (boot_ver != APP_VER) {
		boot_ver   = APP_VER;
		self.boots = 0;   /* a new firmware gets a fresh start */
		settings_save_one("zrc/bootver", &boot_ver, sizeof(boot_ver));
	}
	if (self.boots < 255) {
		self.boots++;
	}
	settings_save_one("zrc/boots", &self.boots, 1);
	self.safe = self.boots > BOOT_LIMIT;
}

/* Called once the node has been up a while with a working radio: this boot counts as good */
void sys_healthy(void)
{
	if (healthy) {
		return;
	}
	healthy    = true;
	self.boots = 0;
	settings_save_one("zrc/boots", &self.boots, 1);
}

void sys_safe_off(void)
{
	self.safe  = false;
	self.boots = 0;
	settings_save_one("zrc/boots", &self.boots, 1);
}

/* Remember why we died (outside the app's RAM, so it survives the reboot), then reboot instead of halting. */
/* Reboot on a fault we detected ourselves, leaving a crash record so the reason shows in stat.
 * a and b are diagnostics stored where a crash keeps pc and lr. */
void sys_fail(uint32_t reason, uint32_t a, uint32_t b)
{
	struct crash_rec *c = CRASH_REC;

	memset(c, 0, sizeof(*c));
	c->reason   = reason;
	c->pc       = a;
	c->lr       = b;
	c->uptime_s = (uint32_t)(k_uptime_get() / 1000);
	strncpy(c->thread, "main", sizeof(c->thread) - 1);
	crash_seal(c);
	sys_reboot(SYS_REBOOT_COLD);
}

void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	struct crash_rec *c = CRASH_REC;
	const char *name = k_thread_name_get(k_current_get());

	memset(c, 0, sizeof(*c));
	c->reason   = reason;
	c->pc       = esf ? esf->basic.pc : 0;
	c->lr       = esf ? esf->basic.lr : 0;
	c->uptime_s = (uint32_t)(k_uptime_get() / 1000);
	strncpy(c->thread, name ? name : "?", sizeof(c->thread) - 1);
	crash_seal(c);
	sys_reboot(SYS_REBOOT_COLD);
}

#if HAS_BATT
/* Rough LiPo discharge curve, mV -> % */
static uint8_t batt_pct(uint16_t mv)
{
	static const uint16_t curve[][2] = {
		{ 4200, 100 }, { 4100, 90 }, { 4000, 80 }, { 3900, 65 }, { 3800, 50 },
		{ 3700, 35 }, { 3600, 20 }, { 3500, 10 }, { 3400, 5 }, { 3300, 0 },
	};

	if (mv >= curve[0][0]) {
		return 100;
	}
	for (size_t i = 1; i < ARRAY_SIZE(curve); i++) {
		if (mv >= curve[i][0]) {
			return curve[i][1] + (mv - curve[i][0]) * (curve[i - 1][1] - curve[i][1]) / (curve[i - 1][0] - curve[i][0]);
		}
	}
	return 0;
}

/* The battery feeds VDDH on these boards; the SAADC can measure VDDH/5 directly. */
static void batt_read(void)
{
	int16_t raw = 0;
	struct adc_sequence seq = { .channels = BIT(0), .buffer = &raw, .buffer_size = sizeof(raw), .resolution = 12 };

	if (adc_read(adc, &seq)) {
		return;   /* keep the last reading */
	}
	self.batt_mv = (uint32_t)MAX(raw, 0) * 1200 * 5 / 4096;
	self.batt    = nrf_power_usbregstatus_vbusdet_get(NRF_POWER) ? 0xfe : batt_pct(self.batt_mv);
}
#endif

void sys_init(void)
{
	if (settings_subsys_init()) {
		emit("{\"t\":\"error\",\"what\":\"settings\"}\n");   /* run on defaults with a fresh key; better than not running */
	} else {
		settings_load_subtree("brc");
		settings_load_subtree("zrc");
		if (loaded_old && !loaded_new) {
			settings_save_one("zrc/key", seed, sizeof(seed));
			settings_save_one("zrc/chan", &self.chan, 1);
			settings_save_one("zrc/txpwr", &self.txpwr, 1);
		}
		if (loaded_old) {
			settings_delete("brc/key");
			settings_delete("brc/chan");
			settings_delete("brc/txpwr");
			settings_delete("brc/nick");
		}
	}
	reset_init();
	boot_guard();
	identity_init();

#if HAS_BATT
	struct adc_channel_cfg ch = {
		.gain             = ADC_GAIN_1_2,
		.reference        = ADC_REF_INTERNAL,
		.acquisition_time = ADC_ACQ_TIME(ADC_ACQ_TIME_MICROSECONDS, 40),
		.channel_id       = 0,
		.input_positive   = NRF_SAADC_VDDHDIV5,
	};

	if (device_is_ready(adc) && !adc_channel_setup(adc, &ch)) {
		batt_read();
	}
#endif

	struct wdt_timeout_cfg cfg = { .window = { .max = WDT_MS }, .flags = WDT_FLAG_RESET_SOC };

	if (device_is_ready(wdt)) {
		wdt_ch = wdt_install_timeout(wdt, &cfg);
		if (wdt_ch >= 0) {
			wdt_setup(wdt, WDT_OPT_PAUSE_HALTED_BY_DBG);
		}
	}
	next_batt = k_uptime_get() + BATT_EVERY_MS;
}

/* Called from the main loop: feeds the watchdog (only while the radio thread is alive) and samples the battery.
 * Returns ms until it needs to run again. */
int sys_tick(int64_t now)
{
	if (wdt_ch >= 0 && now / 1000 - (int64_t)atomic_get(&rx_alive) <= RX_STALE_S) {
		wdt_feed(wdt, wdt_ch);
	}
	if (now >= next_batt) {
#if HAS_BATT
		batt_read();
#endif
		next_batt = now + BATT_EVERY_MS;
	}
	return (int)MIN(next_batt - now, 1000);
}

static bool valid_nick(const char *val)
{
	size_t n = strlen(val);

	if (!n || n >= sizeof(self.nick)) {
		return false;
	}
	for (size_t i = 0; i < n; i++) {
		if (!isalnum((unsigned char)val[i]) && val[i] != '-' && val[i] != '_') {
			return false;
		}
	}
	return true;
}

/* Console/admin "set <key> <value>": validated, saved to flash and applied right away. 0 ok, -EINVAL bad value, -ENOENT unknown key. */
int sys_set(const char *key, const char *val)
{
	if (!strcmp(key, "nick")) {
		if (!valid_nick(val)) {
			return -EINVAL;
		}
		k_mutex_lock(&state_lock, K_FOREVER);
		strcpy(self.nick, val);
		k_mutex_unlock(&state_lock);
		return settings_save_one("zrc/nick", self.nick, strlen(self.nick));
	}
	if (!strcmp(key, "chan")) {
		int c = atoi(val);

		if (c < 11 || c > 26) {
			return -EINVAL;
		}
		self.chan = c;
		mesh_apply_radio();
		return settings_save_one("zrc/chan", &self.chan, 1);
	}
	if (!strcmp(key, "txpwr")) {
		int p = atoi(val);

		if (p < -40 || p > 8) {
			return -EINVAL;
		}
		self.txpwr = p;
		mesh_apply_radio();
		return settings_save_one("zrc/txpwr", &self.txpwr, 1);
	}
	if (!strcmp(key, "relayk")) {
		int k = atoi(val);

		if (k < 0 || k > 16) {
			return -EINVAL;
		}
		self.relay_k = k;
		return settings_save_one("zrc/relayk", &self.relay_k, 1);
	}
	if (!strcmp(key, "relaywait")) {
		int w = atoi(val);

		if (w < 1 || w > 2000) {
			return -EINVAL;
		}
		self.relay_wait = w;
		return settings_save_one("zrc/relaywait", &self.relay_wait, 2);
	}
	if (!strcmp(key, "chans")) {
		/* comma-separated #channel names, each starting with # */
		size_t n = strlen(val);

		if (!n || n >= sizeof(self.chans) || val[0] != '#' || strstr(val, ",,") || val[n - 1] == ',') {
			return -EINVAL;
		}
		for (const char *c = strchr(val, ','); c; c = strchr(c + 1, ',')) {
			if (c[1] != '#') {
				return -EINVAL;
			}
		}
		k_mutex_lock(&state_lock, K_FOREVER);
		strcpy(self.chans, val);
		k_mutex_unlock(&state_lock);
		return settings_save_one("zrc/chans", self.chans, n);
	}
	return -ENOENT;
}
