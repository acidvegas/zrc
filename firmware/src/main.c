// src - Developed by acidvegas in C (https://github.com/acidvegas)
// main.c

/* ZRC - Zero Relay Chat: IRC over a self-healing 802.15.4 mesh, no internet
 *
 * Every node is a client and a relay (mesh.c). The main loop is event driven:
 * it sleeps until the next deadline (HELLO, UI, OTA, watchdog) or until it is
 * woken by the button, an incoming frame or a console command.
 *
 * Events are printed to the USB serial console as one JSON object per line.
 * Console commands:
 *   msg <text>          say something on our main channel
 *   irc <line>          send a raw IRC line (":nick " is added if there is no prefix)
 *   ping                ping everyone
 *   info                this node's identity, version, battery, radio settings
 *   stat                flood this node's counters (same as the admin "stat")
 *   set nick|chans|chan|txpwr|relayk <value>   saved to flash and applied right away (txpwr is the
 *                       maximum: in a crowd the node turns itself down)
 *   admin <hex>         flood a signed admin frame prepared by the host
 *   do <cmd>            run an admin command on this node (stat, relayk, drop, txpwr...)
 *   do scan             measure how busy every radio channel is (admin "scan" does it on every node)
 *   do chan <11-26>     move to that channel in 15 s (admin "chan" moves the whole mesh); a node
 *                       that hears nobody for a minute hunts its channel, 26 and 25 until it does
 *   reboot              restart
 *   dfu                 reboot into the UF2 bootloader (USB drive)
 *   bench               time signing, signature checks and DM key agreement on this chip
 *   ota_begin / ota_data <hex> / ota_end   gateway only: load the node image
 *   ota_canary <id> / ota_release / ota_state   gateway only: staged rollout of that image
 *   ota_gap <ms> / ota_log 0|1                  gateway only: serving speed, log download requests
 */

#include <zephyr/kernel.h>
#include <zephyr/console/console.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/reboot.h>
#include <hal/nrf_power.h>
#include <stdio.h>
#include <string.h>

#include "zrc.h"

#define PRES_EVERY_MS    (5 * 60 * 1000)   /* presence: the user list drops a node after 15 min of silence */
#define PRES_GAP_MS      10000             /* an early presence (join, nick change) at most this often */
#define HEALTHY_AFTER_MS 60000

K_SEM_DEFINE(wake_sem, 0, 1);


void zrc_wake(void)
{
	k_sem_give(&wake_sem);
}

static void print_info(void)
{
	char v[16], pub[65];

	ver_str(ota_run_ver(), v);
	for (int i = 0; i < 32; i++) {
		snprintf(pub + i * 2, 3, "%02x", self.pub[i]);
	}
	emit("{\"t\":\"info\",\"nick\":\"%s\",\"id\":\"%02x%02x%02x%02x%02x%02x%02x%02x\",\"pub\":\"%s\",\"ver\":\"%s\",\"rst\":\"%s\",\"crash\":%u,"
	     "\"batt_mv\":%u,\"batt\":%d,\"chan\":%u,\"txpwr\":%d,\"up\":%lld,\"rx\":%u,\"tx\":%u,\"chans\":\"%s\",\"relayk\":%u}\n",
	     self.nick, self.id[0], self.id[1], self.id[2], self.id[3], self.id[4], self.id[5], self.id[6], self.id[7], pub, v,
	     rst_name(self.rst), crash_valid(&self.crash) ? self.crash.reason : 0, self.batt_mv, self.batt == 0xff ? -1 : self.batt == 0xfe ? 101 : self.batt, self.chan,
	     self.txpwr, k_uptime_get() / 1000, stats.rx, stats.tx, self.chans, self.relay_k);
}

/* Read one command line. Unlike console_getline() this does not echo: echoing long
 * upload/admin lines back over USB overran the console and garbled our own output.
 */
static char *read_line(void)
{
	static char buf[CONFIG_CONSOLE_INPUT_MAX_LINE_LEN];
	size_t n = 0;

	while (1) {
		int c = console_getchar();

		if (c == '\r' || c == '\n') {
			if (n) {
				buf[n] = 0;
				return buf;
			}
		} else if (c >= 0 && n < sizeof(buf) - 1) {
			buf[n++] = c;
		}
	}
}

/* How long the crypto every received line (signature check) and DM (key agreement) costs on this chip */
static void bench(void)
{
	static uint8_t p[MAX_LINE];
	uint8_t        sig[SIG_LEN], key[32];
	struct zrc_hdr h;
	int64_t        t0, t1, t2, t3;
	int            bad;

	frame_fill(&h, T_IRC, WIDE_TTL, 1, self.id);
	t0  = k_uptime_get();
	frame_sign(sys_secret(), &h, p, sizeof(p), sig);
	t1  = k_uptime_get();
	bad = frame_verify(self.pub, &h, p, sizeof(p), sig);
	t2  = k_uptime_get();
	dm_key(sys_seed(), self.pub, key);
	t3  = k_uptime_get();
	emit("{\"t\":\"bench\",\"sign_ms\":%d,\"verify_ms\":%d,\"verify_ok\":%s,\"dh_ms\":%d}\n", (int)(t1 - t0), (int)(t2 - t1),
	     bad ? "false" : "true", (int)(t3 - t2));
}

static void cmd_thread(void)
{
	console_init();
	while (1) {
		char *line = read_line();

		if (!strncmp(line, "msg ", 4)) {
			mesh_send_msg(line + 4);
		} else if (!strncmp(line, "irc ", 4)) {
			mesh_send_line(line + 4);
		} else if (!strncmp(line, "admin ", 6)) {
			static uint8_t frame[sizeof(struct zrc_hdr) + MAX_LINE + 80];
			size_t n = hex2bin(line + 6, strlen(line + 6), frame, sizeof(frame));

			emit("{\"t\":\"admin_sent\",\"ok\":%s}\n", n && mesh_admin(frame, n) ? "true" : "false");
		} else if (!strncmp(line, "do ", 3)) {
			emit("{\"t\":\"admin\",\"cmd\":\"%s\",\"ok\":%s}\n", line + 3, mesh_admin_local(line + 3) ? "true" : "false");
		} else if (!strcmp(line, "stat")) {
			mesh_stat();
		} else if (!strcmp(line, "ping")) {
			mesh_send_ping();
		} else if (!strcmp(line, "bench")) {
			bench();
		} else if (!strcmp(line, "info")) {
			print_info();
		} else if (!strncmp(line, "set ", 4)) {
			char *key = line + 4, *val = strchr(key, ' ');
			int   err = -EINVAL;

			if (val) {
				*val++ = 0;
				err    = sys_set(key, val);
			}
			emit("{\"t\":\"set\",\"key\":\"%s\",\"ok\":%s}\n", key, err ? "false" : "true");
			ui_dirty(false);
		} else if (!strcmp(line, "reboot")) {
			sys_reboot(SYS_REBOOT_COLD);
		} else if (!strcmp(line, "dfu")) {
			/* 0x57 tells the Adafruit UF2 bootloader to stay in UF2 drive mode */
			nrf_power_gpregret_set(NRF_POWER, 0, 0x57);
			sys_reboot(SYS_REBOOT_WARM);
		} else {
			ota_cmd(line);
		}
		zrc_wake();
	}
}
K_THREAD_DEFINE(cmd_tid, 4096, cmd_thread, NULL, NULL, NULL, 7, 0, SYS_FOREVER_MS);

int main(void)
{
	int64_t next_hello = 0, join_at = 5000, pres_at = 2000 + sys_rand32_get() % 3000, pres_last = -PRES_GAP_MS;

	sys_init();
	mesh_init();
	ota_init();
	ui_init();
	emit("{\"t\":\"boot\",\"self\":\"%s\",\"rst\":\"%s\"}\n", self.nick, rst_name(self.rst));
	k_thread_name_set(cmd_tid, "zrc_cmd");
	k_thread_start(cmd_tid);

	while (1) {
		int64_t now = k_uptime_get();
		int     wait;

		if (now >= next_hello) {
			mesh_hello();
			next_hello = now + mesh_hello_ms() + sys_rand32_get() % 500;
		}
		if (now >= join_at) {
			/* Join our channels once after booting; from then on the presence frames carry them */
			mesh_join_all();
			join_at = INT64_MAX;
		}
		if (now >= pres_at || (now - pres_last >= PRES_GAP_MS && mesh_presence_wanted())) {
			mesh_presence();
			pres_last = now;
			pres_at   = now + PRES_EVERY_MS + sys_rand32_get() % 60000;
		}
		wait = (int)MIN(next_hello - now, join_at - now);
		wait = (int)MIN(wait, pres_at - now);
		wait = MIN(wait, mesh_tick(now));
		if (now >= HEALTHY_AFTER_MS && now / 1000 - (int64_t)atomic_get(&rx_alive) <= 5) {
			sys_healthy();   /* this boot counts as good for the boot-loop guard */
		}
		wait = MIN(wait, sys_tick(now));
		wait = MIN(wait, ui_tick(now));
		wait = MIN(wait, ota_tick(now, mesh_nbr_count() > 0));
		k_sem_take(&wake_sem, K_MSEC(MAX(wait, 1)));
	}
	return 0;
}
