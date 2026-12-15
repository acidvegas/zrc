// src - Developed by acidvegas in C (https://github.com/acidvegas)
// ui.c

/* OLED pages, the button and the screen timeout.
 *
 * Button: tap = next page, double tap = send a message, hold = ping everyone.
 * The screen turns off after SCREEN_MS without activity. A press while it is
 * off only wakes it; an incoming message or ping reply also wakes it.
 * It is redrawn only when something changed, never more than every DRAW_MIN_MS.
 */

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/display.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/sys/atomic.h>
#include <stdio.h>
#include <string.h>

#include "zrc.h"
#include "font8x8.h"

#define HAS_UI  DT_HAS_CHOSEN(zephyr_display)
#define HAS_BTN DT_NODE_EXISTS(DT_ALIAS(sw0))

#define SCREEN_MS     30000
#define LONG_PRESS_MS 600
#define DOUBLE_MS     350
#define DRAW_MIN_MS   100

enum { PAGE_HOME, PAGE_NBRS, PAGE_MSGS, PAGE_INFO, PAGES };

static atomic_t dirty_flag = ATOMIC_INIT(1);
static atomic_t wake_flag;

#if HAS_UI
static const struct device *const disp = DEVICE_DT_GET(DT_CHOSEN(zephyr_display));
static uint8_t fb[8][128];
static bool    disp_ok, screen_on;
static int     page;
static int64_t last_activity, last_draw;
#endif

#if HAS_BTN
static const struct gpio_dt_spec btn = GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios);
static struct gpio_callback btn_cb;
static bool    was_down, long_fired, swallow, double_tap, tap_pending;
static int64_t pressed_at, tap_at;
#endif


void ui_dirty(bool wake_screen)
{
	atomic_set(&dirty_flag, 1);
	if (wake_screen) {
		atomic_set(&wake_flag, 1);
	}
	zrc_wake();
}

#if HAS_UI
static void draw(int row, const char *s)
{
	for (int col = 0; col < 16; col++) {
		char c = *s ? *s++ : ' ';

		if (c < 32 || c > 126) {
			c = '?';
		}
		memcpy(&fb[row][col * 8], font8x8[c - 32], 8);
	}
}

static void batt_str(uint8_t b, char out[8])
{
	if (b == 0xff) {
		strcpy(out, "--");
	} else if (b == 0xfe) {
		strcpy(out, "usb");
	} else {
		snprintf(out, 8, "%u%%", b);
	}
}

static void screen_set(bool on)
{
	if (!disp_ok || on == screen_on) {
		return;
	}
	if (on) {
		display_blanking_off(disp);
		atomic_set(&dirty_flag, 1);
	} else {
		display_blanking_on(disp);
	}
	screen_on = on;
}

static void activity(int64_t now)
{
	last_activity = now;
	atomic_set(&dirty_flag, 1);
}

static void render(int64_t now)
{
	struct display_buffer_descriptor desc = { .buf_size = sizeof(fb), .width = 128, .height = 64, .pitch = 128 };
	char row[17], v[16], b[8], ota[17];
	int  r = 2;
	bool ota_busy = ota_status(ota, sizeof(ota)); /* before state_lock: ota_lock is always taken first */

	k_mutex_lock(&state_lock, K_FOREVER);

	/* Rows 0-1 are the yellow band on two-colour OLEDs: who we are and the page */
	ver_str(ota_run_ver(), v);
	snprintf(row, sizeof(row), "%-9.9s %.6s", self.nick, v);
	draw(0, row);

	switch (page) {
	case PAGE_HOME:
		batt_str(self.batt, b);
		snprintf(row, sizeof(row), "nbr:%d bat:%.4s", MIN(mesh_nbr_count(), 99), b);
		draw(1, row);
		draw(r++, "");
		draw(r++, ota_busy ? ota : status_line);
		for (int i = MSG_LINES - 4; i < MSG_LINES; i++) {
			draw(r++, msg_lines[i]);
		}
		break;

	case PAGE_NBRS:
		snprintf(row, sizeof(row), "neighbours %d", mesh_nbr_count());
		draw(1, row);
		for (int i = 0; i < MAX_NBRS && r < 8; i++) {
			if (nbrs[i].used) {
				ver_str(nbrs[i].run_ver, v);
				snprintf(row, sizeof(row), "%-5.5s %3d%% %.5s", nbrs[i].nick, link_quality(&nbrs[i]), v);
				draw(r++, row);
			}
		}
		break;

	case PAGE_MSGS:
		draw(1, "messages");
		for (int i = 1; i < MSG_LINES; i++) {
			draw(r++, msg_lines[i]);
		}
		break;

	case PAGE_INFO: {
		int64_t up = now / 1000;

		snprintf(row, sizeof(row), "id %02x%02x%02x%02x%02x%02x", self.id[0], self.id[1], self.id[2], self.id[3], self.id[4], self.id[5]);
		draw(1, row);
		snprintf(row, sizeof(row), "up %dd%02dh%02dm", (int)(up / 86400), (int)(up / 3600 % 24), (int)(up / 60 % 60));
		draw(r++, row);
		batt_str(self.batt, b);
		snprintf(row, sizeof(row), "bat %u.%02uv %.4s", self.batt_mv / 1000 % 10, self.batt_mv % 1000 / 10, b);
		draw(r++, row);
		if (self.rst == RST_CRASH) {
			snprintf(row, sizeof(row), "rst crash %u", crash_valid(&self.crash) ? self.crash.reason : 0);
		} else {
			snprintf(row, sizeof(row), "rst %s", rst_name(self.rst));
		}
		draw(r++, row);
		snprintf(row, sizeof(row), "ch%u tx%+ddBm", self.chan, self.txpwr);
		draw(r++, row);
		snprintf(row, sizeof(row), "rx%u rl%u k%u", stats.rx, stats.relayed, self.relay_k);
		draw(r++, row);
		snprintf(row, sizeof(row), "key %02x%02x%02x%02x..", self.pub[0], self.pub[1], self.pub[2], self.pub[3]);
		draw(r++, row);
		break;
	}
	}
	while (r < 8) {
		draw(r++, "");
	}
	k_mutex_unlock(&state_lock);

	display_write(disp, 0, 0, &desc, fb);
}
#endif

#if HAS_BTN
static void btn_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(cb);
	ARG_UNUSED(pins);
	zrc_wake();
}
#endif

void ui_init(void)
{
#if HAS_UI
	/* Some OLEDs come up slowly on the switched VCC rail: wait (up to 3 s) until it answers on I2C before initialising it */
	const struct device *bus = DEVICE_DT_GET(DT_BUS(DT_CHOSEN(zephyr_display)));
	uint8_t nop = 0x00;

	for (int i = 0; i < 30 && i2c_write(bus, &nop, 1, DT_REG_ADDR(DT_CHOSEN(zephyr_display))); i++) {
		k_msleep(100);
	}
	k_msleep(100);
	device_init(disp);
	disp_ok = device_is_ready(disp);
	if (disp_ok) {
		display_set_pixel_format(disp, PIXEL_FORMAT_MONO01);
		screen_set(true);
	}
	last_activity = k_uptime_get();
#endif

#if HAS_BTN
	gpio_pin_configure_dt(&btn, GPIO_INPUT);
	gpio_init_callback(&btn_cb, btn_isr, BIT(btn.pin));
	gpio_add_callback(btn.port, &btn_cb);
	gpio_pin_interrupt_configure_dt(&btn, GPIO_INT_EDGE_BOTH);
#endif
}

/* Called from the main loop. Returns ms until the UI needs to run again. */
int ui_tick(int64_t now)
{
	int next = 60000;

#if HAS_BTN
	bool down = gpio_pin_get_dt(&btn) > 0;

	if (tap_pending && !down && now - tap_at >= DOUBLE_MS) {
		tap_pending = false;
#if HAS_UI
		page = (page + 1) % PAGES;
		activity(now);
#endif
	}
	if (down && !was_down) {
		pressed_at = now;
		long_fired = false;
		double_tap = false;
#if HAS_UI
		swallow = disp_ok && !screen_on;
		if (swallow) {
			screen_set(true);
		}
		activity(now);
#endif
		if (!swallow && tap_pending && now - tap_at < DOUBLE_MS) {
			tap_pending = false;
			double_tap  = true;
		}
	} else if (down && !swallow && !double_tap && !long_fired && now - pressed_at >= LONG_PRESS_MS) {
		long_fired = true;
		mesh_send_ping();
	} else if (!down && was_down && !swallow && !long_fired && now - pressed_at > 30) {
		if (double_tap) {
			mesh_send_hi();
		} else {
			tap_pending = true;
			tap_at      = now;
		}
	}
	was_down = down;

	if (down) {
		next = 20;
	} else if (tap_pending) {
		next = (int)MAX(1, DOUBLE_MS - (now - tap_at));
	}
#endif

#if HAS_UI
	if (atomic_clear(&wake_flag)) {
		screen_set(true);
		activity(now);
	}
	if (screen_on && now - last_activity >= SCREEN_MS) {
		screen_set(false);
	}
	if (screen_on) {
		bool want = atomic_get(&dirty_flag) || (page == PAGE_INFO && now - last_draw >= 1000);

		if (want && now - last_draw >= DRAW_MIN_MS) {
			atomic_clear(&dirty_flag);
			render(now);
			last_draw = now;
		} else if (want) {
			next = (int)MIN(next, DRAW_MIN_MS - (now - last_draw));
		}
		next = (int)MIN(next, SCREEN_MS - (now - last_activity));
		if (page == PAGE_INFO) {
			next = MIN(next, 1000);
		}
	}
#else
	ARG_UNUSED(now);
#endif
	return MAX(next, 1);
}
