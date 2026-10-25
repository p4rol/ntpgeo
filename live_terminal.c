#include "live_terminal.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

void
live_terminal_attach(struct live_terminal *t, struct ui_context *ui,
    struct diagnostic_sink *diagnostics, void (*on_stop)(void), int plain)
{
	t->ui = ui;
	t->diagnostics = diagnostics;
	t->on_stop = on_stop;
	t->plain = plain;
}

static long
terminal_write(void *context, const char *data, size_t length)
{
	(void)context;
	return (long)write(STDOUT_FILENO, data, length);
}

int
live_terminal_output_pollfd(struct live_terminal *t, struct pollfd *descriptor)
{
	if (t->output_disabled || !ui_output_pending(&t->output)) return 0;
	descriptor->fd = STDOUT_FILENO;
	descriptor->events = POLLOUT;
	descriptor->revents = 0;
	return 1;
}

int
live_terminal_output_dispatch(struct live_terminal *t, short events)
{
	int result = 0;
	if (t->output_disabled) return -1;
	if (events & (POLLERR | POLLHUP | POLLNVAL)) {
		t->output.write_failures++;
		result = -1;
	} else if (events & POLLOUT)
		result = ui_output_drain(&t->output, terminal_write, NULL);
	t->output_drops = t->output.replaced_frames + t->output.write_failures;
	if (result == -1) {
		t->output_disabled = 1;
		ui_output_destroy(&t->output);
		diagnostic_emit(t->diagnostics,
		    "ntpgeo: live output disconnected or failed; disabling display");
	}
	return result;
}

int
live_terminal_write_frame(struct live_terminal *t, const struct live_frame *frame)
{
	if (t->output_disabled || frame->failed)
		return -1;
	if (ui_output_submit(&t->output, frame->data, frame->length) == -1)
		return -1;
	int result = live_terminal_output_dispatch(t, POLLOUT);
	return result == -1 ? -1 : 0;
}

void
live_terminal_update_size(struct live_terminal *t)
{
	struct winsize ws;
	if (!t->stdout_tty) {
		t->width = 80;
		t->height = 24;
	} else if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 &&
	    ws.ws_col >= 20 && ws.ws_row >= 6) {
		t->width = ws.ws_col;
		t->height = ws.ws_row;
	}
	t->size_initialized = 1;
	t->resize_requested = 0;
}

void
live_terminal_restore(struct live_terminal *t)
{
	if (t->tty_saved) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &t->tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, t->tty_flags_original);
		(void)fcntl(STDOUT_FILENO, F_SETFL, t->stdout_flags_original);
		t->tty_saved = 0;
	}
	t->tty_enabled = 0;
	memset(&t->key_decoder, 0, sizeof(t->key_decoder));
	t->key_fragment_ns = 0;
	t->ui->escape_help = 0;
}

int
live_terminal_setup(struct live_terminal *t)
{
	struct termios raw;
	int flags;

	if (!t->stdin_tty || !t->stdout_tty ||
	    !ui_presentation_terminal(t->stdout_tty, t->plain, getenv("TERM")))
		return 0;
	if (t->tty_saved)
		return 0;
	if (tcgetattr(STDIN_FILENO, &t->tty_original) == -1)
		return -1;
	flags = fcntl(STDIN_FILENO, F_GETFL);
	if (flags == -1)
		return -1;
	t->stdout_flags_original = fcntl(STDOUT_FILENO, F_GETFL);
	if (t->stdout_flags_original == -1)
		return -1;
	raw = t->tty_original;
	cfmakeraw(&raw);
	raw.c_oflag = t->tty_original.c_oflag;
	if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1)
		return -1;
	if (fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) == -1) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &t->tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, flags);
		return -1;
	}
	if (fcntl(STDOUT_FILENO, F_SETFL, t->stdout_flags_original | O_NONBLOCK) == -1) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &t->tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, flags);
		return -1;
	}
	t->tty_flags_original = flags;
	t->tty_saved = 1;
	t->tty_enabled = 1;
	return 0;
}

void
live_terminal_key(struct live_terminal *t, unsigned char c)
{
	int action = ui_context_key(t->ui, c);
	if (action & UI_ACTION_REDRAW) t->redraw_requested = 1;
	if (action & UI_ACTION_STOP) { if (t->on_stop != NULL) t->on_stop(); }
}

static void
networks_scroll(struct live_terminal *t, int direction)
{
	size_t step, max;
	if (t->ui->page != 2 || t->ui->asn_view != 0 || t->ui->asn_detail_visible || t->ui->sort_cache_count == 0)
		return;
	step = direction == 2 || direction == -2 ?
	    (size_t)(t->height > 6 ? t->height - 6 : 1) : 1;
	max = (size_t)t->ui->sort_cache_count - 1;
	if (direction < 0) t->ui->asn_row_offset = t->ui->asn_row_offset > step ? t->ui->asn_row_offset - step : 0;
	else if (t->ui->asn_row_offset < max) t->ui->asn_row_offset = t->ui->asn_row_offset + step < max ? t->ui->asn_row_offset + step : max;
	t->redraw_requested = 1;
}

static void
traffic_scroll(struct live_terminal *t, int direction)
{
	size_t step, max;
	if (t->ui->page != 1 || t->ui->traffic_rates_view || t->ui->country_view != 0 || t->ui->traffic_detail_view != 0 || t->ui->traffic_row_count == 0)
		return;
	step = direction == 2 || direction == -2 ?
	    (size_t)(t->height > 6 ? t->height - 6 : 1) : 1;
	max = t->ui->traffic_row_count - 1;
	if (direction < 0) t->ui->traffic_row_offset = t->ui->traffic_row_offset > step ? t->ui->traffic_row_offset - step : 0;
	else if (t->ui->traffic_row_offset < max)
		t->ui->traffic_row_offset = t->ui->traffic_row_offset + step < max ? t->ui->traffic_row_offset + step : max;
	t->redraw_requested = 1;
}

void
live_terminal_keyboard_poll(struct live_terminal *t, uint64_t now_ns)
{
	unsigned char buf[256];
	ssize_t n;
	size_t remaining = 4096;
	uint64_t now;

	if (!t->tty_enabled)
		return;
	now = now_ns;
	if (t->key_decoder.state != 0 && now >= t->key_fragment_ns &&
	    now - t->key_fragment_ns >= 100000000ULL) {
		memset(&t->key_decoder, 0, sizeof(t->key_decoder));
		t->ui->escape_help = 0;
	}
	/* Process every byte read. A bounded poll leaves excess input in the fd,
	 * rather than starving capture or silently discarding a long key burst. */
	while (remaining != 0) {
		n = read(STDIN_FILENO, buf, remaining < sizeof(buf) ? remaining : sizeof(buf));
		if (n <= 0)
			break;
		remaining -= (size_t)n;
		for (ssize_t i = 0; i < n; i++) {
			if (buf[i] == 0x1b) {
				t->ui->escape_help = t->ui->help_visible;
				ui_context_escape_begin(t->ui);
			}
			if (t->key_decoder.state != 0 || buf[i] == 0x1b)
				t->key_fragment_ns = now;
			int key = ui_presentation_key(&t->key_decoder, buf[i]);
			if (key >= UI_KEY_NEXT && key != UI_KEY_ESCAPE &&
			    (ui_context_escape_sequence(t->ui) || t->ui->search_editing)) {
				/* An arrow sequence, not a lone Esc: keep typing the search. */
				t->ui->escape_help = 0;
				t->redraw_requested = 1;
			} else if (key >= UI_KEY_UP && (t->ui->help_visible || t->ui->escape_help)) {
				/* The arrow sequence began with Esc, which closed help; reopen it. */
				t->ui->help_visible = 1;
				t->ui->escape_help = 0;
				ui_context_scroll_help(t->ui, key == UI_KEY_UP ? -1 : key == UI_KEY_DOWN ? 1 :
				    key == UI_KEY_PAGE_UP ? -2 : 2, (size_t)(t->height > 6 ? t->height - 6 : 1));
				t->redraw_requested = 1;
			} else if (key == UI_KEY_UP) { traffic_scroll(t, -1); networks_scroll(t, -1); }
			else if (key == UI_KEY_DOWN) { traffic_scroll(t, 1); networks_scroll(t, 1); }
			else if (key == UI_KEY_PAGE_UP) { traffic_scroll(t, -2); networks_scroll(t, -2); }
			else if (key == UI_KEY_PAGE_DOWN) { traffic_scroll(t, 2); networks_scroll(t, 2); }
			else if (key == UI_KEY_NEXT || key == UI_KEY_PREVIOUS) {
				if (t->ui->escape_help)
					t->ui->help_visible = 1;
				t->ui->escape_help = 0;
				t->ui->page = key == UI_KEY_NEXT ? t->ui->page % 5 + 1 :
				    t->ui->page > 1 ? t->ui->page - 1 : 5;
				t->ui->help_scroll = 0;
				t->redraw_requested = 1;
			} else if (key == UI_KEY_ESCAPE)
				live_terminal_key(t, 0x1b);
			else if (key >= 0 && key < 256) {
				t->ui->escape_help = 0;
				live_terminal_key(t, (unsigned char)key);
			} else if (t->key_decoder.state == 0)
				t->ui->escape_help = 0;
		}
	}
}
