/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include "ui_render.h"

int
ui_page_dispatch(struct ui_render_context *ctx)
{
	if (ctx == NULL || ctx->frame == NULL || ctx->ui == NULL ||
	    ctx->view == NULL)
		return -1;
	if (ctx->frame->failed)
		return -1;
	if (ctx->ui->help_visible)
		live_help_page(ctx);
	else if (ctx->ui->page == UI_PAGE_COUNTRY)
		return ui_page_country_render(ctx);
	else if (ctx->ui->page == UI_PAGE_NETWORKS)
		return ui_page_networks_render(ctx);
	else if (ctx->ui->page == UI_PAGE_SOURCES)
		return ui_page_sources_render(ctx);
	else if (ctx->ui->page == UI_PAGE_PROTOCOL)
		return ui_page_protocol_render(ctx);
	else if (ctx->ui->page == UI_PAGE_HEALTH)
		return ui_page_health_render(ctx);
	else if (ctx->ui->page == UI_PAGE_KINDS)
		return ui_page_kinds_render(ctx);
	else
		return -1;
	return ctx->frame->failed ? -1 : 0;
}
