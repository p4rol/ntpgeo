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
	else if (ctx->ui->page == UI_PAGE_POPULATION)
		return ui_page_population_render(ctx);
	else if (ctx->ui->page == UI_PAGE_HEALTH)
		return ui_page_health_render(ctx);
	else if (ctx->ui->page == UI_PAGE_KINDS)
		return ui_page_kinds_render(ctx);
	else
		return -1;
	return ctx->frame->failed ? -1 : 0;
}
