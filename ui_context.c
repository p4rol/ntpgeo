#include "ui_context.h"

void ui_context_init(struct ui_context *c) { c->page = 1; c->help_visible = c->monochrome = c->escape_help = 0; }
int ui_context_next_page(struct ui_context *c) { return c->page = c->page % 5 + 1; }
int ui_context_previous_page(struct ui_context *c) { return c->page = c->page > 1 ? c->page - 1 : 5; }
