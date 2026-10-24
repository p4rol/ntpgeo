#include "ui_context.h"

#include <string.h>

void ui_context_init(struct ui_context *c) { memset(c, 0, sizeof(*c)); c->page = 1; c->aliases_enabled = 1; }
int ui_context_next_page(struct ui_context *c) { return c->page = c->page % 5 + 1; }
int ui_context_previous_page(struct ui_context *c) { return c->page = c->page > 1 ? c->page - 1 : 5; }
