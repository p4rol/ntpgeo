#ifndef NTPGEO_UI_CONTEXT_H
#define NTPGEO_UI_CONTEXT_H

struct ui_context {
	int page, help_visible, monochrome, escape_help;
};

void ui_context_init(struct ui_context *);
int ui_context_next_page(struct ui_context *);
int ui_context_previous_page(struct ui_context *);

#endif
