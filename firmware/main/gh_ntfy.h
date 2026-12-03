#pragma once
#include "gh_notify.h"

/* Start once, after unlock. HTTP runs in a separate worker, never the hub task. */
void gh_ntfy_start(const gh_ntfy_config_t *cfg);
void gh_ntfy_configure(const gh_ntfy_config_t *cfg);
void gh_ntfy_online(bool online);
/* Queue a content-free "new message" push to a member's topic URL. Never
 * blocks; drops the push if the worker is busy. Sent without any token. */
void gh_ntfy_push(const char *url);
