#pragma once
#include <stdbool.h>
#include <stdint.h>

#define GH_NTFY_URL_LEN 256
#define GH_NTFY_TOKEN_LEN 160
#define GH_NTFY_CONFIG_LEN (1 + GH_NTFY_URL_LEN + GH_NTFY_TOKEN_LEN)

typedef struct {
    bool enabled;
    char url[GH_NTFY_URL_LEN]; /* https://host[:port]/topic */
    char token[GH_NTFY_TOKEN_LEN]; /* optional publish-only bearer token */
} gh_ntfy_config_t;

bool gh_ntfy_config_valid(const gh_ntfy_config_t *cfg);

/* Monotonic, RAM-only transition policy. Boot => one return notification;
 * later outages must last >=15 s, followed by 10 s stable availability.
 * At most one successful publish/minute; failures retry with bounded backoff. */
typedef struct {
    bool online, pending, boot_pending, sent;
    uint64_t offline_since, next_attempt, last_sent;
    unsigned retries;
} gh_notify_state_t;

void gh_notify_init(gh_notify_state_t *s, bool notify_on_start, bool online, uint64_t now);
void gh_notify_update(gh_notify_state_t *s, bool online, uint64_t now);
bool gh_notify_due(const gh_notify_state_t *s, uint64_t now);
void gh_notify_result(gh_notify_state_t *s, bool success, uint64_t now);
