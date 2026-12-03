#include "gh_notify.h"
#include <stddef.h>
#include <string.h>

bool gh_ntfy_config_valid(const gh_ntfy_config_t *c)
{
    if (!memchr(c->url, 0, sizeof(c->url)) || !memchr(c->token, 0, sizeof(c->token))) {
        return false;
    }
    /* Reject header injection and credentials/query strings in the endpoint.
     * A single, non-reserved topic segment works on hosted and private ntfy. */
    for (const char *p = c->token; *p; p++) {
        if ((unsigned char)*p < 33 || (unsigned char)*p > 126) return false;
    }
    if (!c->url[0]) return !c->enabled;
    if (strncmp(c->url, "https://", 8) != 0) return false;
    const char *path = strchr(c->url + 8, '/');
    if (!path || path == c->url + 8 || !path[1]) return false;
    for (const char *p = c->url + 8; p < path; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || strchr(".-:[]", *p))) return false;
    }
    for (const char *p = path + 1; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return false;
    }
    const char *reserved[] = {"app", "docs", "file", "static", "v1", "v2", "account", "settings"};
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcmp(path + 1, reserved[i]) == 0) return false;
    }
    return true;
}

void gh_notify_init(gh_notify_state_t *s, bool boot, bool online, uint64_t now)
{
    memset(s, 0, sizeof(*s));
    s->online = online;
    s->pending = s->boot_pending = boot;
    s->offline_since = now;
    s->next_attempt = now + 10000;
}

void gh_notify_update(gh_notify_state_t *s, bool online, uint64_t now)
{
    if (online == s->online) return;
    s->online = online;
    s->retries = 0;
    if (!online) {
        s->offline_since = now;
        s->boot_pending |= s->pending; /* retry an undelivered return after a brief flap */
        s->pending = false;
    } else {
        s->pending = s->boot_pending || now - s->offline_since >= 15000;
        s->next_attempt = now + 10000;
    }
}

bool gh_notify_due(const gh_notify_state_t *s, uint64_t now)
{
    return s->online && s->pending && now >= s->next_attempt && (!s->sent || now - s->last_sent >= 60000);
}

void gh_notify_result(gh_notify_state_t *s, bool success, uint64_t now)
{
    if (success) {
        s->pending = s->boot_pending = false;
        s->sent = true;
        s->last_sent = now;
        s->retries = 0;
    } else {
        unsigned delay = s->retries < 4 ? 30000U << s->retries : 300000U;
        if (s->retries < 4) s->retries++;
        s->next_attempt = now + delay;
    }
}
