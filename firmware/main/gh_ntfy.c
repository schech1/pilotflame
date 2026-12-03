#include "gh_ntfy.h"
#include <stdio.h>
#include <string.h>
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sodium.h"

static SemaphoreHandle_t s_mx;
static gh_ntfy_config_t s_cfg;
static gh_notify_state_t s_state;
static uint32_t s_generation;
static QueueHandle_t s_pushq;
typedef struct { char url[128]; } push_item_t;
static uint64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static bool publish(const gh_ntfy_config_t *cfg)
{
    const char *body = "The group server is back online.";
    esp_http_client_config_t hc = {
        .url = cfg->url,
        .method = HTTP_METHOD_POST,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 8000,
        .disable_auto_redirect = true, /* never forward the token elsewhere */
        .buffer_size = 512,
        .buffer_size_tx = 1024,
    };
    esp_http_client_handle_t c = esp_http_client_init(&hc);
    if (!c) return false;
    esp_http_client_set_header(c, "Content-Type", "text/plain; charset=utf-8");
    esp_http_client_set_header(c, "Title", "Server back online");
    esp_http_client_set_header(c, "Tags", "white_check_mark");
    char auth[GH_NTFY_TOKEN_LEN + 8];
    if (cfg->token[0]) {
        snprintf(auth, sizeof(auth), "Bearer %s", cfg->token);
        esp_http_client_set_header(c, "Authorization", auth);
    }
    esp_http_client_set_post_field(c, body, strlen(body));
    esp_err_t err = esp_http_client_perform(c);
    int status = esp_http_client_get_status_code(c);
    esp_http_client_cleanup(c);
    sodium_memzero(auth, sizeof(auth));
    /* Do not log endpoints, tokens or response bodies. */
    bool ok = err == ESP_OK && status >= 200 && status < 300;
    printf("GH:NTFY %s status=%d\n", ok ? "sent" : "retry", status);
    return ok;
}

/* The same fixed text for every message: no sender, no content, no counter.
 * No token either: member topics are unguessable "gh-" topics, which ntfy.sh
 * and the self-hosted server accept anonymously. */
static void publish_push(const char *url)
{
    const char *body = "New message";
    esp_http_client_config_t hc = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 8000,
        .disable_auto_redirect = true,
        .buffer_size = 512,
        .buffer_size_tx = 512,
    };
    esp_http_client_handle_t c = esp_http_client_init(&hc);
    if (!c) return;
    esp_http_client_set_header(c, "Content-Type", "text/plain; charset=utf-8");
    esp_http_client_set_header(c, "Title", "Pilotflame");
    esp_http_client_set_post_field(c, body, strlen(body));
    esp_err_t err = esp_http_client_perform(c);
    int status = esp_http_client_get_status_code(c);
    esp_http_client_cleanup(c);
    printf("GH:NTFY push %s status=%d\n", err == ESP_OK && status >= 200 && status < 300 ? "sent" : "failed", status);
}

void gh_ntfy_push(const char *url)
{
    if (!s_pushq || !url || strlen(url) >= sizeof(((push_item_t *)0)->url)) return;
    push_item_t it;
    strlcpy(it.url, url, sizeof(it.url));
    xQueueSend(s_pushq, &it, 0); /* full: this push is skipped */
    sodium_memzero(&it, sizeof(it));
}

static void worker(void *arg)
{
    gh_ntfy_config_t cfg;
    for (;;) {
        push_item_t it;
        if (!s_pushq) {
            vTaskDelay(pdMS_TO_TICKS(1000));
        } else if (xQueueReceive(s_pushq, &it, pdMS_TO_TICKS(1000)) == pdTRUE) {
            publish_push(it.url);
            sodium_memzero(&it, sizeof(it));
        }
        xSemaphoreTake(s_mx, portMAX_DELAY);
        bool due = s_cfg.enabled && gh_notify_due(&s_state, now_ms());
        uint32_t generation = s_generation;
        if (due) cfg = s_cfg;
        xSemaphoreGive(s_mx);
        if (!due) continue;
        bool success = publish(&cfg);
        sodium_memzero(&cfg, sizeof(cfg));
        xSemaphoreTake(s_mx, portMAX_DELAY);
        if (generation == s_generation) gh_notify_result(&s_state, success, now_ms());
        xSemaphoreGive(s_mx);
    }
}

void gh_ntfy_start(const gh_ntfy_config_t *cfg)
{
    if (s_mx) return;
    s_mx = xSemaphoreCreateMutex();
    if (!s_mx) return;
    s_pushq = xQueueCreate(4, sizeof(push_item_t));
    s_cfg = *cfg;
    gh_notify_init(&s_state, true, false, now_ms());
    if (xTaskCreate(worker, "gh_ntfy", 6144, NULL, 3, NULL) != pdPASS) {
        vSemaphoreDelete(s_mx);
        s_mx = NULL;
        sodium_memzero(&s_cfg, sizeof(s_cfg));
        printf("GH:NTFY worker_unavailable\n");
    }
}

void gh_ntfy_configure(const gh_ntfy_config_t *cfg)
{
    if (!s_mx) return;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    s_cfg = *cfg;
    s_generation++;
    /* Saving settings alone must not send a spurious return notification. */
    gh_notify_init(&s_state, false, s_state.online, now_ms());
    xSemaphoreGive(s_mx);
}

void gh_ntfy_online(bool online)
{
    if (!s_mx) return;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    if (online != s_state.online) s_generation++;
    gh_notify_update(&s_state, online, now_ms());
    xSemaphoreGive(s_mx);
}
