#include "gh_transport.h"

#include <stdlib.h>
#include <string.h>
#include "esp_http_server.h"
#include "gh_hub.h"
#include "mdns.h"
#include "lwip/sockets.h"

static httpd_handle_t s_srv;
static gh_tr_cb_t s_cb;

static void on_close(httpd_handle_t hd, int fd)
{
    if (s_cb) {
        s_cb(GH_TR_LOCAL, (uint32_t)fd, GH_TEV_CLOSE, NULL, 0);
    }
    close(fd);
}

static esp_err_t ws_handler(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    if (req->method == HTTP_GET) {
        s_cb(GH_TR_LOCAL, (uint32_t)fd, GH_TEV_OPEN, NULL, 0);
        return ESP_OK; /* websocket handshake done */
    }
    httpd_ws_frame_t f = {0};
    if (httpd_ws_recv_frame(req, &f, 0) != ESP_OK) {
        return ESP_FAIL;
    }
    if (f.type != HTTPD_WS_TYPE_BINARY || f.len == 0 || f.len > GH_MAX_FRAME_IN) {
        return ESP_FAIL; /* closes the connection */
    }
    uint8_t *buf = malloc(f.len);
    if (!buf) {
        return ESP_FAIL;
    }
    f.payload = buf;
    esp_err_t e = httpd_ws_recv_frame(req, &f, f.len);
    if (e == ESP_OK) {
        s_cb(GH_TR_LOCAL, (uint32_t)fd, GH_TEV_FRAME, buf, f.len);
    }
    free(buf);
    return e;
}

static esp_err_t not_found(httpd_req_t *req, httpd_err_code_t err)
{
    /* no admin UI over HTTP, nothing to see here */
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, NULL);
    return ESP_FAIL;
}

esp_err_t gh_local_start(uint16_t port, gh_tr_cb_t cb, const char *mdns_host)
{
    if (s_srv) {
        return ESP_OK;
    }
    s_cb = cb;
    httpd_config_t c = HTTPD_DEFAULT_CONFIG();
    c.server_port = port;
    c.ctrl_port = port + 1;
    c.max_open_sockets = 8;
    c.lru_purge_enable = true;
    c.recv_wait_timeout = 5;
    c.send_wait_timeout = 5;
    c.close_fn = on_close;
    c.stack_size = 6144;
    esp_err_t e = httpd_start(&s_srv, &c);
    if (e != ESP_OK) {
        return e;
    }
    httpd_uri_t ws = {
        .uri = "/v1/ws",
        .method = HTTP_GET,
        .handler = ws_handler,
        .is_websocket = true,
        .handle_ws_control_frames = false,
    };
    httpd_register_uri_handler(s_srv, &ws);
    httpd_register_err_handler(s_srv, HTTPD_404_NOT_FOUND, not_found);
    if (mdns_host && mdns_init() == ESP_OK) {
        mdns_hostname_set(mdns_host);
        mdns_service_add(NULL, "_pilotflame", "_tcp", port, NULL, 0);
    }
    return ESP_OK;
}

void gh_local_stop(void)
{
    if (s_srv) {
        httpd_stop(s_srv);
        s_srv = NULL;
        mdns_free();
    }
}

int gh_local_send(uint32_t conn, const uint8_t *d, size_t len)
{
    if (!s_srv) {
        return -1;
    }
    httpd_ws_frame_t f = {
        .final = true,
        .type = HTTPD_WS_TYPE_BINARY,
        .payload = (uint8_t *)d,
        .len = len,
    };
    return httpd_ws_send_frame_async(s_srv, (int)conn, &f) == ESP_OK ? 0 : -1;
}

void gh_local_close(uint32_t conn)
{
    if (s_srv) {
        httpd_sess_trigger_close(s_srv, (int)conn);
    }
}
