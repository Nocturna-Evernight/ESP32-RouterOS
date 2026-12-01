#include "ota_web_server.h"
#include "router_config.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_timer.h"
#include "esp_system.h"

static const char *TAG = "ota_httpd";

static httpd_handle_t s_server = NULL;
static uint16_t s_port = 0;
static int64_t s_deadline_us = 0;
static uint32_t s_bytes_rx = 0;
static esp_timer_handle_t s_timeout_timer = NULL;

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool decode_base64_str(const char *src, unsigned char *dst, size_t dst_max, size_t *out_len)
{
    size_t slen = strlen(src);
    size_t i = 0, o = 0;
    while (i + 3 < slen) {
        int v0 = b64_val((unsigned char)src[i++]);
        int v1 = b64_val((unsigned char)src[i++]);
        int v2 = (src[i] == '=') ? -2 : b64_val((unsigned char)src[i]);
        i++;
        int v3 = (src[i] == '=') ? -2 : b64_val((unsigned char)src[i]);
        i++;
        if (v0 < 0 || v1 < 0 || v2 == -1 || v3 == -1) return false;

        if (o >= dst_max) return false;
        dst[o++] = (unsigned char)((v0 << 2) | (v1 >> 4));
        if (v2 >= 0) {
            if (o >= dst_max) return false;
            dst[o++] = (unsigned char)(((v1 & 0x0F) << 4) | (v2 >> 2));
            if (v3 >= 0) {
                if (o >= dst_max) return false;
                dst[o++] = (unsigned char)(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    *out_len = o;
    return true;
}

static bool check_basic_auth(httpd_req_t *req)
{
    char hdr[160] = {0};
    if (httpd_req_get_hdr_value_str(req, "Authorization", hdr, sizeof(hdr)) != ESP_OK) {
        return false;
    }
    if (strncmp(hdr, "Basic ", 6) != 0) {
        return false;
    }

    unsigned char decoded[128] = {0};
    size_t dlen = 0;
    const char *b64 = hdr + 6;
    if (!decode_base64_str(b64, decoded, sizeof(decoded) - 1, &dlen)) {
        return false;
    }
    decoded[dlen] = '\0';

    char *colon = strchr((char *)decoded, ':');
    if (!colon) return false;
    *colon = '\0';
    const char *user = (const char *)decoded;
    const char *pass = colon + 1;

    const router_config_t *cfg = router_config_active();
    if (strcmp(user, cfg->admin_user) != 0) return false;
    return router_config_verify_password(cfg, pass);
}

static esp_err_t send_auth_challenge(httpd_req_t *req)
{
    httpd_resp_set_status(req, "401 Unauthorized");
    httpd_resp_set_hdr(req, "WWW-Authenticate", "Basic realm=\"ESP32-S3 OTA Update\"");
    return httpd_resp_sendstr(req, "Authentication required\n");
}

static void timeout_timer_cb(void *arg)
{
    (void)arg;
    ESP_LOGW(TAG, "OTA server idle timeout expired; taking web server offline");
    ota_web_server_stop();
}

static esp_err_t ota_index_get_handler(httpd_req_t *req)
{
    if (!check_basic_auth(req)) return send_auth_challenge(req);

    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_app_desc_t *app = esp_app_get_description();

    char html[2000];
    snprintf(html, sizeof(html),
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>ESP32-S3 Router OTA</title>"
        "<style>body{font-family:monospace;background:#111;color:#eee;max-width:560px;margin:40px auto;padding:20px;}"
        "input,button{font-family:monospace;margin:10px 0;padding:8px 12px;}</style></head><body>"
        "<h2>ESP32-S3-N16R8 OTA Firmware Upload</h2>"
        "<p>Running slot: <b>%s</b> | Version: <b>%s</b> (%s %s)</p>"
        "<p>OTA only: start/stop this page from the authenticated terminal. Upload a firmware .bin (max 4 MiB).</p>"
        "<p>Rollback protection: a new image is confirmed after one hour. Any reset before then, including manual reboot or power loss, rolls back to the previous image. Keep the router powered during this window.</p>"
        "<p>Rollback requires a rollback-enabled bootloader. A one-time serial/full flash is required to update the bootloader; OTA does not update it.</p>"
        "<p>HTTP Basic Auth is not encrypted; use this server only on a trusted LAN.</p>"
        "<input type='file' id='fw' accept='.bin'><br>"
        "<button onclick='upload()'>Flash OTA Image</button>"
        "<pre id='out'></pre>"
        "<script>async function upload(){const f=document.getElementById('fw').files[0];"
        "if(!f)return;const o=document.getElementById('out');o.textContent='Uploading '+f.size+' bytes...';"
        "const r=await fetch('/ota',{method:'POST',body:f});"
        "o.textContent=await r.text();}</script></body></html>",
        running ? running->label : "unknown",
        app->version, app->date, app->time);

    httpd_resp_set_type(req, "text/html");
    return httpd_resp_sendstr(req, html);
}

static esp_err_t ota_status_get_handler(httpd_req_t *req)
{
    if (!check_basic_auth(req)) return send_auth_challenge(req);

    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    const esp_app_desc_t *app = esp_app_get_description();

    char json[384];
    snprintf(json, sizeof(json),
        "{\"running_partition\":\"%s\",\"next_partition\":\"%s\","
        "\"version\":\"%s\",\"compile_date\":\"%s\",\"compile_time\":\"%s\"}\n",
        running ? running->label : "unknown",
        next ? next->label : "none",
        app->version, app->date, app->time);

    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, json);
}

static void delayed_reboot_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(1500));
    ota_web_server_stop();
    esp_restart();
}

static esp_err_t ota_upload_post_handler(httpd_req_t *req)
{
    if (!check_basic_auth(req)) return send_auth_challenge(req);

    if (req->content_len <= 0 || req->content_len > 0x400000) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid firmware image size");
        return ESP_FAIL;
    }

    const esp_partition_t *update_part = esp_ota_get_next_update_partition(NULL);
    if (!update_part) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "No OTA target partition");
        return ESP_FAIL;
    }

    esp_ota_handle_t ota_hdl = 0;
    esp_err_t err = esp_ota_begin(update_part, OTA_WITH_SEQUENTIAL_WRITES, &ota_hdl);
    if (err != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, esp_err_to_name(err));
        return ESP_FAIL;
    }

    uint8_t *buf = malloc(4096);
    if (!buf) {
        esp_ota_abort(ota_hdl);
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
        return ESP_FAIL;
    }

    int remaining = req->content_len;
    s_bytes_rx = 0;
    ESP_LOGI(TAG, "Receiving OTA image (%d bytes) -> partition %s", remaining, update_part->label);

    while (remaining > 0) {
        int to_read = remaining > 4096 ? 4096 : remaining;
        int r = httpd_req_recv(req, (char *)buf, to_read);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
            free(buf);
            esp_ota_abort(ota_hdl);
            httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Receive interrupted");
            return ESP_FAIL;
        }
        err = esp_ota_write(ota_hdl, buf, r);
        if (err != ESP_OK) {
            free(buf);
            esp_ota_abort(ota_hdl);
            httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, esp_err_to_name(err));
            return ESP_FAIL;
        }
        remaining -= r;
        s_bytes_rx += (uint32_t)r;
    }
    free(buf);

    err = esp_ota_end(ota_hdl);
    if (err != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "OTA image validation failed");
        return ESP_FAIL;
    }

    err = esp_ota_set_boot_partition(update_part);
    if (err != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Failed to set boot partition");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "OTA verified & written (%lu bytes). Rebooting into %s...",
             (unsigned long)s_bytes_rx, update_part->label);
    httpd_resp_sendstr(req, "OTA update verified and committed. Rebooting into new partition...\n");

    xTaskCreate(delayed_reboot_task, "ota_reboot", 2048, NULL, 5, NULL);
    return ESP_OK;
}

esp_err_t ota_web_server_start(uint16_t port, uint32_t timeout_sec)
{
    if (s_server != NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = port;
    cfg.ctrl_port = port + 100;
    cfg.max_uri_handlers = 4;
    cfg.recv_wait_timeout = 15;
    cfg.send_wait_timeout = 15;

    esp_err_t err = httpd_start(&s_server, &cfg);
    if (err != ESP_OK) {
        s_server = NULL;
        return err;
    }

    static const httpd_uri_t uri_idx = { .uri = "/", .method = HTTP_GET, .handler = ota_index_get_handler };
    static const httpd_uri_t uri_st  = { .uri = "/status", .method = HTTP_GET, .handler = ota_status_get_handler };
    static const httpd_uri_t uri_ota = { .uri = "/ota", .method = HTTP_POST, .handler = ota_upload_post_handler };

    httpd_register_uri_handler(s_server, &uri_idx);
    httpd_register_uri_handler(s_server, &uri_st);
    httpd_register_uri_handler(s_server, &uri_ota);

    s_port = port;
    s_bytes_rx = 0;

    if (s_timeout_timer) {
        esp_timer_stop(s_timeout_timer);
        esp_timer_delete(s_timeout_timer);
        s_timeout_timer = NULL;
    }

    if (timeout_sec > 0) {
        esp_timer_create_args_t targs = {
            .callback = timeout_timer_cb,
            .name = "ota_timeout",
        };
        if (esp_timer_create(&targs, &s_timeout_timer) == ESP_OK) {
            esp_timer_start_once(s_timeout_timer, (uint64_t)timeout_sec * 1000000ULL);
            s_deadline_us = esp_timer_get_time() + ((int64_t)timeout_sec * 1000000LL);
        }
    } else {
        s_deadline_us = 0;
    }

    ESP_LOGW(TAG, "OTA-only web server is now LIVE on port %u (timeout=%lus)", port, (unsigned long)timeout_sec);
    return ESP_OK;
}

esp_err_t ota_web_server_stop(void)
{
    if (s_timeout_timer) {
        esp_timer_stop(s_timeout_timer);
        esp_timer_delete(s_timeout_timer);
        s_timeout_timer = NULL;
    }
    s_deadline_us = 0;

    if (s_server == NULL) {
        return ESP_OK;
    }
    esp_err_t err = httpd_stop(s_server);
    s_server = NULL;
    s_port = 0;
    ESP_LOGI(TAG, "OTA-only web server taken OFFLINE");
    return err;
}

void ota_web_server_get_status(ota_server_status_t *out_status)
{
    if (!out_status) return;
    out_status->running = (s_server != NULL);
    out_status->port = s_port;
    out_status->bytes_received = s_bytes_rx;
    if (s_server && s_deadline_us > 0) {
        int64_t rem = (s_deadline_us - esp_timer_get_time()) / 1000000LL;
        out_status->remaining_sec = rem > 0 ? rem : 0;
    } else {
        out_status->remaining_sec = -1;
    }
}
