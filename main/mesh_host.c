#include "mesh_host.h"
#include "router_config.h"
#include "wifi_router_nat.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_mesh.h"
#include "esp_event.h"

static const char *TAG = "mesh_host";

static bool s_mesh_running = false;
static TaskHandle_t s_rx_task = NULL;
static uint32_t s_to_ds_packets = 0;
static uint64_t s_to_ds_bytes = 0;

static void mesh_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;
    switch (id) {
        case MESH_EVENT_STARTED:
            ESP_LOGI(TAG, "ESP-WIFI-MESH started (Root Host mode)");
            break;
        case MESH_EVENT_STOPPED:
            ESP_LOGI(TAG, "ESP-WIFI-MESH stopped");
            break;
        case MESH_EVENT_CHILD_CONNECTED: {
            mesh_event_child_connected_t *c = (mesh_event_child_connected_t *)data;
            char mac_s[18];
            format_mac_str(c->mac, mac_s);
            ESP_LOGI(TAG, "Mesh child joined: aid=%u MAC=%s", c->aid, mac_s);
            break;
        }
        case MESH_EVENT_CHILD_DISCONNECTED: {
            mesh_event_child_disconnected_t *c = (mesh_event_child_disconnected_t *)data;
            char mac_s[18];
            format_mac_str(c->mac, mac_s);
            ESP_LOGW(TAG, "Mesh child left: aid=%u MAC=%s", c->aid, mac_s);
            break;
        }
        case MESH_EVENT_ROOT_ADDRESS:
            ESP_LOGI(TAG, "Mesh root address anchored");
            break;
        case MESH_EVENT_ROUTING_TABLE_ADD: {
            mesh_event_routing_table_change_t *rt = (mesh_event_routing_table_change_t *)data;
            ESP_LOGI(TAG, "Mesh routing table grew: +%d -> total %d nodes", rt->rt_size_change, rt->rt_size_new);
            break;
        }
        case MESH_EVENT_ROUTING_TABLE_REMOVE: {
            mesh_event_routing_table_change_t *rt = (mesh_event_routing_table_change_t *)data;
            ESP_LOGI(TAG, "Mesh routing table shrank: -%d -> total %d nodes", rt->rt_size_change, rt->rt_size_new);
            break;
        }
        default:
            break;
    }
}

static void mesh_root_rx_task(void *arg)
{
    (void)arg;
    uint8_t *rx_buf = malloc(1500);
    if (!rx_buf) {
        vTaskDelete(NULL);
        return;
    }

    mesh_addr_t from;
    mesh_addr_t to;
    mesh_data_t data;
    data.data = rx_buf;
    int flag = 0;

    while (s_mesh_running) {
        data.size = 1500;
        esp_err_t err = esp_mesh_recv_toDS(&from, &to, &data, 500, &flag, NULL, 0);
        if (err == ESP_OK) {
            s_to_ds_packets++;
            s_to_ds_bytes += data.size;
            /* Child-to-external-DS frames arrive here when mesh nodes send IP/toDS packets */
            ESP_LOGD(TAG, "Root received %u bytes toDS from child", (unsigned)data.size);
        }
    }

    free(rx_buf);
    s_rx_task = NULL;
    vTaskDelete(NULL);
}

esp_err_t mesh_host_prepare(void)
{
    router_config_t *staged = router_config_staged();
    if (staged->mesh.channel < 1 || staged->mesh.channel > 13) return ESP_ERR_INVALID_ARG;
    if (staged->mesh.max_layer < 1 || staged->mesh.max_layer > 25) return ESP_ERR_INVALID_ARG;
    if (staged->mesh.max_conn < 1 || staged->mesh.max_conn > 10) return ESP_ERR_INVALID_ARG;
    if (staged->mesh.authmode > 0 && strlen(staged->mesh.ap_pass) < 8) return ESP_ERR_INVALID_ARG;

    staged->mesh.prepared = true;
    return router_config_commit();
}

esp_err_t mesh_host_start(void)
{
    if (s_mesh_running) return ESP_OK;

    const router_config_t *cfg = router_config_active();

    esp_wifi_stop();
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_ERROR_CHECK(esp_mesh_init());
    ESP_ERROR_CHECK(esp_event_handler_register(MESH_EVENT, ESP_EVENT_ANY_ID, &mesh_event_handler, NULL));

    ESP_ERROR_CHECK(esp_mesh_set_topology(cfg->mesh.topology == MESH_TOPO_MODE_CHAIN ? MESH_TOPO_CHAIN : MESH_TOPO_TREE));
    ESP_ERROR_CHECK(esp_mesh_set_max_layer(cfg->mesh.max_layer));
    ESP_ERROR_CHECK(esp_mesh_set_vote_percentage(1));
    ESP_ERROR_CHECK(esp_mesh_set_xon_qsize(cfg->mesh.xon_qsize));
    ESP_ERROR_CHECK(esp_mesh_set_ap_assoc_expire(60));
    ESP_ERROR_CHECK(esp_mesh_fix_root(cfg->mesh.fix_root));
    ESP_ERROR_CHECK(esp_mesh_set_type(MESH_ROOT));

    wifi_auth_mode_t am = WIFI_AUTH_WPA2_PSK;
    if (cfg->mesh.authmode == 0) am = WIFI_AUTH_OPEN;
    else if (cfg->mesh.authmode == 2) am = WIFI_AUTH_WPA3_PSK;
    ESP_ERROR_CHECK(esp_mesh_set_ap_authmode(am));

    mesh_cfg_t mcfg = MESH_INIT_CONFIG_DEFAULT();
    memcpy((uint8_t *)&mcfg.mesh_id, cfg->mesh.mesh_id, 6);
    mcfg.channel = cfg->mesh.channel;
    mcfg.allow_channel_switch = cfg->mesh.allow_channel_switch;
    mcfg.mesh_ap.max_connection = cfg->mesh.max_conn;
    if (am != WIFI_AUTH_OPEN) {
        strlcpy((char *)mcfg.mesh_ap.password, cfg->mesh.ap_pass, sizeof(mcfg.mesh_ap.password));
    }

    if (strlen(cfg->mesh.router_ssid) > 0) {
        mcfg.router.ssid_len = strlen(cfg->mesh.router_ssid);
        memcpy(mcfg.router.ssid, cfg->mesh.router_ssid, mcfg.router.ssid_len);
        strlcpy((char *)mcfg.router.password, cfg->mesh.router_pass, sizeof(mcfg.router.password));
    }

    ESP_ERROR_CHECK(esp_mesh_set_config(&mcfg));
    ESP_ERROR_CHECK(esp_mesh_start());

    s_mesh_running = true;
    xTaskCreatePinnedToCore(mesh_root_rx_task, "mesh_root_rx", 4096, NULL, 6, &s_rx_task, 1);

    char id_s[18];
    format_mac_str(cfg->mesh.mesh_id, id_s);
    ESP_LOGI(TAG, "Mesh Root Host ACTIVE: ID=%s ch=%u max_layer=%u max_conn=%u topo=%s",
             id_s, cfg->mesh.channel, cfg->mesh.max_layer, cfg->mesh.max_conn,
             cfg->mesh.topology == MESH_TOPO_MODE_CHAIN ? "CHAIN" : "TREE");
    return ESP_OK;
}

esp_err_t mesh_host_stop(void)
{
    if (!s_mesh_running) return ESP_OK;
    s_mesh_running = false;
    vTaskDelay(pdMS_TO_TICKS(600));
    esp_event_handler_unregister(MESH_EVENT, ESP_EVENT_ANY_ID, &mesh_event_handler);
    esp_mesh_stop();
    esp_mesh_deinit();
    esp_wifi_stop();
    return wifi_router_nat_apply_config();
}

void mesh_host_get_status(mesh_host_status_t *out_status)
{
    if (!out_status) return;
    memset(out_status, 0, sizeof(*out_status));
    out_status->running = s_mesh_running;
    memcpy(out_status->mesh_id, router_config_active()->mesh.mesh_id, 6);
    out_status->to_ds_packets = s_to_ds_packets;
    out_status->to_ds_bytes = s_to_ds_bytes;

    if (s_mesh_running) {
        out_status->is_root = esp_mesh_is_root();
        out_status->layer = esp_mesh_get_layer();
        out_status->routing_table_size = esp_mesh_get_routing_table_size();
        mesh_addr_t parent;
        if (esp_mesh_get_parent_bssid(&parent) == ESP_OK) {
            memcpy(out_status->parent_bssid, parent.addr, 6);
        }
    }
}

int mesh_host_get_routing_table(mesh_addr_t *out_table, int max_entries)
{
    if (!s_mesh_running || !out_table || max_entries <= 0) return 0;
    int out_size = 0;
    if (esp_mesh_get_routing_table(out_table, max_entries * sizeof(mesh_addr_t), &out_size) == ESP_OK) {
        return out_size;
    }
    return 0;
}
