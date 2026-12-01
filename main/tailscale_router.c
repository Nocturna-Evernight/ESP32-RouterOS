#include "tailscale_router.h"

#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/netif.h"
#include "lwip/inet.h"

#include "microlink.h"
#include "usb_cdc_ecm_wan.h"
#include "router_config.h"

#define TS_NVS_NS "tailscale"
#define TS_NVS_ENABLED "enabled"
#define TS_NVS_AUTH "auth"
#define TS_NVS_HOST "host"
#define TS_NVS_EXIT "exit"
#define TS_NVS_DERP "derp_region"
#define TS_NVS_ADVERTISE_WAN "advertise_wan"
#define TS_NVS_WAN_NAPT "wan_napt"

static const char *TAG = "tailscale";
static microlink_t *s_ml;
static bool s_enabled;
static char s_auth_key[96];
static char s_hostname[48];
static bool s_started;
static bool s_exit_node;
static uint16_t s_derp_region;  /* 0 = use microlink compile-time default (HKG) */
static bool s_advertise_wan;
static bool s_wan_napt;

static esp_err_t ts_nvs_get_str(const char *key, char *out, size_t max)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READONLY, &h);
    if (err != ESP_OK) return err;
    size_t len = max;
    err = nvs_get_str(h, key, out, &len);
    nvs_close(h);
    return err;
}

esp_err_t tailscale_router_set_enabled(bool enabled)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, TS_NVS_ENABLED, enabled ? 1 : 0);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    s_enabled = enabled;
    return err;
}

esp_err_t tailscale_router_set_auth_key(const char *auth_key)
{
    if (!auth_key) return ESP_ERR_INVALID_ARG;
    if (strlen(auth_key) > sizeof(s_auth_key) - 1) return ESP_ERR_INVALID_SIZE;
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_str(h, TS_NVS_AUTH, auth_key);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) strlcpy(s_auth_key, auth_key, sizeof(s_auth_key));
    return err;
}

esp_err_t tailscale_router_set_hostname(const char *hostname)
{
    if (!hostname || hostname[0] == '\0') return ESP_ERR_INVALID_ARG;
    if (strlen(hostname) > sizeof(s_hostname) - 1) return ESP_ERR_INVALID_SIZE;
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_str(h, TS_NVS_HOST, hostname);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) strlcpy(s_hostname, hostname, sizeof(s_hostname));
    return err;
}

esp_err_t tailscale_router_set_exit_node(bool enabled){
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, TS_NVS_EXIT, enabled ? 1 : 0);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) s_exit_node = enabled;
    return err;
}

esp_err_t tailscale_router_set_derp_region(uint16_t region)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u16(h, TS_NVS_DERP, region);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) s_derp_region = region;
    return err;
}

esp_err_t tailscale_router_set_advertise_wan(bool enabled)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, TS_NVS_ADVERTISE_WAN, enabled ? 1 : 0);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) s_advertise_wan = enabled;
    return err;
}

esp_err_t tailscale_router_set_wan_napt(bool enabled)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, TS_NVS_WAN_NAPT, enabled ? 1 : 0);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) {
        s_wan_napt = enabled;
        return s_ml ? microlink_set_wg_napt(s_ml, enabled) : ESP_OK;
    }
    return err;
}

static void wait_and_start(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(5000));
    for (int i = 0; i < 12 && s_enabled && s_auth_key[0]; i++) {
        usb_wan_status_t wan_status;
        usb_cdc_ecm_wan_get_status(&wan_status);
        if (wan_status.has_ip) break;
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
    usb_wan_status_t wan_status;
    usb_cdc_ecm_wan_get_status(&wan_status);
    if (!wan_status.has_ip) {
        ESP_LOGW(TAG, "Tailscale enabled but USB WAN has no IP");
        vTaskDelete(NULL);
        return;
    }
    esp_err_t err = tailscale_router_start();
    if (err != ESP_OK) ESP_LOGE(TAG, "Tailscale start failed: %s", esp_err_to_name(err));
    vTaskDelete(NULL);
}

esp_err_t tailscale_router_init(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(TS_NVS_NS, NVS_READONLY, &h);
    if (err == ESP_OK) {
        uint8_t enabled = 0;
        uint8_t exit_node = 0;
        uint8_t advertise_wan = 1;
        uint8_t wan_napt = 1;
        uint16_t derp_region = 0;
        nvs_get_u8(h, TS_NVS_ENABLED, &enabled);
        nvs_get_u8(h, TS_NVS_EXIT, &exit_node);
        nvs_get_u16(h, TS_NVS_DERP, &derp_region);
        nvs_get_u8(h, TS_NVS_ADVERTISE_WAN, &advertise_wan);
        nvs_get_u8(h, TS_NVS_WAN_NAPT, &wan_napt);
        s_enabled = enabled != 0;
        s_exit_node = exit_node != 0;
        s_advertise_wan = advertise_wan != 0;
        s_wan_napt = wan_napt != 0;
        s_derp_region = derp_region;
        nvs_close(h);
    } else {
        s_enabled = false;
        s_exit_node = false;
        s_advertise_wan = true;
        s_wan_napt = true;
        s_derp_region = 0;
    }

    ts_nvs_get_str(TS_NVS_AUTH, s_auth_key, sizeof(s_auth_key));
    ts_nvs_get_str(TS_NVS_HOST, s_hostname, sizeof(s_hostname));
    if (!s_hostname[0]) strlcpy(s_hostname, "esp32s3-wrt", sizeof(s_hostname));
    if (s_enabled) {
        xTaskCreate(wait_and_start, "tailscale_start", 4096, NULL, 4, NULL);
    }
    return ESP_OK;
}

esp_err_t tailscale_router_start(void)
{
    if (!s_enabled) return ESP_ERR_INVALID_STATE;
    if (!s_auth_key[0]) return ESP_ERR_INVALID_ARG;
    if (s_started && s_ml) return ESP_OK;

    const router_config_t *cfg = router_config_active();
    char routes[128];
    size_t route_len = 0;
    routes[0] = '\0';

    if (s_exit_node) {
        route_len = snprintf(routes, sizeof(routes), "0.0.0.0/0\n::/0");
    }

    usb_wan_status_t wan_status;
    usb_cdc_ecm_wan_get_status(&wan_status);

    uint32_t route_networks[6] = {0};
    uint8_t route_prefixes[6] = {0};
    uint32_t route_masks[6] = {0};
    int route_count = 0;

    uint32_t lan_ip = ntohl(cfg->lan_ip_be);
    uint32_t lan_mask = ntohl(cfg->lan_mask_be);
    if (lan_mask && lan_mask != UINT32_MAX) {
        route_networks[route_count] = lan_ip & lan_mask;
        route_prefixes[route_count] = (uint8_t)__builtin_popcount(lan_mask);
        route_masks[route_count] = lan_mask;
        route_count++;
    }

    if (s_advertise_wan && wan_status.has_ip && wan_status.ip_be != 0) {
        uint32_t wan_ip = ntohl(wan_status.ip_be);
        uint32_t wan_mask = wan_status.mask_be ? ntohl(wan_status.mask_be) : 0xFFFFFF00UL;
        if (wan_mask && wan_mask != UINT32_MAX) {
            uint32_t wan_network = wan_ip & wan_mask;
            bool duplicate = false;
            for (int i = 0; i < route_count; i++) {
                if (wan_network == route_networks[i] && wan_mask == route_masks[i]) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate && route_count < 6) {
                route_networks[route_count] = wan_network;
                route_prefixes[route_count] = (uint8_t)__builtin_popcount(wan_mask);
                route_masks[route_count] = wan_mask;
                route_count++;
            }
        }
    }

    /* Advertise public DNS resolvers as host routes. */
    const uint32_t dns_resolvers[] = {
        (1UL << 24) | (1UL << 16) | (1UL << 8) | 1UL, /* 1.1.1.1 */
        (1UL << 24) | 1UL,                             /* 1.0.0.1 */
        (8UL << 24) | (8UL << 16) | (8UL << 8) | 8UL, /* 8.8.8.8 */
        (8UL << 24) | (8UL << 16) | (8UL << 8) | 4UL, /* 8.8.4.4 */
    };
    for (size_t i = 0; i < sizeof(dns_resolvers) / sizeof(dns_resolvers[0]) && route_count < 6; i++) {
        bool duplicate = false;
        for (int j = 0; j < route_count; j++) {
            if (route_networks[j] == dns_resolvers[i] && route_masks[j] == UINT32_MAX) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            route_networks[route_count] = dns_resolvers[i];
            route_prefixes[route_count] = 32;
            route_masks[route_count] = UINT32_MAX;
            route_count++;
        }
    }

    for (int i = 0; i < route_count && i < 6; i++) {
        uint32_t network = route_networks[i];
        uint8_t prefix = route_prefixes[i];
        int written = snprintf(routes + route_len, sizeof(routes) - route_len,
                               "%s%lu.%lu.%lu.%lu/%u",
                               route_len ? "\n" : "",
                               (unsigned long)((network >> 24) & 255),
                               (unsigned long)((network >> 16) & 255),
                               (unsigned long)((network >> 8) & 255),
                               (unsigned long)(network & 255),
                               prefix);
        if (written > 0) route_len += (size_t)written;
    }

    microlink_config_t ml_cfg = {
        .auth_key = s_auth_key,
        .device_name = s_hostname,
        .ctrl_host = "https://controlplane.tailscale.com",
        .enable_derp = true,
        .enable_stun = true,
        .enable_disco = true,
        .max_peers = 32,
        .advertise_routes = routes,
        .advertise_exit_node = s_exit_node,
        .enable_wg_napt = s_wan_napt,
        .preferred_derp_region = s_derp_region ? s_derp_region : 20, /* Default to HKG (20) */
        .netcheck_override_enabled = true,
        .netcheck_override_threshold_ms = 15,
    };
    s_ml = microlink_init(&ml_cfg);
    if (!s_ml) return ESP_FAIL;

    esp_netif_t *wan_netif = usb_cdc_ecm_wan_get_netif();
    if (wan_netif) {
        struct netif *lwip_netif = (struct netif *)esp_netif_get_netif_impl(wan_netif);
        if (lwip_netif) microlink_pin_wg_output_netif(s_ml, lwip_netif);
    }
    esp_err_t err = microlink_start(s_ml);
    if (err == ESP_OK) s_started = true;
    return err;
}

esp_err_t tailscale_router_stop(void)
{
    if (!s_ml) return ESP_OK;
    esp_err_t err = microlink_stop(s_ml);
    microlink_destroy(s_ml);
    s_ml = NULL;
    s_started = false;
    return err;
}

esp_err_t tailscale_router_refresh_routes(void)
{
    if (!s_enabled || !s_started) return ESP_OK;
    esp_err_t err = tailscale_router_stop();
    if (err != ESP_OK) return err;
    vTaskDelay(pdMS_TO_TICKS(100));
    return tailscale_router_start();
}

void tailscale_router_get_status(tailscale_status_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->enabled = s_enabled;
    out->exit_node = s_exit_node;
    out->advertise_wan = s_advertise_wan;
    out->wan_napt = s_wan_napt;
    out->running = s_started;
    if (!s_ml) return;
    out->connected = microlink_is_connected(s_ml);
    out->vpn_ip_host = microlink_get_vpn_ip(s_ml);
    out->peer_count = microlink_get_peer_count(s_ml);
}
