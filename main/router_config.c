#include "router_config.h"
#include "nodemcu_bridge.h"
#include "router_defaults.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include "lwip/sockets.h"

#include "esp_log.h"
#include "esp_random.h"
#include "esp_rom_crc.h"
#include "esp_idf_version.h"
#include "nvs_flash.h"
#include "nvs.h"
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
#include "psa/crypto.h"
#else
#include "mbedtls/sha256.h"
#endif

static const char *TAG = "router_cfg";
static const char *NVS_NS = "router_cfg";
static const char *NVS_KEY = "cfg_blob";
static const char *NVS_TRAFFIC_KEY = "traffic_blob";

static router_config_t s_active_cfg;
static router_config_t s_staged_cfg;
static router_traffic_config_t s_active_traffic_cfg;
static router_traffic_config_t s_staged_traffic_cfg;

static uint32_t compute_cfg_crc(const router_config_t *cfg)
{
    return esp_rom_crc32_le(0, (const uint8_t *)cfg, offsetof(router_config_t, crc32));
}

static uint32_t compute_traffic_crc(const router_traffic_config_t *cfg)
{
    return esp_rom_crc32_le(0, (const uint8_t *)cfg, offsetof(router_traffic_config_t, crc32));
}

static void populate_traffic_defaults(router_traffic_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->metering_enabled = true;
    cfg->crc32 = compute_traffic_crc(cfg);
}

static bool valid_dhcp_pool(const router_config_t *cfg)
{
    if (cfg->dhcp_start_be == 0 && cfg->dhcp_end_be == 0) return true;
    if (cfg->dhcp_start_be == 0 || cfg->dhcp_end_be == 0) return false;

    uint32_t lan = ntohl(cfg->lan_ip_be);
    uint32_t mask = ntohl(cfg->lan_mask_be);
    uint32_t start = ntohl(cfg->dhcp_start_be);
    uint32_t end = ntohl(cfg->dhcp_end_be);
    uint32_t host_mask = ~mask;
    uint32_t network = lan & mask;
    uint32_t broadcast = network | host_mask;

    if (mask == 0 || mask == UINT32_MAX || (host_mask & (host_mask + 1)) != 0) return false;
    if ((start & mask) != network || (end & mask) != network) return false;
    if (start <= network || end >= broadcast || start > end) return false;
    if (lan >= start && lan <= end) return false;
    return (uint64_t)end - start + 1 <= 100;
}

bool parse_mac_str(const char *str, uint8_t out_mac[6])
{
    if (!str || !out_mac) return false;
    unsigned int b[6];
    if (sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        if (sscanf(str, "%2x-%2x-%2x-%2x-%2x-%2x",
                   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
            return false;
        }
    }
    for (int i = 0; i < 6; i++) {
        if (b[i] > 0xFF) return false;
        out_mac[i] = (uint8_t)b[i];
    }
    return true;
}

void format_mac_str(const uint8_t mac[6], char out_str[18])
{
    snprintf(out_str, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

bool parse_ipv4_be(const char *str, uint32_t *out_be)
{
    if (!str || !out_be) return false;
    struct in_addr addr;
    if (inet_pton(AF_INET, str, &addr) != 1) {
        return false;
    }
    *out_be = addr.s_addr;
    return true;
}

void format_ipv4_be(uint32_t ip_be, char out_str[16])
{
    struct in_addr addr = { .s_addr = ip_be };
    inet_ntop(AF_INET, &addr, out_str, 16);
}

static void compute_salted_sha256(const uint8_t salt[16], const char *plain_pass, uint8_t out_hash[32])
{
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
    psa_crypto_init();
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t out_len = 0;
    if (psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_SUCCESS) {
        psa_hash_update(&op, salt, 16);
        psa_hash_update(&op, (const uint8_t *)plain_pass, strlen(plain_pass));
        psa_hash_finish(&op, out_hash, 32, &out_len);
    }
#else
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, salt, 16);
    mbedtls_sha256_update(&ctx, (const unsigned char *)plain_pass, strlen(plain_pass));
    mbedtls_sha256_finish(&ctx, out_hash);
    mbedtls_sha256_free(&ctx);
#endif
}

void router_config_set_password(router_config_t *cfg, const char *plain_pass)
{
    if (!cfg || !plain_pass) return;
    esp_fill_random(cfg->pass_salt, sizeof(cfg->pass_salt));
    compute_salted_sha256(cfg->pass_salt, plain_pass, cfg->pass_hash);
}

bool router_config_verify_password(const router_config_t *cfg, const char *plain_pass)
{
    if (!cfg || !plain_pass) return false;
    uint8_t candidate[32] = {0};
    compute_salted_sha256(cfg->pass_salt, plain_pass, candidate);

    /* Constant-time comparison */
    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(candidate); i++) {
        diff |= (candidate[i] ^ cfg->pass_hash[i]);
    }
    return diff == 0;
}

static void populate_defaults(router_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->magic = ROUTER_CFG_MAGIC;
    cfg->version = ROUTER_CFG_VERSION;

    strlcpy(cfg->hostname, ROUTER_DEFAULT_HOSTNAME, sizeof(cfg->hostname));
    strlcpy(cfg->local_domain, ROUTER_DEFAULT_LOCAL_DOMAIN, sizeof(cfg->local_domain));
    strlcpy(cfg->admin_user, ROUTER_DEFAULT_ADMIN_USER, sizeof(cfg->admin_user));
    router_config_set_password(cfg, ROUTER_DEFAULT_ADMIN_PASS);

    cfg->netcat_enabled = true;
    cfg->netcat_port = CONFIG_ROUTER_NETCAT_PORT;
    cfg->ota_port = CONFIG_ROUTER_OTA_DEFAULT_PORT;

    strlcpy(cfg->ap_ssid, ROUTER_DEFAULT_AP_SSID, sizeof(cfg->ap_ssid));
    strlcpy(cfg->ap_pass, ROUTER_DEFAULT_AP_PASS, sizeof(cfg->ap_pass));
    cfg->ap_channel = ROUTER_DEFAULT_AP_CHANNEL;
    cfg->ap_max_conn = ROUTER_DEFAULT_AP_MAX_CONN;
    cfg->ap_hidden = false;
    cfg->ap_wpa3 = false;

    parse_ipv4_be(ROUTER_DEFAULT_LAN_IP, &cfg->lan_ip_be);
    parse_ipv4_be(ROUTER_DEFAULT_LAN_NETMASK, &cfg->lan_mask_be);
    parse_ipv4_be(ROUTER_DEFAULT_DHCP_START, &cfg->dhcp_start_be);
    parse_ipv4_be(ROUTER_DEFAULT_DHCP_END, &cfg->dhcp_end_be);

    cfg->wan_use_dhcp = true;
    cfg->usb_skip_cdrom = true;
    cfg->usb_force_cfg_val = 0;

    cfg->acl_mode = ACL_MODE_DISABLED;

    cfg->dns_proxy_enabled = true;
    parse_ipv4_be(ROUTER_DEFAULT_DNS1, &cfg->upstream_dns1_be);
    parse_ipv4_be(ROUTER_DEFAULT_DNS2, &cfg->upstream_dns2_be);

    cfg->mesh.enabled = false;
    cfg->mesh.prepared = false;
    parse_mac_str(ROUTER_DEFAULT_MESH_ID_HEX, cfg->mesh.mesh_id);
    cfg->mesh.channel = ROUTER_DEFAULT_MESH_CHANNEL;
    cfg->mesh.max_layer = ROUTER_DEFAULT_MESH_LAYERS;
    cfg->mesh.max_conn = ROUTER_DEFAULT_MESH_MAXCONN;
    cfg->mesh.topology = MESH_TOPO_MODE_TREE;
    cfg->mesh.authmode = 1; /* WPA2_PSK */
    strlcpy(cfg->mesh.ap_pass, ROUTER_DEFAULT_MESH_PASS, sizeof(cfg->mesh.ap_pass));
    cfg->mesh.fix_root = true;
    cfg->mesh.allow_channel_switch = false;
    cfg->mesh.route_table_size = 100;
    cfg->mesh.xon_qsize = 64;

    cfg->crc32 = compute_cfg_crc(cfg);
}

static esp_err_t save_to_nvs(const router_config_t *cfg, const router_traffic_config_t *traffic_cfg)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;

    err = nvs_set_blob(h, NVS_KEY, cfg, sizeof(*cfg));
    if (err == ESP_OK) {
        err = nvs_set_blob(h, NVS_TRAFFIC_KEY, traffic_cfg, sizeof(*traffic_cfg));
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

esp_err_t router_config_init(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);
    bool loaded = false;
    bool traffic_loaded = false;

    if (err == ESP_OK) {
        size_t len = sizeof(s_active_cfg);
        err = nvs_get_blob(h, NVS_KEY, &s_active_cfg, &len);
        if (err == ESP_OK && len == sizeof(s_active_cfg) &&
            s_active_cfg.magic == ROUTER_CFG_MAGIC &&
            s_active_cfg.version == ROUTER_CFG_VERSION &&
            s_active_cfg.crc32 == compute_cfg_crc(&s_active_cfg)) {
            loaded = true;
            ESP_LOGI(TAG, "Loaded verified router configuration from NVS");
        } else {
            ESP_LOGW(TAG, "NVS config missing/corrupt (err=%s), initializing defaults", esp_err_to_name(err));
        }

        len = sizeof(s_active_traffic_cfg);
        esp_err_t traffic_err = nvs_get_blob(h, NVS_TRAFFIC_KEY, &s_active_traffic_cfg, &len);
        if (traffic_err == ESP_OK && len == sizeof(s_active_traffic_cfg) &&
            s_active_traffic_cfg.crc32 == compute_traffic_crc(&s_active_traffic_cfg)) {
            traffic_loaded = true;
        } else {
            ESP_LOGW(TAG, "Traffic limits missing/corrupt (err=%s), initializing defaults",
                     esp_err_to_name(traffic_err));
        }
        nvs_close(h);
    }

    if (!loaded) {
        populate_defaults(&s_active_cfg);
    }

    bool config_changed = !loaded;
    if (loaded && !valid_dhcp_pool(&s_active_cfg)) {
        uint32_t old_default_start = 0, old_default_end = 0, new_default_end = 0;
        uint32_t default_lan_ip = 0, default_lan_mask = 0;
        parse_ipv4_be(ROUTER_DEFAULT_DHCP_START, &old_default_start);
        parse_ipv4_be("192.168.4.200", &old_default_end);
        parse_ipv4_be(ROUTER_DEFAULT_DHCP_END, &new_default_end);
        parse_ipv4_be(ROUTER_DEFAULT_LAN_IP, &default_lan_ip);
        parse_ipv4_be(ROUTER_DEFAULT_LAN_NETMASK, &default_lan_mask);
        if (s_active_cfg.dhcp_start_be == old_default_start &&
            s_active_cfg.dhcp_end_be == old_default_end &&
            s_active_cfg.lan_ip_be == default_lan_ip &&
            s_active_cfg.lan_mask_be == default_lan_mask) {
            s_active_cfg.dhcp_end_be = new_default_end;
            if (valid_dhcp_pool(&s_active_cfg)) {
                ESP_LOGW(TAG, "Adjusted legacy default DHCP pool to the supported lease limit");
            } else {
                s_active_cfg.dhcp_start_be = 0;
                s_active_cfg.dhcp_end_be = 0;
                ESP_LOGW(TAG, "Invalid stored DHCP pool; using the LAN subnet's automatic pool");
            }
        } else {
            s_active_cfg.dhcp_start_be = 0;
            s_active_cfg.dhcp_end_be = 0;
            ESP_LOGW(TAG, "Invalid stored DHCP pool; using the LAN subnet's automatic pool");
        }
        config_changed = true;
    }

    if (!traffic_loaded) {
        populate_traffic_defaults(&s_active_traffic_cfg);
    }

    if (config_changed || !traffic_loaded) {
        s_active_cfg.crc32 = compute_cfg_crc(&s_active_cfg);
        s_active_traffic_cfg.crc32 = compute_traffic_crc(&s_active_traffic_cfg);
        esp_err_t save_err = save_to_nvs(&s_active_cfg, &s_active_traffic_cfg);
        if (save_err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to persist router configuration defaults/migration: %s",
                     esp_err_to_name(save_err));
        }
    }

    memcpy(&s_staged_cfg, &s_active_cfg, sizeof(router_config_t));
    memcpy(&s_staged_traffic_cfg, &s_active_traffic_cfg, sizeof(router_traffic_config_t));
    return ESP_OK;
}

const router_config_t *router_config_active(void)
{
    return &s_active_cfg;
}

router_config_t *router_config_staged(void)
{
    return &s_staged_cfg;
}

const router_traffic_config_t *router_traffic_config_active(void)
{
    return &s_active_traffic_cfg;
}

router_traffic_config_t *router_traffic_config_staged(void)
{
    return &s_staged_traffic_cfg;
}

esp_err_t router_config_commit(void)
{
    if (!valid_dhcp_pool(&s_staged_cfg)) return ESP_ERR_INVALID_ARG;
    s_staged_cfg.crc32 = compute_cfg_crc(&s_staged_cfg);
    s_staged_traffic_cfg.crc32 = compute_traffic_crc(&s_staged_traffic_cfg);
    esp_err_t err = save_to_nvs(&s_staged_cfg, &s_staged_traffic_cfg);
    if (err == ESP_OK) {
        memcpy(&s_active_cfg, &s_staged_cfg, sizeof(router_config_t));
        memcpy(&s_active_traffic_cfg, &s_staged_traffic_cfg, sizeof(router_traffic_config_t));
        esp_err_t node_err = nodemcu_bridge_sync_config();
        if (node_err != ESP_OK) {
            ESP_LOGW(TAG, "NodeMCU configuration sync unavailable: %s",
                     esp_err_to_name(node_err));
        }
        ESP_LOGI(TAG, "Committed staged configuration to NVS");
    }
    return err;
}

void router_config_revert(void)
{
    memcpy(&s_staged_cfg, &s_active_cfg, sizeof(router_config_t));
    memcpy(&s_staged_traffic_cfg, &s_active_traffic_cfg, sizeof(router_traffic_config_t));
}

esp_err_t router_config_reset_defaults(void)
{
    populate_defaults(&s_staged_cfg);
    populate_traffic_defaults(&s_staged_traffic_cfg);
    return router_config_commit();
}

static bool parse_bool_val(const char *val, bool *out)
{
    if (!val || !out) return false;
    if (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0 || strcasecmp(val, "on") == 0 || strcasecmp(val, "yes") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "0") == 0 || strcasecmp(val, "false") == 0 || strcasecmp(val, "off") == 0 || strcasecmp(val, "no") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool parse_data_limit_mb(const char *val, unsigned long *out_mb)
{
    if (!val || !out_mb || val[0] == '-') return false;
    char *end = NULL;
    unsigned long mb = strtoul(val, &end, 10);
    if (end == val || *end != '\0' || mb > MAX_DATA_LIMIT_MB) return false;
    *out_mb = mb;
    return true;
}

esp_err_t router_config_uci_set(const char *key, const char *val)
{
    if (!key || !val) return ESP_ERR_INVALID_ARG;
    router_config_t *c = &s_staged_cfg;
    bool b;
    uint32_t ip;

    if (strcmp(key, "system.hostname") == 0) {
        strlcpy(c->hostname, val, sizeof(c->hostname));
    } else if (strcmp(key, "system.local_domain") == 0) {
        strlcpy(c->local_domain, val, sizeof(c->local_domain));
    } else if (strcmp(key, "system.admin_user") == 0) {
        size_t len = strlen(val);
        if (len == 0 || len >= sizeof(c->admin_user)) return ESP_ERR_INVALID_ARG;
        for (size_t i = 0; i < len; i++) {
            if (isspace((unsigned char)val[i])) return ESP_ERR_INVALID_ARG;
        }
        strlcpy(c->admin_user, val, sizeof(c->admin_user));
    } else if (strcmp(key, "system.admin_password") == 0) {
        size_t len = strlen(val);
        if (len < 6 || len >= 64) return ESP_ERR_INVALID_ARG;
        router_config_set_password(c, val);
    } else if (strcmp(key, "system.netcat_enabled") == 0 && parse_bool_val(val, &b)) {
        c->netcat_enabled = b;
    } else if (strcmp(key, "system.netcat_port") == 0) {
        int p = atoi(val);
        if (p < 1024 || p > 65535) return ESP_ERR_INVALID_ARG;
        c->netcat_port = (uint16_t)p;
    } else if (strcmp(key, "system.ota_port") == 0) {
        int p = atoi(val);
        if (p < 80 || p > 65535) return ESP_ERR_INVALID_ARG;
        c->ota_port = (uint16_t)p;
    } else if (strcmp(key, "wireless.ap_ssid") == 0) {
        char decoded[34] = {0};
        size_t out_len = 0;
        for (size_t i = 0; val[i] != '\0'; i++) {
            if (out_len >= 32) return ESP_ERR_INVALID_SIZE;
            if (val[i] == '\\' && val[i + 1] == 'x' &&
                val[i + 2] && val[i + 3]) {
                unsigned int byte_val = 0;
                if (sscanf(&val[i + 2], "%2x", &byte_val) == 1) {
                    decoded[out_len++] = (char)(uint8_t)byte_val;
                    i += 3;
                    continue;
                }
            }
            decoded[out_len++] = val[i];
        }
        /* Validate UTF-8 sequence integrity */
        size_t idx = 0;
        while (idx < out_len) {
            uint8_t b = (uint8_t)decoded[idx];
            size_t seq = 1;
            if (b < 0x80) seq = 1;
            else if ((b & 0xE0) == 0xC0) seq = 2;
            else if ((b & 0xF0) == 0xE0) seq = 3;
            else if ((b & 0xF8) == 0xF0) seq = 4;
            else return ESP_ERR_INVALID_ARG;
            if (idx + seq > out_len) return ESP_ERR_INVALID_ARG;
            for (size_t k = 1; k < seq; k++) {
                if (((uint8_t)decoded[idx + k] & 0xC0) != 0x80) return ESP_ERR_INVALID_ARG;
            }
            idx += seq;
        }
        if (out_len < 1 || out_len > 32) return ESP_ERR_INVALID_ARG;
        memset(c->ap_ssid, 0, sizeof(c->ap_ssid));
        memcpy(c->ap_ssid, decoded, out_len);
    } else if (strcmp(key, "wireless.ap_pass") == 0) {
        if (strlen(val) != 0 && strlen(val) < 8) return ESP_ERR_INVALID_ARG;
        strlcpy(c->ap_pass, val, sizeof(c->ap_pass));
    } else if (strcmp(key, "wireless.channel") == 0) {
        int ch = atoi(val);
        if (ch < 1 || ch > 13) return ESP_ERR_INVALID_ARG;
        c->ap_channel = (uint8_t)ch;
    } else if (strcmp(key, "wireless.max_conn") == 0) {
        int mc = atoi(val);
        if (mc < 1 || mc > 10) return ESP_ERR_INVALID_ARG;
        c->ap_max_conn = (uint8_t)mc;
    } else if (strcmp(key, "wireless.hidden") == 0 && parse_bool_val(val, &b)) {
        c->ap_hidden = b;
    } else if (strcmp(key, "wireless.wpa3") == 0 && parse_bool_val(val, &b)) {
        c->ap_wpa3 = b;
    } else if (strcmp(key, "network.lan_ip") == 0 && parse_ipv4_be(val, &ip)) {
        c->lan_ip_be = ip;
    } else if (strcmp(key, "network.lan_mask") == 0 && parse_ipv4_be(val, &ip)) {
        c->lan_mask_be = ip;
    } else if (strcmp(key, "dhcp.start") == 0 && parse_ipv4_be(val, &ip)) {
        c->dhcp_start_be = ip;
    } else if (strcmp(key, "dhcp.end") == 0 && parse_ipv4_be(val, &ip)) {
        c->dhcp_end_be = ip;
    } else if (strcmp(key, "wan.dhcp") == 0 && parse_bool_val(val, &b)) {
        c->wan_use_dhcp = b;
    } else if (strcmp(key, "wan.static_ip") == 0 && parse_ipv4_be(val, &ip)) {
        c->wan_static_ip_be = ip;
    } else if (strcmp(key, "wan.static_mask") == 0 && parse_ipv4_be(val, &ip)) {
        c->wan_static_mask_be = ip;
    } else if (strcmp(key, "wan.static_gw") == 0 && parse_ipv4_be(val, &ip)) {
        c->wan_static_gw_be = ip;
    } else if (strcmp(key, "wan.usb_skip_cdrom") == 0 && parse_bool_val(val, &b)) {
        c->usb_skip_cdrom = b;
    } else if (strcmp(key, "wan.usb_force_cfg") == 0) {
        int v = atoi(val);
        if (v < 0 || v > 16) return ESP_ERR_INVALID_ARG;
        c->usb_force_cfg_val = (uint8_t)v;
    } else if (strcmp(key, "acl.mode") == 0) {
        if (strcasecmp(val, "disabled") == 0 || strcmp(val, "0") == 0) c->acl_mode = ACL_MODE_DISABLED;
        else if (strcasecmp(val, "allow") == 0 || strcmp(val, "1") == 0) c->acl_mode = ACL_MODE_ALLOW_LIST;
        else if (strcasecmp(val, "deny") == 0 || strcmp(val, "2") == 0) c->acl_mode = ACL_MODE_DENY_LIST;
        else return ESP_ERR_INVALID_ARG;
    } else if (strcmp(key, "dns.proxy") == 0 && parse_bool_val(val, &b)) {
        c->dns_proxy_enabled = b;
    } else if (strcmp(key, "dns.upstream1") == 0 && parse_ipv4_be(val, &ip)) {
        c->upstream_dns1_be = ip;
    } else if (strcmp(key, "dns.upstream2") == 0 && parse_ipv4_be(val, &ip)) {
        c->upstream_dns2_be = ip;
    } else if (strcmp(key, "traffic.metering_enabled") == 0 && parse_bool_val(val, &b)) {
        s_staged_traffic_cfg.metering_enabled = b;
    } else if (strcmp(key, "traffic.enabled") == 0 && parse_bool_val(val, &b)) {
        s_staged_traffic_cfg.enabled = b;
    } else if (strncmp(key, "traffic.device.", 15) == 0) {
        const char *mac_start = key + 15;
        const char *suffix = strrchr(mac_start, '.');
        uint8_t mac[6];
        bool setting_limit = suffix && strcmp(suffix, ".limit_mb") == 0;
        bool setting_exempt = suffix && strcmp(suffix, ".exempt") == 0;
        unsigned long limit_mb = 0;
        if (!suffix || (!setting_limit && !setting_exempt) ||
            (size_t)(suffix - mac_start) != 17) {
            return ESP_ERR_INVALID_ARG;
        }
        char mac_str[18];
        memcpy(mac_str, mac_start, 17);
        mac_str[17] = '\0';
        if (!parse_mac_str(mac_str, mac) ||
            (setting_limit && !parse_data_limit_mb(val, &limit_mb)) ||
            (setting_exempt && !parse_bool_val(val, &b))) {
            return ESP_ERR_INVALID_ARG;
        }
        router_traffic_config_t *traffic = &s_staged_traffic_cfg;
        int slot = -1;
        bool existing = false;
        for (int i = 0; i < MAX_DATA_LIMITS; i++) {
            if (traffic->devices[i].active && memcmp(traffic->devices[i].mac, mac, 6) == 0) {
                slot = i;
                existing = true;
                break;
            }
            if (!traffic->devices[i].active && slot < 0) slot = i;
        }
        if (!existing && (setting_exempt ? b : limit_mb != 0)) {
            if (slot < 0) return ESP_ERR_NO_MEM;
            memset(&traffic->devices[slot], 0, sizeof(traffic->devices[slot]));
            memcpy(traffic->devices[slot].mac, mac, sizeof(mac));
        }
        if (slot >= 0 && (existing || (setting_exempt ? b : limit_mb != 0))) {
            data_limit_t *device = &traffic->devices[slot];
            if (setting_limit) {
                device->limit_bytes = (uint64_t)limit_mb * 1024ULL * 1024ULL;
            } else {
                device->exempt = b;
            }
            device->active = device->exempt || device->limit_bytes != 0;
            if (!device->active) memset(device, 0, sizeof(*device));
        } else if (slot >= 0 && existing) {
            memset(&traffic->devices[slot], 0, sizeof(traffic->devices[slot]));
        }
    } else if (strcmp(key, "mesh.enabled") == 0 && parse_bool_val(val, &b)) {
        c->mesh.enabled = b;
    } else if (strcmp(key, "mesh.prepared") == 0 && parse_bool_val(val, &b)) {
        c->mesh.prepared = b;
    } else if (strcmp(key, "mesh.id") == 0) {
        uint8_t id[6];
        if (!parse_mac_str(val, id)) return ESP_ERR_INVALID_ARG;
        memcpy(c->mesh.mesh_id, id, 6);
    } else if (strcmp(key, "mesh.channel") == 0) {
        int ch = atoi(val);
        if (ch < 1 || ch > 13) return ESP_ERR_INVALID_ARG;
        c->mesh.channel = (uint8_t)ch;
    } else if (strcmp(key, "mesh.max_layer") == 0) {
        int ml = atoi(val);
        if (ml < 1 || ml > 25) return ESP_ERR_INVALID_ARG;
        c->mesh.max_layer = (uint8_t)ml;
    } else if (strcmp(key, "mesh.max_conn") == 0) {
        int mc = atoi(val);
        if (mc < 1 || mc > 10) return ESP_ERR_INVALID_ARG;
        c->mesh.max_conn = (uint8_t)mc;
    } else if (strcmp(key, "mesh.topology") == 0) {
        if (strcasecmp(val, "tree") == 0) c->mesh.topology = MESH_TOPO_MODE_TREE;
        else if (strcasecmp(val, "chain") == 0) c->mesh.topology = MESH_TOPO_MODE_CHAIN;
        else return ESP_ERR_INVALID_ARG;
    } else if (strcmp(key, "mesh.ap_auth") == 0) {
        if (strcasecmp(val, "open") == 0) c->mesh.authmode = 0;
        else if (strcasecmp(val, "wpa2") == 0) c->mesh.authmode = 1;
        else if (strcasecmp(val, "wpa3") == 0) c->mesh.authmode = 2;
        else return ESP_ERR_INVALID_ARG;
    } else if (strcmp(key, "mesh.ap_pass") == 0) {
        if (strlen(val) != 0 && strlen(val) < 8) return ESP_ERR_INVALID_ARG;
        strlcpy(c->mesh.ap_pass, val, sizeof(c->mesh.ap_pass));
    } else if (strcmp(key, "mesh.fix_root") == 0 && parse_bool_val(val, &b)) {
        c->mesh.fix_root = b;
    } else if (strcmp(key, "mesh.route_table_size") == 0) {
        int rts = atoi(val);
        if (rts < 10 || rts > 300) return ESP_ERR_INVALID_ARG;
        c->mesh.route_table_size = (uint16_t)rts;
    } else if (strcmp(key, "mesh.xon_qsize") == 0) {
        int xq = atoi(val);
        if (xq < 8 || xq > 256) return ESP_ERR_INVALID_ARG;
        c->mesh.xon_qsize = (uint16_t)xq;
    } else if (strcmp(key, "mesh.router_ssid") == 0) {
        strlcpy(c->mesh.router_ssid, val, sizeof(c->mesh.router_ssid));
    } else if (strcmp(key, "mesh.router_pass") == 0) {
        strlcpy(c->mesh.router_pass, val, sizeof(c->mesh.router_pass));
    } else {
        return ESP_ERR_NOT_FOUND;
    }

    return ESP_OK;
}

void router_config_uci_dump(int (*out_fn)(void *ctx, const char *fmt, ...), void *ctx, bool staged)
{
    const router_config_t *c = staged ? &s_staged_cfg : &s_active_cfg;
    char ip1[16], ip2[16], ip3[16], ip4[16], mac[18];

    out_fn(ctx, "system.hostname='%s'\n", c->hostname);
    out_fn(ctx, "system.local_domain='%s'\n", c->local_domain);
    out_fn(ctx, "system.admin_user='%s'\n", c->admin_user);
    out_fn(ctx, "system.admin_password='********'\n");
    out_fn(ctx, "system.netcat_enabled='%d'\n", c->netcat_enabled ? 1 : 0);
    out_fn(ctx, "system.netcat_port='%u'\n", c->netcat_port);
    out_fn(ctx, "system.ota_port='%u'\n", c->ota_port);

    out_fn(ctx, "wireless.ap_ssid='%s'\n", c->ap_ssid);
    out_fn(ctx, "wireless.ap_pass='********'\n");
    out_fn(ctx, "wireless.channel='%u'\n", c->ap_channel);
    out_fn(ctx, "wireless.max_conn='%u'\n", c->ap_max_conn);
    out_fn(ctx, "wireless.hidden='%d'\n", c->ap_hidden ? 1 : 0);
    out_fn(ctx, "wireless.wpa3='%d'\n", c->ap_wpa3 ? 1 : 0);

    format_ipv4_be(c->lan_ip_be, ip1);
    format_ipv4_be(c->lan_mask_be, ip2);
    format_ipv4_be(c->dhcp_start_be, ip3);
    format_ipv4_be(c->dhcp_end_be, ip4);
    out_fn(ctx, "network.lan_ip='%s'\n", ip1);
    out_fn(ctx, "network.lan_mask='%s'\n", ip2);
    out_fn(ctx, "dhcp.start='%s'\n", ip3);
    out_fn(ctx, "dhcp.end='%s'\n", ip4);

    out_fn(ctx, "wan.dhcp='%d'\n", c->wan_use_dhcp ? 1 : 0);
    format_ipv4_be(c->wan_static_ip_be, ip1);
    format_ipv4_be(c->wan_static_mask_be, ip2);
    format_ipv4_be(c->wan_static_gw_be, ip3);
    out_fn(ctx, "wan.static_ip='%s'\n", ip1);
    out_fn(ctx, "wan.static_mask='%s'\n", ip2);
    out_fn(ctx, "wan.static_gw='%s'\n", ip3);
    out_fn(ctx, "wan.usb_skip_cdrom='%d'\n", c->usb_skip_cdrom ? 1 : 0);
    out_fn(ctx, "wan.usb_force_cfg='%u'\n", c->usb_force_cfg_val);

    const char *acl_str = c->acl_mode == ACL_MODE_ALLOW_LIST ? "allow" :
                          (c->acl_mode == ACL_MODE_DENY_LIST ? "deny" : "disabled");
    out_fn(ctx, "acl.mode='%s'\n", acl_str);

    format_ipv4_be(c->upstream_dns1_be, ip1);
    format_ipv4_be(c->upstream_dns2_be, ip2);
    out_fn(ctx, "dns.proxy='%d'\n", c->dns_proxy_enabled ? 1 : 0);
    out_fn(ctx, "dns.upstream1='%s'\n", ip1);
    out_fn(ctx, "dns.upstream2='%s'\n", ip2);

    const router_traffic_config_t *traffic = staged ? &s_staged_traffic_cfg : &s_active_traffic_cfg;
    out_fn(ctx, "traffic.metering_enabled='%d'\n", traffic->metering_enabled ? 1 : 0);
    out_fn(ctx, "traffic.enabled='%d'\n", traffic->enabled ? 1 : 0);
    for (int i = 0; i < MAX_DATA_LIMITS; i++) {
        if (!traffic->devices[i].active) continue;
        char device_mac[18];
        format_mac_str(traffic->devices[i].mac, device_mac);
        out_fn(ctx, "traffic.device.%s.limit_mb='%llu'\n", device_mac,
               (unsigned long long)(traffic->devices[i].limit_bytes / (1024ULL * 1024ULL)));
        out_fn(ctx, "traffic.device.%s.exempt='%d'\n", device_mac,
               traffic->devices[i].exempt ? 1 : 0);
    }

    format_mac_str(c->mesh.mesh_id, mac);
    out_fn(ctx, "mesh.enabled='%d'\n", c->mesh.enabled ? 1 : 0);
    out_fn(ctx, "mesh.prepared='%d'\n", c->mesh.prepared ? 1 : 0);
    out_fn(ctx, "mesh.id='%s'\n", mac);
    out_fn(ctx, "mesh.channel='%u'\n", c->mesh.channel);
    out_fn(ctx, "mesh.max_layer='%u'\n", c->mesh.max_layer);
    out_fn(ctx, "mesh.max_conn='%u'\n", c->mesh.max_conn);
    out_fn(ctx, "mesh.topology='%s'\n", c->mesh.topology == MESH_TOPO_MODE_CHAIN ? "chain" : "tree");
    out_fn(ctx, "mesh.ap_auth='%s'\n", c->mesh.authmode == 2 ? "wpa3" : (c->mesh.authmode == 1 ? "wpa2" : "open"));
    out_fn(ctx, "mesh.fix_root='%d'\n", c->mesh.fix_root ? 1 : 0);
    out_fn(ctx, "mesh.route_table_size='%u'\n", c->mesh.route_table_size);
    out_fn(ctx, "mesh.xon_qsize='%u'\n", c->mesh.xon_qsize);
}
