#include "wifi_router_nat.h"
#include "usb_cdc_ecm_wan.h"

#include <string.h>
#include <stdio.h>
#include "lwip/sockets.h"

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_timer.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_sntp.h"
#include "tailscale_router.h"

#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/ip_addr.h"
#include "lwip/lwip_napt.h"
#include "apps/dhcpserver/dhcpserver.h"
#include "netif/etharp.h"

static const char *TAG = "wifi_nat";

#define MAX_TRACKED_STAS 10

static void sntp_sync_cb(struct timeval *tv)
{
    /* PHT = Philippine Standard Time, UTC+8 (no DST) */
    setenv("TZ", "PHT-8", 1);
    tzset();

    char buf[32];
    struct tm timeinfo;
    localtime_r(&tv->tv_sec, &timeinfo);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S PHT", &timeinfo);
    ESP_LOGI(TAG, "SNTP sync OK - %s", buf);
}

static esp_netif_t *s_ap_netif = NULL;
static netif_input_fn s_orig_ap_input = NULL;
static netif_linkoutput_fn s_orig_ap_linkoutput = NULL;
static bool s_napt_enabled = false;
static uint32_t s_napt_ip_be = 0;

static router_sta_info_t s_stas[MAX_TRACKED_STAS];
static SemaphoreHandle_t s_sta_mux = NULL;

typedef struct {
    uint64_t packets;
    uint64_t bytes;
    int64_t last_refill_us;
    double tokens_bytes;
} fw_runtime_t;

static fw_runtime_t s_fw_rt[MAX_FW_RULES];

static bool account_station_traffic(const uint8_t mac[6], uint64_t bytes, bool from_client)
{
    if (!router_traffic_config_active()->metering_enabled) return true;
    if (!s_sta_mux || xSemaphoreTake(s_sta_mux, portMAX_DELAY) != pdTRUE) {
        return false;
    }

    bool allowed = true;
    for (int i = 0; i < MAX_TRACKED_STAS; i++) {
        router_sta_info_t *sta = &s_stas[i];
        if (!sta->connected || memcmp(sta->mac, mac, 6) != 0) continue;

        const router_traffic_config_t *traffic = router_traffic_config_active();
        const data_limit_t *limit = NULL;
        for (int d = 0; d < MAX_DATA_LIMITS; d++) {
            if (traffic->devices[d].active &&
                memcmp(traffic->devices[d].mac, mac, 6) == 0) {
                limit = &traffic->devices[d];
                break;
            }
        }

        if (traffic->metering_enabled && traffic->enabled &&
            limit && !limit->exempt && limit->limit_bytes > 0 &&
            (sta->usage_bytes >= limit->limit_bytes ||
             bytes > limit->limit_bytes - sta->usage_bytes)) {
            allowed = false;
        } else {
            sta->usage_bytes += bytes;
            if (from_client) {
                sta->rx_packets++;
                sta->rx_bytes += bytes;
            } else {
                sta->tx_bytes += bytes;
            }
        }
        break;
    }

    xSemaphoreGive(s_sta_mux);
    return allowed;
}

/* ---------- MAC ACL Evaluation ---------- */
static bool is_mac_permitted(const router_config_t *cfg, const uint8_t mac[6])
{
    if (cfg->acl_mode == ACL_MODE_DISABLED) {
        return true;
    }

    bool matched = false;
    for (int i = 0; i < MAX_ACL_MACS; i++) {
        if (cfg->acl_list[i].active && memcmp(cfg->acl_list[i].mac, mac, 6) == 0) {
            matched = true;
            break;
        }
    }

    if (cfg->acl_mode == ACL_MODE_ALLOW_LIST) {
        return matched;
    }
    /* ACL_MODE_DENY_LIST */
    return !matched;
}

/* ---------- Real L2/L3 LwIP Packet Inspection & QoS Hook ---------- */
static err_t router_ap_netif_input_hook(struct pbuf *p, struct netif *inp)
{
    if (!p || p->len < 14) {
        return s_orig_ap_input ? s_orig_ap_input(p, inp) : ERR_ARG;
    }

    const router_config_t *cfg = router_config_active();
    const uint8_t *frame = (const uint8_t *)p->payload;
    const uint8_t *src_mac = frame + 6;
    uint16_t eth_type = ((uint16_t)frame[12] << 8) | frame[13];

    /* 1. L2 MAC ACL Enforcement on every incoming Wi-Fi frame */
    if (!is_mac_permitted(cfg, src_mac)) {
        pbuf_free(p);
        return ERR_OK;
    }

    if (!account_station_traffic(src_mac, p->tot_len, true)) {
        pbuf_free(p);
        return ERR_OK;
    }

    /* 2. L3 IPv4 Firewall Rules & Token-Bucket Rate Limiter */
    if (eth_type == 0x0800 && p->len >= 14 + 20) {
        const uint8_t *ip = frame + 14;
        uint8_t ihl = (ip[0] & 0x0F) * 4;
        if (ihl >= 20 && p->len >= 14 + ihl) {
            uint8_t proto = ip[9];
            uint32_t src_ip_be, dst_ip_be;
            memcpy(&src_ip_be, ip + 12, 4);
            memcpy(&dst_ip_be, ip + 16, 4);

            uint16_t dst_port = 0;
            if ((proto == 6 || proto == 17) && p->len >= 14 + ihl + 4) {
                const uint8_t *l4 = ip + ihl;
                dst_port = ((uint16_t)l4[2] << 8) | l4[3];
            }

            /* Never block router management Netcat shell port to LAN IP */
            bool is_mgmt_local = (dst_ip_be == cfg->lan_ip_be) &&
                                 (proto == 6 && dst_port == cfg->netcat_port);

            if (!is_mgmt_local) {
                for (int r = 0; r < MAX_FW_RULES; r++) {
                    const fw_rule_t *rule = &cfg->fw_rules[r];
                    if (!rule->active) continue;

                    if (rule->proto != 0 && rule->proto != proto) continue;
                    if (rule->src_mask_be != 0 &&
                        (src_ip_be & rule->src_mask_be) != (rule->src_ip_be & rule->src_mask_be)) {
                        continue;
                    }
                    if (rule->dst_mask_be != 0 &&
                        (dst_ip_be & rule->dst_mask_be) != (rule->dst_ip_be & rule->dst_mask_be)) {
                        continue;
                    }
                    if (rule->dst_port_min != 0) {
                        uint16_t max_p = rule->dst_port_max ? rule->dst_port_max : rule->dst_port_min;
                        if (dst_port < rule->dst_port_min || dst_port > max_p) continue;
                    }

                    /* Matched rule */
                    s_fw_rt[r].packets++;
                    s_fw_rt[r].bytes += p->tot_len;

                    if (rule->action == FW_ACTION_DROP || rule->action == FW_ACTION_REJECT) {
                        pbuf_free(p);
                        return ERR_OK;
                    }

                    if (rule->rate_limit_kbps > 0) {
                        int64_t now = esp_timer_get_time();
                        if (s_fw_rt[r].last_refill_us == 0) {
                            s_fw_rt[r].last_refill_us = now;
                            s_fw_rt[r].tokens_bytes = (double)(rule->rate_limit_kbps * 125);
                        } else {
                            double elapsed_s = (double)(now - s_fw_rt[r].last_refill_us) / 1000000.0;
                            s_fw_rt[r].last_refill_us = now;
                            double max_burst = (double)(rule->rate_limit_kbps * 250); /* 2s burst */
                            s_fw_rt[r].tokens_bytes += elapsed_s * (double)(rule->rate_limit_kbps * 125);
                            if (s_fw_rt[r].tokens_bytes > max_burst) {
                                s_fw_rt[r].tokens_bytes = max_burst;
                            }
                        }

                        if (s_fw_rt[r].tokens_bytes < (double)p->tot_len) {
                            pbuf_free(p);
                            return ERR_OK;
                        }
                        s_fw_rt[r].tokens_bytes -= (double)p->tot_len;
                    }

                    if (rule->action == FW_ACTION_ACCEPT) {
                        break;
                    }
                }
            }
        }
    }

    return s_orig_ap_input ? s_orig_ap_input(p, inp) : ERR_ARG;
}

static err_t router_ap_netif_linkoutput_hook(struct netif *netif, struct pbuf *p)
{
    uint8_t dst_mac[6];
    if (p && p->tot_len >= sizeof(dst_mac) &&
        pbuf_copy_partial(p, dst_mac, sizeof(dst_mac), 0) == sizeof(dst_mac) &&
        !account_station_traffic(dst_mac, p->tot_len, false)) {
        return ERR_OK;
    }

    return s_orig_ap_linkoutput ? s_orig_ap_linkoutput(netif, p) : ERR_IF;
}

static void attach_ap_netif_hook(void)
{
    if (!s_ap_netif) return;
    struct netif *lwip_if = (struct netif *)esp_netif_get_netif_impl(s_ap_netif);
    if (lwip_if && lwip_if->input != router_ap_netif_input_hook) {
        s_orig_ap_input = lwip_if->input;
        lwip_if->input = router_ap_netif_input_hook;
        ESP_LOGI(TAG, "Attached L2/L3 firewall & QoS packet filter hook to AP netif");
    }
    if (lwip_if && lwip_if->linkoutput != router_ap_netif_linkoutput_hook) {
        s_orig_ap_linkoutput = lwip_if->linkoutput;
        lwip_if->linkoutput = router_ap_netif_linkoutput_hook;
        ESP_LOGI(TAG, "Attached per-station download meter and quota filter to AP netif");
    }
}

/* ---------- Wi-Fi & IP Event Handlers ---------- */
static void wifi_ap_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_AP_START) {
        attach_ap_netif_hook();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t *ev = (wifi_event_ap_staconnected_t *)data;
        char mac_s[18];
        format_mac_str(ev->mac, mac_s);

        if (!is_mac_permitted(router_config_active(), ev->mac)) {
            ESP_LOGW(TAG, "ACL blocked MAC %s (aid=%u), deauthenticating immediately", mac_s, ev->aid);
            esp_wifi_deauth_sta(ev->aid);
            return;
        }

        if (xSemaphoreTake(s_sta_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
            int slot = -1;
            for (int i = 0; i < MAX_TRACKED_STAS; i++) {
                if (s_stas[i].connected && memcmp(s_stas[i].mac, ev->mac, 6) == 0) {
                    slot = i;
                    break;
                }
                if (!s_stas[i].connected && slot < 0) slot = i;
            }
            if (slot >= 0) {
                memset(&s_stas[slot], 0, sizeof(s_stas[slot]));
                s_stas[slot].connected = true;
                memcpy(s_stas[slot].mac, ev->mac, 6);
                s_stas[slot].aid = ev->aid;
                s_stas[slot].connected_at_us = esp_timer_get_time();
            }
            xSemaphoreGive(s_sta_mux);
        }
        ESP_LOGI(TAG, "Station connected: %s (aid=%u)", mac_s, ev->aid);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
        wifi_event_ap_stadisconnected_t *ev = (wifi_event_ap_stadisconnected_t *)data;
        if (xSemaphoreTake(s_sta_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
            for (int i = 0; i < MAX_TRACKED_STAS; i++) {
                if (s_stas[i].connected && memcmp(s_stas[i].mac, ev->mac, 6) == 0) {
                    s_stas[i].connected = false;
                }
            }
            xSemaphoreGive(s_sta_mux);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_ASSIGNED_IP_TO_CLIENT) {
        ip_event_assigned_ip_to_client_t *ev = (ip_event_assigned_ip_to_client_t *)data;
        if (xSemaphoreTake(s_sta_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
            for (int i = 0; i < MAX_TRACKED_STAS; i++) {
                if (s_stas[i].connected && memcmp(s_stas[i].mac, ev->mac, 6) == 0) {
                    s_stas[i].ip_be = ev->ip.addr;
                }
            }
            xSemaphoreGive(s_sta_mux);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        /* Re-apply port forwards whenever USB WAN acquires/changes IP */
        wifi_router_nat_apply_portmaps();
        tailscale_router_refresh_routes();
        /* Start SNTP so mbedTLS certificate date validation works correctly */
        if (esp_sntp_enabled()) {
            esp_sntp_restart();
        } else {
            esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
            esp_sntp_setservername(0, "pool.ntp.org");
            esp_sntp_set_time_sync_notification_cb(sntp_sync_cb);
            esp_sntp_init();
        }
        ESP_LOGI(TAG, "SNTP sync started after WAN IP acquired");
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_LOST_IP) {
        wifi_router_nat_apply_portmaps();
    }
}

void wifi_router_nat_enforce_acl(void)
{
    const router_config_t *cfg = router_config_active();
    if (xSemaphoreTake(s_sta_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        for (int i = 0; i < MAX_TRACKED_STAS; i++) {
            if (s_stas[i].connected && !is_mac_permitted(cfg, s_stas[i].mac)) {
                char mac_s[18];
                format_mac_str(s_stas[i].mac, mac_s);
                ESP_LOGW(TAG, "ACL enforcement kicking connected MAC %s (aid=%u)", mac_s, s_stas[i].aid);
                esp_wifi_deauth_sta(s_stas[i].aid);
                s_stas[i].connected = false;
            }
        }
        xSemaphoreGive(s_sta_mux);
    }
}

void wifi_router_nat_apply_portmaps(void)
{
    const router_config_t *cfg = router_config_active();
    usb_wan_status_t wan;
    usb_cdc_ecm_wan_get_status(&wan);
    if (!wan.has_ip || wan.ip_be == 0) return;

    for (int i = 0; i < MAX_PORTMAPS; i++) {
        const portmap_rule_t *pm = &cfg->portmaps[i];
        if (!pm->active) continue;
        ip_portmap_remove(pm->proto, pm->ext_port);
        int ok = ip_portmap_add(pm->proto, wan.ip_be, pm->ext_port, pm->int_ip_be, pm->int_port);
        ESP_LOGI(TAG, "Portmap %s :%u -> %u (%s)",
                 pm->proto == 6 ? "TCP" : "UDP", pm->ext_port, pm->int_port, ok ? "OK" : "FAIL");
    }
}

esp_err_t wifi_router_nat_apply_config(void)
{
    const router_config_t *cfg = router_config_active();
    if (!s_ap_netif) return ESP_ERR_INVALID_STATE;

    /* Disable previous NAPT entry if LAN IP changed */
    if (s_napt_enabled && s_napt_ip_be != cfg->lan_ip_be) {
        ip_napt_enable(s_napt_ip_be, 0);
        s_napt_enabled = false;
    }

    esp_netif_dhcps_stop(s_ap_netif);

    esp_netif_ip_info_t ip_info = {
        .ip.addr = cfg->lan_ip_be,
        .netmask.addr = cfg->lan_mask_be,
        .gw.addr = cfg->lan_ip_be,
    };
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_ap_netif, &ip_info));

    esp_err_t hostname_err = esp_netif_set_hostname(s_ap_netif, cfg->hostname);
    if (hostname_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to configure LAN network hostname: %s",
                 esp_err_to_name(hostname_err));
        return hostname_err;
    }
    
    /* Configure DHCP Offer DNS Option 6 */
    uint8_t dhcps_offer_dns = 0x02; /* OFFER_DNS */
    esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER,
                           &dhcps_offer_dns, sizeof(dhcps_offer_dns));

    esp_netif_dns_info_t dns = {0};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = cfg->dns_proxy_enabled ? cfg->lan_ip_be : cfg->upstream_dns1_be;
    esp_err_t dns_err = esp_netif_set_dns_info(s_ap_netif, ESP_NETIF_DNS_MAIN, &dns);
    if (dns_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to configure primary DHCP DNS server: %s", esp_err_to_name(dns_err));
        return dns_err;
    }

    esp_netif_dns_info_t dns_backup = {0};
    dns_backup.ip.type = ESP_IPADDR_TYPE_V4;
    dns_backup.ip.u_addr.ip4.addr = cfg->dns_proxy_enabled ? cfg->lan_ip_be :
        (cfg->upstream_dns2_be != 0 ? cfg->upstream_dns2_be : dns.ip.u_addr.ip4.addr);
    dns_err = esp_netif_set_dns_info(s_ap_netif, ESP_NETIF_DNS_BACKUP, &dns_backup);
    if (dns_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to configure backup DHCP DNS server: %s", esp_err_to_name(dns_err));
        return dns_err;
    }

    dhcps_lease_t lease = {
        .enable = cfg->dhcp_start_be != 0 && cfg->dhcp_end_be != 0,
        .start_ip.addr = cfg->dhcp_start_be,
        .end_ip.addr = cfg->dhcp_end_be,
    };
    esp_err_t lease_err = esp_netif_dhcps_option(
        s_ap_netif, ESP_NETIF_OP_SET, ESP_NETIF_REQUESTED_IP_ADDRESS,
        &lease, sizeof(lease));
    if (lease_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to apply DHCP pool: %s", esp_err_to_name(lease_err));
        return lease_err;
    }

    esp_err_t dhcps_err = esp_netif_dhcps_start(s_ap_netif);
    if (dhcps_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start LAN DHCP server: %s", esp_err_to_name(dhcps_err));
        return dhcps_err;
    }

    /* If not in Mesh Root Host mode, run standard SoftAP router */
    if (!cfg->mesh.enabled) {
        wifi_config_t ap_cfg = {0};
        size_t ssid_len = strnlen(cfg->ap_ssid, sizeof(ap_cfg.ap.ssid));
        memcpy(ap_cfg.ap.ssid, cfg->ap_ssid, ssid_len);
        ap_cfg.ap.ssid_len = (uint8_t)ssid_len;
        ap_cfg.ap.channel = cfg->ap_channel;
        ap_cfg.ap.max_connection = cfg->ap_max_conn;
        ap_cfg.ap.ssid_hidden = cfg->ap_hidden ? 1 : 0;

        if (strlen(cfg->ap_pass) == 0) {
            ap_cfg.ap.authmode = WIFI_AUTH_OPEN;
        } else {
            strlcpy((char *)ap_cfg.ap.password, cfg->ap_pass, sizeof(ap_cfg.ap.password));
            ap_cfg.ap.authmode = cfg->ap_wpa3 ? WIFI_AUTH_WPA3_PSK : WIFI_AUTH_WPA2_PSK;
        }

        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
        esp_wifi_start();
    }

    attach_ap_netif_hook();

    if (!s_napt_enabled) {
        ip_napt_enable(cfg->lan_ip_be, 1);
        s_napt_ip_be = cfg->lan_ip_be;
        s_napt_enabled = true;
        ESP_LOGI(TAG, "LwIP IPv4 NAPT enabled on SoftAP");
    }

    wifi_router_nat_enforce_acl();
    wifi_router_nat_apply_portmaps();
    return ESP_OK;
}

esp_err_t wifi_router_nat_init(void)
{
    s_sta_mux = xSemaphoreCreateMutex();
    s_ap_netif = esp_netif_create_default_wifi_ap();
    if (!s_ap_netif) return ESP_FAIL;

    wifi_init_config_t wic = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wic));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_ap_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, &wifi_ap_event_handler, NULL));

    return wifi_router_nat_apply_config();
}

esp_netif_t *wifi_router_get_ap_netif(void)
{
    return s_ap_netif;
}

int wifi_router_get_clients(router_sta_info_t *out_list, int max_count)
{
    wifi_sta_list_t wifi_list = {0};
    esp_wifi_ap_get_sta_list(&wifi_list);

    int count = 0;
    if (xSemaphoreTake(s_sta_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
        for (int i = 0; i < MAX_TRACKED_STAS && count < max_count; i++) {
            if (!s_stas[i].connected) continue;
            for (int w = 0; w < wifi_list.num; w++) {
                if (memcmp(wifi_list.sta[w].mac, s_stas[i].mac, 6) == 0) {
                    s_stas[i].rssi = wifi_list.sta[w].rssi;
                    break;
                }
            }
            out_list[count++] = s_stas[i];
        }
        xSemaphoreGive(s_sta_mux);
    }
    return count;
}

void wifi_router_get_fw_stats(int rule_idx, fw_rule_stats_t *out_stats)
{
    if (!out_stats || rule_idx < 0 || rule_idx >= MAX_FW_RULES) return;
    out_stats->packets = s_fw_rt[rule_idx].packets;
    out_stats->bytes = s_fw_rt[rule_idx].bytes;
}

void wifi_router_reset_fw_stats(void)
{
    memset(s_fw_rt, 0, sizeof(s_fw_rt));
}

esp_err_t wifi_router_send_wol(const uint8_t mac[6])
{
    uint8_t pkt[102];
    memset(pkt, 0xFF, 6);
    for (int i = 0; i < 16; i++) {
        memcpy(pkt + 6 + (i * 6), mac, 6);
    }

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) return ESP_FAIL;

    int bcast = 1;
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port = htons(9),
        .sin_addr.s_addr = htonl(INADDR_BROADCAST),
    };

    ssize_t sent = sendto(sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&dest, sizeof(dest));
    close(sock);
    return (sent == sizeof(pkt)) ? ESP_OK : ESP_FAIL;
}
