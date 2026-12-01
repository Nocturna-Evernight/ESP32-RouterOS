#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_netif.h"
#include "router_config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool connected;
    uint8_t mac[6];
    uint16_t aid;
    uint32_t ip_be;
    int8_t rssi;
    uint32_t rx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t usage_bytes;
    uint64_t connected_at_us;
} router_sta_info_t;

typedef struct {
    uint64_t packets;
    uint64_t bytes;
} fw_rule_stats_t;

esp_err_t wifi_router_nat_init(void);
esp_err_t wifi_router_nat_apply_config(void);
void wifi_router_nat_enforce_acl(void);
void wifi_router_nat_apply_portmaps(void);

esp_netif_t *wifi_router_get_ap_netif(void);
int wifi_router_get_clients(router_sta_info_t *out_list, int max_count);
void wifi_router_get_fw_stats(int rule_idx, fw_rule_stats_t *out_stats);
void wifi_router_reset_fw_stats(void);

esp_err_t wifi_router_send_wol(const uint8_t mac[6]);

#ifdef __cplusplus
}
#endif
