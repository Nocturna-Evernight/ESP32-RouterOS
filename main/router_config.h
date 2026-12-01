#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTER_CFG_MAGIC        0x53335752  /* "S3WR" */
#define ROUTER_CFG_VERSION      1

#define MAX_ACL_MACS            32
#define MAX_STATIC_LEASES       16
#define MAX_FW_RULES            24
#define MAX_PORTMAPS            16
#define MAX_DNS_BLOCKLIST       32
#define MAX_DNS_DOMAIN_LEN      48
#define MAX_DATA_LIMITS         10
#define MAX_DATA_LIMIT_MB       1048576UL

typedef enum {
    ACL_MODE_DISABLED   = 0,
    ACL_MODE_ALLOW_LIST = 1,
    ACL_MODE_DENY_LIST  = 2,
} acl_mode_t;

typedef enum {
    FW_ACTION_ACCEPT = 0,
    FW_ACTION_DROP   = 1,
    FW_ACTION_REJECT = 2,
} fw_action_t;

typedef enum {
    MESH_TOPO_MODE_TREE  = 0,
    MESH_TOPO_MODE_CHAIN = 1,
} mesh_topo_mode_t;

typedef struct {
    bool active;
    uint8_t mac[6];
    char note[16];
} acl_entry_t;

typedef struct {
    bool active;
    uint8_t mac[6];
    uint32_t ip_be; /* network byte order */
    char label[16];
} static_lease_t;

typedef struct {
    bool active;
    fw_action_t action;
    uint8_t proto;          /* 0=ANY, 1=ICMP, 6=TCP, 17=UDP */
    uint32_t src_ip_be;     /* 0 = ANY */
    uint32_t src_mask_be;
    uint32_t dst_ip_be;     /* 0 = ANY */
    uint32_t dst_mask_be;
    uint16_t dst_port_min;  /* 0 = ANY */
    uint16_t dst_port_max;
    uint32_t rate_limit_kbps; /* 0 = unlimited */
    char comment[20];
} fw_rule_t;

typedef struct {
    bool active;
    uint8_t proto;          /* 6=TCP, 17=UDP */
    uint16_t ext_port;
    uint32_t int_ip_be;
    uint16_t int_port;
    char label[16];
} portmap_rule_t;

typedef struct {
    bool active;
    char domain[MAX_DNS_DOMAIN_LEN];
} dns_block_entry_t;

typedef struct {
    bool active;
    bool exempt;
    uint8_t mac[6];
    uint64_t limit_bytes;
} data_limit_t;

typedef struct {
    bool metering_enabled;
    bool enabled;
    data_limit_t devices[MAX_DATA_LIMITS];
    uint32_t crc32;
} router_traffic_config_t;

typedef struct {
    bool enabled;           /* true = boot/run as ESP-WIFI-MESH Root Host */
    bool prepared;          /* true = mesh configuration validated & staged */
    uint8_t mesh_id[6];
    uint8_t channel;
    uint8_t max_layer;
    uint8_t max_conn;
    mesh_topo_mode_t topology;
    uint8_t authmode;       /* 0=OPEN, 1=WPA2_PSK, 2=WPA3_PSK */
    char ap_pass[64];
    bool fix_root;
    bool allow_channel_switch;
    uint16_t route_table_size;
    uint16_t xon_qsize;
    char router_ssid[33];   /* optional STA fallback SSID if USB WAN disconnected */
    char router_pass[64];
} mesh_host_cfg_t;

typedef struct {
    uint32_t magic;
    uint32_t version;

    /* System & Terminal Access */
    char hostname[32];
    char local_domain[32];
    char admin_user[24];
    uint8_t pass_salt[16];
    uint8_t pass_hash[32];  /* SHA-256(salt || password) */
    bool netcat_enabled;
    uint16_t netcat_port;
    uint16_t ota_port;

    /* Wi-Fi SoftAP */
    char ap_ssid[33];
    char ap_pass[64];
    uint8_t ap_channel;
    uint8_t ap_max_conn;
    bool ap_hidden;
    bool ap_wpa3;

    /* LAN & DHCP */
    uint32_t lan_ip_be;
    uint32_t lan_mask_be;
    uint32_t dhcp_start_be;
    uint32_t dhcp_end_be;
    static_lease_t static_leases[MAX_STATIC_LEASES];

    /* WAN USB CDC-ECM */
    bool wan_use_dhcp;
    uint32_t wan_static_ip_be;
    uint32_t wan_static_mask_be;
    uint32_t wan_static_gw_be;
    bool usb_skip_cdrom;        /* Bypass Windows CD-ROM / Zero-CD mode immediately */
    uint8_t usb_force_cfg_val;  /* 0 = auto-discover CDC-ECM config, >0 = explicit bConfigurationValue */

    /* MAC Filtering (L2 ACL) */
    acl_mode_t acl_mode;
    acl_entry_t acl_list[MAX_ACL_MACS];

    /* L3 Firewall & Portmap */
    fw_rule_t fw_rules[MAX_FW_RULES];
    portmap_rule_t portmaps[MAX_PORTMAPS];

    /* DNS Forwarder & Adblock */
    bool dns_proxy_enabled;
    uint32_t upstream_dns1_be;
    uint32_t upstream_dns2_be;
    dns_block_entry_t dns_blocklist[MAX_DNS_BLOCKLIST];

    /* Mesh Network Host Config */
    mesh_host_cfg_t mesh;

    uint32_t crc32;
} router_config_t;

esp_err_t router_config_init(void);
const router_config_t *router_config_active(void);
router_config_t *router_config_staged(void);
const router_traffic_config_t *router_traffic_config_active(void);
router_traffic_config_t *router_traffic_config_staged(void);

esp_err_t router_config_commit(void);
void router_config_revert(void);
esp_err_t router_config_reset_defaults(void);

/* Credential helpers (salted SHA-256 via mbedTLS) */
void router_config_set_password(router_config_t *cfg, const char *plain_pass);
bool router_config_verify_password(const router_config_t *cfg, const char *plain_pass);

/* Key-value UCI interface */
esp_err_t router_config_uci_set(const char *key, const char *val);
void router_config_uci_dump(int (*out_fn)(void *ctx, const char *fmt, ...), void *ctx, bool staged);

/* Formatting helpers */
bool parse_mac_str(const char *str, uint8_t out_mac[6]);
void format_mac_str(const uint8_t mac[6], char out_str[18]);
bool parse_ipv4_be(const char *str, uint32_t *out_be);
void format_ipv4_be(uint32_t ip_be, char out_str[16]);

#ifdef __cplusplus
}
#endif
