#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_netif.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    USB_WAN_STATE_DISCONNECTED = 0,
    USB_WAN_STATE_ENUMERATING,
    USB_WAN_STATE_EJECTING_CDROM,
    USB_WAN_STATE_ECM_BOUND,
    USB_WAN_STATE_LINK_UP,
} usb_wan_state_t;

typedef struct {
    usb_wan_state_t state;
    uint16_t vid;
    uint16_t pid;
    uint8_t active_cfg;
    uint8_t num_configs;
    uint8_t mac[6];
    bool link_up;
    bool has_ip;
    uint32_t ip_be;
    uint32_t mask_be;
    uint32_t gw_be;
    uint32_t dns1_be;
    uint32_t rx_packets;
    uint32_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint32_t cdrom_bypasses;
    uint32_t scsi_ejects;
    uint32_t rx_errors;
    uint32_t tx_errors;
} usb_wan_status_t;

esp_err_t usb_cdc_ecm_wan_init(void);
esp_netif_t *usb_cdc_ecm_wan_get_netif(void);
void usb_cdc_ecm_wan_get_status(usb_wan_status_t *out_status);
esp_err_t usb_cdc_ecm_wan_force_eject_and_rebind(void);

#ifdef __cplusplus
}
#endif
