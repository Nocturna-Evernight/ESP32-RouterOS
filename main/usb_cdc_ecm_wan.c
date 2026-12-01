#include "usb_cdc_ecm_wan.h"
#include "router_config.h"
#include "wifi_router_nat.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/event_groups.h"

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "driver/gpio.h"
#include "usb/usb_host.h"
#include "lwip/lwip_napt.h"
#include "esp_netif_net_stack.h"

static const char *TAG = "usb_ecm_wan";

/* USB Standard & Class Constants */
#define USB_CLASS_COMM              0x02
#define USB_SUBCLASS_ECM            0x06
#define USB_CLASS_MSC               0x08
#define USB_SUBCLASS_SCSI           0x06
#define USB_PROTO_BOT               0x50

#define CDC_CS_INTERFACE            0x24
#define CDC_SUBTYPE_UNION           0x06
#define CDC_SUBTYPE_ETHERNET        0x0F

#define CDC_REQ_SET_ETH_PKT_FILTER  0x43
#define CDC_ETH_PKT_TYPE_PROMISC    (1 << 0)
#define CDC_ETH_PKT_TYPE_ALL_MCAST  (1 << 1)
#define CDC_ETH_PKT_TYPE_DIRECTED   (1 << 2)
#define CDC_ETH_PKT_TYPE_BROADCAST  (1 << 3)

#define CDC_NOTIFY_NETWORK_CONN     0x00
#define CDC_NOTIFY_SPEED_CHANGE     0x2A

#define ECM_RX_BUF_SIZE             2048
#define ECM_TX_BUF_SIZE             1600
#define ECM_RX_POOL_COUNT           4
#define CTRL_TIMEOUT_MS             2000

typedef struct {
    bool valid;
    uint16_t vid;
    uint16_t pid;
    uint8_t ecm_cfg_val;
} vid_pid_cfg_cache_t;

static vid_pid_cfg_cache_t s_cfg_cache[8];
static usb_wan_status_t s_status = { .state = USB_WAN_STATE_DISCONNECTED };
static SemaphoreHandle_t s_status_mux = NULL;
static SemaphoreHandle_t s_ctrl_sem = NULL;
static usb_transfer_t *s_ctrl_xfer = NULL;
static bool s_ctrl_xfer_inflight = false;

static usb_host_client_handle_t s_client_hdl = NULL;
static usb_device_handle_t s_dev_hdl = NULL;
static esp_netif_t *s_wan_netif = NULL;

static volatile bool s_rebind_requested = false;
static volatile bool s_device_connected = false;
static volatile uint8_t s_pending_dev_addr = 0;

static uint8_t s_comm_iface = 0;
static uint8_t s_data_iface = 0;
static uint8_t s_data_alt = 0;
static uint8_t s_ep_int_in = 0;
static uint16_t s_ep_int_mps = 16;
static uint8_t s_ep_bulk_in = 0;
static uint8_t s_ep_bulk_out = 0;
static uint16_t s_ep_bulk_out_mps = 64;

static usb_transfer_t *s_rx_xfers[ECM_RX_POOL_COUNT] = {0};
static usb_transfer_t *s_tx_xfer = NULL;
static usb_transfer_t *s_int_xfer = NULL;
static SemaphoreHandle_t s_tx_sem = NULL;

/* ---------- Helper: VID/PID Config Cache ---------- */
static uint8_t cache_lookup_ecm_cfg(uint16_t vid, uint16_t pid)
{
    for (int i = 0; i < 8; i++) {
        if (s_cfg_cache[i].valid && s_cfg_cache[i].vid == vid && s_cfg_cache[i].pid == pid) {
            return s_cfg_cache[i].ecm_cfg_val;
        }
    }
    return 0;
}

static void cache_store_ecm_cfg(uint16_t vid, uint16_t pid, uint8_t cfg_val)
{
    for (int i = 0; i < 8; i++) {
        if (s_cfg_cache[i].valid && s_cfg_cache[i].vid == vid && s_cfg_cache[i].pid == pid) {
            s_cfg_cache[i].ecm_cfg_val = cfg_val;
            return;
        }
    }
    for (int i = 0; i < 8; i++) {
        if (!s_cfg_cache[i].valid) {
            s_cfg_cache[i].valid = true;
            s_cfg_cache[i].vid = vid;
            s_cfg_cache[i].pid = pid;
            s_cfg_cache[i].ecm_cfg_val = cfg_val;
            return;
        }
    }
}

/*
 * Known dual-mode USB-C Ethernet VIDs (Realtek RTL8152/8153/8156, ASIX AX88179/AX88772,
 * Microchip LAN7500/7800, Davicom) where Config 1 is vendor/RNDIS/CD-ROM and Config 2 is CDC-ECM.
 */
static bool is_known_dual_mode_eth(uint16_t vid, uint16_t pid)
{
    (void)pid;
    switch (vid) {
        case 0x0bda: /* Realtek */
        case 0x0b95: /* ASIX */
        case 0x0424: /* Microchip / SMSC */
        case 0x0fe6: /* Kontron / Davicom */
        case 0x2357: /* TP-Link UE300/UE200 */
        case 0x2001: /* D-Link */
        case 0x13b1: /* Linksys */
            return true;
        default:
            return false;
    }
}

/*
 * Enumeration filter callback invoked by ESP-IDF USB Host BEFORE SET_CONFIGURATION.
 * Forces CDC-ECM configuration immediately so the dongle never enters CD-ROM / RNDIS mode.
 */
static bool usb_enum_filter_cb(const usb_device_desc_t *dev_desc, uint8_t *bConfigurationValue)
{
    const router_config_t *cfg = router_config_active();
    if (!cfg->usb_skip_cdrom) {
        return true;
    }

    if (cfg->usb_force_cfg_val > 0 && cfg->usb_force_cfg_val <= dev_desc->bNumConfigurations) {
        *bConfigurationValue = cfg->usb_force_cfg_val;
        ESP_LOGI(TAG, "Enum filter: forcing explicit bConfigurationValue=%u for %04x:%04x",
                 *bConfigurationValue, dev_desc->idVendor, dev_desc->idProduct);
        return true;
    }

    uint8_t cached = cache_lookup_ecm_cfg(dev_desc->idVendor, dev_desc->idProduct);
    if (cached > 0 && cached <= dev_desc->bNumConfigurations) {
        *bConfigurationValue = cached;
        ESP_LOGI(TAG, "Enum filter: selecting cached CDC-ECM cfg=%u for %04x:%04x",
                 cached, dev_desc->idVendor, dev_desc->idProduct);
        return true;
    }

    if (dev_desc->bNumConfigurations >= 2 && is_known_dual_mode_eth(dev_desc->idVendor, dev_desc->idProduct)) {
        *bConfigurationValue = 2;
        ESP_LOGI(TAG, "Enum filter: dual-mode eth %04x:%04x (%u cfgs), skipping cfg 1 -> forcing cfg 2",
                 dev_desc->idVendor, dev_desc->idProduct, dev_desc->bNumConfigurations);
    }

    return true;
}

/* ---------- Synchronous Control Transfer Helper ---------- */
static void ctrl_xfer_cb(usb_transfer_t *transfer)
{
    (void)transfer;
    s_ctrl_xfer_inflight = false;
    xSemaphoreGive(s_ctrl_sem);
}

static esp_err_t submit_ctrl_sync(uint8_t bmRequestType, uint8_t bRequest,
                                  uint16_t wValue, uint16_t wIndex,
                                  void *data, uint16_t wLength, bool dir_in)
{
    if (!s_client_hdl || !s_dev_hdl || !s_ctrl_xfer) return ESP_ERR_INVALID_STATE;
    if (s_ctrl_xfer_inflight) return ESP_ERR_INVALID_STATE;
    if (sizeof(usb_setup_packet_t) + wLength > s_ctrl_xfer->data_buffer_size) {
        return ESP_ERR_NO_MEM;
    }

    usb_setup_packet_t *setup = (usb_setup_packet_t *)s_ctrl_xfer->data_buffer;
    setup->bmRequestType = bmRequestType;
    setup->bRequest = bRequest;
    setup->wValue = wValue;
    setup->wIndex = wIndex;
    setup->wLength = wLength;

    if (!dir_in && data && wLength > 0) {
        memcpy(s_ctrl_xfer->data_buffer + sizeof(usb_setup_packet_t), data, wLength);
    }

    s_ctrl_xfer->device_handle = s_dev_hdl;
    s_ctrl_xfer->bEndpointAddress = 0;
    s_ctrl_xfer->num_bytes = sizeof(usb_setup_packet_t) + wLength;
    s_ctrl_xfer->callback = ctrl_xfer_cb;
    s_ctrl_xfer->context = NULL;

    xSemaphoreTake(s_ctrl_sem, 0);
    esp_err_t err = usb_host_transfer_submit_control(s_client_hdl, s_ctrl_xfer);
    if (err != ESP_OK) return err;
    s_ctrl_xfer_inflight = true;

    TickType_t timeout_ticks = pdMS_TO_TICKS(CTRL_TIMEOUT_MS);
    TickType_t start_ticks = xTaskGetTickCount();
    while (xSemaphoreTake(s_ctrl_sem, 0) != pdTRUE) {
        TickType_t elapsed_ticks = xTaskGetTickCount() - start_ticks;
        if (elapsed_ticks >= timeout_ticks) {
            return ESP_ERR_TIMEOUT;
        }

        TickType_t wait_ticks = pdMS_TO_TICKS(20);
        if (wait_ticks == 0) wait_ticks = 1;
        TickType_t remaining_ticks = timeout_ticks - elapsed_ticks;
        if (wait_ticks > remaining_ticks) wait_ticks = remaining_ticks;

        err = usb_host_client_handle_events(s_client_hdl, wait_ticks);
        if (err != ESP_OK && err != ESP_ERR_TIMEOUT) {
            return err;
        }
    }
    if (s_ctrl_xfer->status != USB_TRANSFER_STATUS_COMPLETED) {
        return ESP_FAIL;
    }
    if (dir_in && data && wLength > 0) {
        size_t copy_len = s_ctrl_xfer->actual_num_bytes > sizeof(usb_setup_packet_t)
                              ? s_ctrl_xfer->actual_num_bytes - sizeof(usb_setup_packet_t)
                              : 0;
        if (copy_len > wLength) copy_len = wLength;
        memcpy(data, s_ctrl_xfer->data_buffer + sizeof(usb_setup_packet_t), copy_len);
    }
    return ESP_OK;
}

/* ---------- Descriptor Parser for CDC-ECM & MSC ---------- */
typedef struct {
    bool has_ecm;
    bool has_msc;
    uint8_t bConfigurationValue;
    uint8_t comm_iface;
    uint8_t data_iface;
    uint8_t data_alt;
    uint8_t ep_int_in;
    uint16_t ep_int_mps;
    uint8_t ep_bulk_in;
    uint8_t ep_bulk_out;
    uint16_t ep_bulk_out_mps;
    uint8_t mac_str_idx;
    /* If MSC is present */
    uint8_t msc_iface;
    uint8_t msc_alt;
    uint8_t msc_ep_in;
    uint8_t msc_ep_out;
} parsed_cfg_t;

static void parse_config_descriptor(const uint8_t *buf, size_t total_len, parsed_cfg_t *out)
{
    memset(out, 0, sizeof(*out));
    if (total_len < 9) return;
    out->bConfigurationValue = buf[5];

    uint8_t cur_iface_num = 0;
    uint8_t cur_iface_alt = 0;
    uint8_t cur_iface_cls = 0;
    uint8_t cur_iface_sub = 0;
    uint8_t cur_iface_proto = 0;

    bool in_ecm_comm = false;
    bool in_cdc_data = false;
    bool in_msc = false;

    size_t offset = 0;
    while (offset + 2 <= total_len) {
        uint8_t bLength = buf[offset];
        uint8_t bDescType = buf[offset + 1];
        if (bLength == 0 || offset + bLength > total_len) break;

        if (bDescType == USB_B_DESCRIPTOR_TYPE_INTERFACE && bLength >= 9) {
            cur_iface_num = buf[offset + 2];
            cur_iface_alt = buf[offset + 3];
            cur_iface_cls = buf[offset + 5];
            cur_iface_sub = buf[offset + 6];
            cur_iface_proto = buf[offset + 7];

            in_ecm_comm = (cur_iface_cls == USB_CLASS_COMM && cur_iface_sub == USB_SUBCLASS_ECM);
            in_cdc_data = (cur_iface_cls == USB_CLASS_CDC_DATA);
            in_msc = (cur_iface_cls == USB_CLASS_MSC && cur_iface_sub == USB_SUBCLASS_SCSI && cur_iface_proto == USB_PROTO_BOT);

            if (in_ecm_comm) {
                out->has_ecm = true;
                out->comm_iface = cur_iface_num;
            }
            if (in_msc) {
                out->has_msc = true;
                out->msc_iface = cur_iface_num;
                out->msc_alt = cur_iface_alt;
            }
        } else if (bDescType == CDC_CS_INTERFACE && bLength >= 5 && in_ecm_comm) {
            uint8_t subtype = buf[offset + 2];
            if (subtype == CDC_SUBTYPE_UNION && bLength >= 5) {
                out->data_iface = buf[offset + 4];
            } else if (subtype == CDC_SUBTYPE_ETHERNET && bLength >= 4) {
                out->mac_str_idx = buf[offset + 3];
            }
        } else if (bDescType == USB_B_DESCRIPTOR_TYPE_ENDPOINT && bLength >= 7) {
            uint8_t ep_addr = buf[offset + 2];
            uint8_t bmAttr = buf[offset + 3];
            uint16_t mps = buf[offset + 4] | ((uint16_t)buf[offset + 5] << 8);
            uint8_t xfer_type = bmAttr & 0x03;

            if (in_ecm_comm && xfer_type == 0x03 && (ep_addr & 0x80)) {
                out->ep_int_in = ep_addr;
                out->ep_int_mps = mps ? mps : 16;
            } else if (in_cdc_data && xfer_type == 0x02) {
                out->data_iface = cur_iface_num;
                out->data_alt = cur_iface_alt;
                if (ep_addr & 0x80) {
                    out->ep_bulk_in = ep_addr;
                } else {
                    out->ep_bulk_out = ep_addr;
                    out->ep_bulk_out_mps = mps ? mps : 64;
                }
            } else if (in_msc && xfer_type == 0x02) {
                if (ep_addr & 0x80) out->msc_ep_in = ep_addr;
                else out->msc_ep_out = ep_addr;
            }
        }

        offset += bLength;
    }
}

/* ---------- Read MAC Address from String Descriptor ---------- */
static bool read_ecm_mac_from_string(uint8_t str_idx, uint8_t out_mac[6])
{
    if (str_idx == 0) return false;
    uint8_t str_buf[128] = {0};
    esp_err_t err = submit_ctrl_sync(0x80, 0x06, (0x03 << 8) | str_idx, 0x0409, str_buf, sizeof(str_buf), true);
    if (err != ESP_OK || str_buf[0] < 26) {
        /* Retry with langid 0 */
        err = submit_ctrl_sync(0x80, 0x06, (0x03 << 8) | str_idx, 0x0000, str_buf, sizeof(str_buf), true);
        if (err != ESP_OK || str_buf[0] < 26) return false;
    }

    char hex[13] = {0};
    int hi = 0;
    for (int i = 2; i + 1 < str_buf[0] && hi < 12; i += 2) {
        char c = (char)str_buf[i];
        if (isxdigit((unsigned char)c)) {
            hex[hi++] = c;
        }
    }
    if (hi != 12) return false;

    for (int i = 0; i < 6; i++) {
        char byte_str[3] = { hex[i * 2], hex[i * 2 + 1], 0 };
        out_mac[i] = (uint8_t)strtoul(byte_str, NULL, 16);
    }
    return true;
}

/* ---------- SCSI Bulk-Only Transport CD-ROM Zero-CD Eject ---------- */
typedef struct __attribute__((packed)) {
    uint32_t dCBWSignature;         /* 0x43425355 'USBC' */
    uint32_t dCBWTag;
    uint32_t dCBWDataTransferLength;
    uint8_t  bmCBWFlags;
    uint8_t  bCBWLUN;
    uint8_t  bCBWCBLength;
    uint8_t  CBWCB[16];
} msc_cbw_t;

static void bulk_sync_cb(usb_transfer_t *xfer)
{
    SemaphoreHandle_t sem = (SemaphoreHandle_t)xfer->context;
    xSemaphoreGive(sem);
}

static esp_err_t send_scsi_cbw(uint8_t ep_out, uint8_t ep_in, const uint8_t *cdb, uint8_t cdb_len, uint32_t tag)
{
    SemaphoreHandle_t sem = xSemaphoreCreateBinary();
    usb_transfer_t *out_x = NULL;
    usb_transfer_t *csw_x = NULL;
    if (!sem) return ESP_ERR_NO_MEM;

    if (usb_host_transfer_alloc(64, 0, &out_x) != ESP_OK ||
        usb_host_transfer_alloc(64, 0, &csw_x) != ESP_OK) {
        if (out_x) usb_host_transfer_free(out_x);
        if (csw_x) usb_host_transfer_free(csw_x);
        vSemaphoreDelete(sem);
        return ESP_ERR_NO_MEM;
    }

    msc_cbw_t cbw = {0};
    cbw.dCBWSignature = 0x43425355;
    cbw.dCBWTag = tag;
    cbw.dCBWDataTransferLength = 0;
    cbw.bmCBWFlags = 0x00;
    cbw.bCBWLUN = 0;
    cbw.bCBWCBLength = cdb_len;
    memcpy(cbw.CBWCB, cdb, cdb_len);

    memcpy(out_x->data_buffer, &cbw, sizeof(cbw));
    out_x->device_handle = s_dev_hdl;
    out_x->bEndpointAddress = ep_out;
    out_x->num_bytes = sizeof(cbw);
    out_x->callback = bulk_sync_cb;
    out_x->context = sem;

    esp_err_t err = usb_host_transfer_submit(out_x);
    if (err == ESP_OK) {
        xSemaphoreTake(sem, pdMS_TO_TICKS(1500));
        /* Read CSW status packet (may fail if device immediately resets to CDC-ECM) */
        csw_x->device_handle = s_dev_hdl;
        csw_x->bEndpointAddress = ep_in;
        csw_x->num_bytes = 64;
        csw_x->callback = bulk_sync_cb;
        csw_x->context = sem;
        if (usb_host_transfer_submit(csw_x) == ESP_OK) {
            xSemaphoreTake(sem, pdMS_TO_TICKS(500));
        }
    }

    usb_host_transfer_free(out_x);
    usb_host_transfer_free(csw_x);
    vSemaphoreDelete(sem);
    return err;
}

static void perform_zero_cd_eject(const parsed_cfg_t *msc_cfg)
{
    ESP_LOGW(TAG, "CD-ROM / Mass Storage Zero-CD interface detected on iface %u; executing SCSI eject sequence",
             msc_cfg->msc_iface);

    if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        s_status.state = USB_WAN_STATE_EJECTING_CDROM;
        s_status.scsi_ejects++;
        xSemaphoreGive(s_status_mux);
    }

    esp_err_t err = usb_host_interface_claim(s_client_hdl, s_dev_hdl, msc_cfg->msc_iface, msc_cfg->msc_alt);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to claim MSC iface for CD-ROM bypass: %s", esp_err_to_name(err));
        return;
    }

    /* 1. SCSI ALLOW MEDIUM REMOVAL (0x1E) */
    const uint8_t cdb_allow_rem[6] = { 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00 };
    send_scsi_cbw(msc_cfg->msc_ep_out, msc_cfg->msc_ep_in, cdb_allow_rem, 6, 0x1001);

    /* 2. Standard SCSI START STOP UNIT - Eject Media (0x1B, LoEj=1, Start=0) */
    const uint8_t cdb_eject[6] = { 0x1B, 0x00, 0x00, 0x00, 0x02, 0x00 };
    send_scsi_cbw(msc_cfg->msc_ep_out, msc_cfg->msc_ep_in, cdb_eject, 6, 0x1002);

    /* 3. Huawei/Option/Realtek Zero-CD vendor mode switch (0x11 0x06 0x20 ...) */
    const uint8_t cdb_modesw[16] = { 0x11, 0x06, 0x20, 0x00, 0x00, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0 };
    send_scsi_cbw(msc_cfg->msc_ep_out, msc_cfg->msc_ep_in, cdb_modesw, 16, 0x1003);

    /* 4. Realtek RTL8152/8153 CD-ROM switch (0x06 0xF5 0x04 0x02 0x52 0x70) */
    const uint8_t cdb_realtek[6] = { 0x06, 0xF5, 0x04, 0x02, 0x52, 0x70 };
    send_scsi_cbw(msc_cfg->msc_ep_out, msc_cfg->msc_ep_in, cdb_realtek, 6, 0x1004);

    usb_host_interface_release(s_client_hdl, s_dev_hdl, msc_cfg->msc_iface);
    ESP_LOGI(TAG, "Zero-CD SCSI eject sequence sent; awaiting CDC-ECM re-enumeration");
}

/* ---------- esp_netif Driver Binding ---------- */
static void ecm_tx_cb(usb_transfer_t *xfer)
{
    if (xfer->status != USB_TRANSFER_STATUS_COMPLETED) {
        if (xSemaphoreTake(s_status_mux, 0) == pdTRUE) {
            s_status.tx_errors++;
            xSemaphoreGive(s_status_mux);
        }
    } else {
        if (xSemaphoreTake(s_status_mux, 0) == pdTRUE) {
            s_status.tx_packets++;
            s_status.tx_bytes += xfer->actual_num_bytes;
            xSemaphoreGive(s_status_mux);
        }
    }
    xSemaphoreGive(s_tx_sem);
}

static esp_err_t ecm_netif_transmit(void *h, void *buffer, size_t len)
{
    (void)h;
    if (!s_device_connected || !s_dev_hdl || s_ep_bulk_out == 0 || !s_tx_xfer) {
        return ESP_ERR_INVALID_STATE;
    }
    if (len > ECM_TX_BUF_SIZE) {
        return ESP_ERR_INVALID_SIZE;
    }

    if (xSemaphoreTake(s_tx_sem, pdMS_TO_TICKS(50)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    memcpy(s_tx_xfer->data_buffer, buffer, len);
    s_tx_xfer->device_handle = s_dev_hdl;
    s_tx_xfer->bEndpointAddress = s_ep_bulk_out;
    s_tx_xfer->num_bytes = len;
    /* Critical on Full-Speed 64-byte MPS USB: emit ZLP if frame is exact multiple of MPS */
    s_tx_xfer->flags = USB_TRANSFER_FLAG_ZERO_PACK;
    s_tx_xfer->callback = ecm_tx_cb;

    esp_err_t err = usb_host_transfer_submit(s_tx_xfer);
    if (err != ESP_OK) {
        xSemaphoreGive(s_tx_sem);
        return err;
    }
    return ESP_OK;
}

static esp_err_t ecm_netif_transmit_wrap(void *h, void *buffer, size_t len, void *netstack_buf)
{
    (void)netstack_buf;
    return ecm_netif_transmit(h, buffer, len);
}

static void ecm_free_rx_buf(void *h, void *buffer)
{
    (void)h;
    free(buffer);
}

static void ecm_rx_cb(usb_transfer_t *xfer)
{
    if (!s_device_connected) return;

    if (xfer->status == USB_TRANSFER_STATUS_COMPLETED && xfer->actual_num_bytes >= 14) {
        void *pkt = malloc(xfer->actual_num_bytes);
        if (pkt) {
            memcpy(pkt, xfer->data_buffer, xfer->actual_num_bytes);
            if (esp_netif_receive(s_wan_netif, pkt, xfer->actual_num_bytes, NULL) == ESP_OK) {
                if (xSemaphoreTake(s_status_mux, 0) == pdTRUE) {
                    s_status.rx_packets++;
                    s_status.rx_bytes += xfer->actual_num_bytes;
                    xSemaphoreGive(s_status_mux);
                }
            } else {
                /* esp_netif_receive() releases the RX buffer on failure too. */
                if (xSemaphoreTake(s_status_mux, 0) == pdTRUE) {
                    s_status.rx_errors++;
                    xSemaphoreGive(s_status_mux);
                }
            }
        }
    } else if (xfer->status != USB_TRANSFER_STATUS_COMPLETED &&
               xfer->status != USB_TRANSFER_STATUS_CANCELED) {
        if (xSemaphoreTake(s_status_mux, 0) == pdTRUE) {
            s_status.rx_errors++;
            xSemaphoreGive(s_status_mux);
        }
    }

    if (s_device_connected && s_dev_hdl && xfer->status != USB_TRANSFER_STATUS_CANCELED) {
        xfer->num_bytes = ECM_RX_BUF_SIZE;
        esp_err_t err = usb_host_transfer_submit(xfer);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to resubmit ECM RX endpoint 0x%02x: %s",
                     xfer->bEndpointAddress, esp_err_to_name(err));
        }
    }
}

static void ecm_int_cb(usb_transfer_t *xfer)
{
    if (!s_device_connected) return;

    if (xfer->status == USB_TRANSFER_STATUS_COMPLETED && xfer->actual_num_bytes >= 8) {
        uint8_t bmReq = xfer->data_buffer[0];
        uint8_t bNotif = xfer->data_buffer[1];
        uint16_t wValue = xfer->data_buffer[2] | ((uint16_t)xfer->data_buffer[3] << 8);

        if (bmReq == 0xA1 && bNotif == CDC_NOTIFY_NETWORK_CONN) {
            bool up = (wValue != 0);
            bool state_changed = false;
            if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
                state_changed = (s_status.link_up != up);
                if (state_changed) {
                    s_status.link_up = up;
                    s_status.state = up ? USB_WAN_STATE_LINK_UP : USB_WAN_STATE_ECM_BOUND;
                }
                xSemaphoreGive(s_status_mux);
            }

            if (state_changed) {
                ESP_LOGI(TAG, "CDC-ECM link notification: %s", up ? "UP" : "DOWN");
                if (up) {
                    esp_netif_action_connected(s_wan_netif, NULL, 0, NULL);
                } else {
                    esp_netif_action_disconnected(s_wan_netif, NULL, 0, NULL);
                }
            }
        }
    }

    if (s_device_connected && s_dev_hdl && xfer->status != USB_TRANSFER_STATUS_CANCELED) {
        xfer->num_bytes = s_ep_int_mps;
        esp_err_t err = usb_host_transfer_submit(xfer);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to resubmit ECM notification endpoint 0x%02x: %s",
                     xfer->bEndpointAddress, esp_err_to_name(err));
        }
    }
}

/* ---------- IP Events for WAN Netif ---------- */
static void wan_ip_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        ip_event_got_ip_t *evt = (ip_event_got_ip_t *)data;
        if (evt->esp_netif != s_wan_netif) return;

        if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
            s_status.has_ip = true;
            s_status.ip_be = evt->ip_info.ip.addr;
            s_status.mask_be = evt->ip_info.netmask.addr;
            s_status.gw_be = evt->ip_info.gw.addr;
            esp_netif_dns_info_t dns;
            if (esp_netif_get_dns_info(s_wan_netif, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK) {
                s_status.dns1_be = dns.ip.u_addr.ip4.addr;
            }
            xSemaphoreGive(s_status_mux);
        }

        char ip_s[16], gw_s[16];
        format_ipv4_be(evt->ip_info.ip.addr, ip_s);
        format_ipv4_be(evt->ip_info.gw.addr, gw_s);
        ESP_LOGI(TAG, "USB WAN got IP=%s GW=%s", ip_s, gw_s);
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_LOST_IP) {
        if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
            s_status.has_ip = false;
            s_status.ip_be = 0;
            s_status.mask_be = 0;
            s_status.gw_be = 0;
            xSemaphoreGive(s_status_mux);
        }
    }
}

/* ---------- Bind Active CDC-ECM Device ---------- */
static void teardown_ecm_device(void)
{
    s_device_connected = false;
    if (s_wan_netif) {
        esp_netif_action_disconnected(s_wan_netif, NULL, 0, NULL);
        esp_netif_action_stop(s_wan_netif, NULL, 0, NULL);
    }

    if (s_dev_hdl) {
        if (s_ep_bulk_in) usb_host_endpoint_halt(s_dev_hdl, s_ep_bulk_in);
        if (s_ep_bulk_out) usb_host_endpoint_halt(s_dev_hdl, s_ep_bulk_out);
        if (s_ep_int_in) usb_host_endpoint_halt(s_dev_hdl, s_ep_int_in);
        usb_host_interface_release(s_client_hdl, s_dev_hdl, s_comm_iface);
        if (s_data_iface != s_comm_iface) {
            usb_host_interface_release(s_client_hdl, s_dev_hdl, s_data_iface);
        }
        usb_host_device_close(s_client_hdl, s_dev_hdl);
        s_dev_hdl = NULL;
    }

    for (int i = 0; i < ECM_RX_POOL_COUNT; i++) {
        if (s_rx_xfers[i]) {
            usb_host_transfer_free(s_rx_xfers[i]);
            s_rx_xfers[i] = NULL;
        }
    }
    if (s_tx_xfer) { usb_host_transfer_free(s_tx_xfer); s_tx_xfer = NULL; }
    if (s_int_xfer) { usb_host_transfer_free(s_int_xfer); s_int_xfer = NULL; }

    if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        s_status.state = USB_WAN_STATE_DISCONNECTED;
        s_status.link_up = false;
        s_status.has_ip = false;
        s_status.ip_be = 0;
        s_status.gw_be = 0;
        xSemaphoreGive(s_status_mux);
    }
}

static void handle_new_usb_device(uint8_t dev_addr)
{
    if (usb_host_device_open(s_client_hdl, dev_addr, &s_dev_hdl) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to open USB device addr=%u", dev_addr);
        return;
    }

    const usb_device_desc_t *dev_desc = NULL;
    const usb_config_desc_t *active_cfg_desc = NULL;
    usb_host_get_device_descriptor(s_dev_hdl, &dev_desc);
    usb_host_get_active_config_descriptor(s_dev_hdl, &active_cfg_desc);

    uint16_t vid = dev_desc ? dev_desc->idVendor : 0;
    uint16_t pid = dev_desc ? dev_desc->idProduct : 0;
    uint8_t num_cfgs = dev_desc ? dev_desc->bNumConfigurations : 1;
    uint8_t act_cfg_val = active_cfg_desc ? active_cfg_desc->bConfigurationValue : 1;

    ESP_LOGI(TAG, "USB Device attached: VID=%04x PID=%04x ActiveCfg=%u/%u",
             vid, pid, act_cfg_val, num_cfgs);

    if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        s_status.state = USB_WAN_STATE_ENUMERATING;
        s_status.vid = vid;
        s_status.pid = pid;
        s_status.active_cfg = act_cfg_val;
        s_status.num_configs = num_cfgs;
        xSemaphoreGive(s_status_mux);
    }

    parsed_cfg_t parsed = {0};
    if (active_cfg_desc) {
        parse_config_descriptor((const uint8_t *)active_cfg_desc, active_cfg_desc->wTotalLength, &parsed);
    }

    const router_config_t *rcfg = router_config_active();
    if (!parsed.has_ecm && rcfg->usb_skip_cdrom) {
        /* Scan all configurations via GET_DESCRIPTOR to locate CDC-ECM */
        uint8_t found_ecm_cfg = 0;
        for (uint8_t idx = 0; idx < num_cfgs; idx++) {
            uint8_t hdr[9] = {0};
            if (submit_ctrl_sync(0x80, 0x06, (0x02 << 8) | idx, 0, hdr, 9, true) == ESP_OK) {
                uint16_t total = hdr[2] | ((uint16_t)hdr[3] << 8);
                if (total > 9 && total <= 768) {
                    uint8_t *full = malloc(total);
                    if (full) {
                        if (submit_ctrl_sync(0x80, 0x06, (0x02 << 8) | idx, 0, full, total, true) == ESP_OK) {
                            parsed_cfg_t probe;
                            parse_config_descriptor(full, total, &probe);
                            if (probe.has_ecm) {
                                found_ecm_cfg = probe.bConfigurationValue;
                            }
                        }
                        free(full);
                    }
                }
            }
            if (found_ecm_cfg > 0) break;
        }

        if (found_ecm_cfg > 0 && found_ecm_cfg != act_cfg_val) {
            ESP_LOGW(TAG, "CD-ROM/Non-ECM cfg=%u active; discovered CDC-ECM at cfg=%u! Caching & resetting bus",
                     act_cfg_val, found_ecm_cfg);
            cache_store_ecm_cfg(vid, pid, found_ecm_cfg);
            if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
                s_status.cdrom_bypasses++;
                xSemaphoreGive(s_status_mux);
            }
            usb_host_device_close(s_client_hdl, s_dev_hdl);
            s_dev_hdl = NULL;
            s_rebind_requested = true;
            return;
        }

        if (parsed.has_msc) {
            perform_zero_cd_eject(&parsed);
            usb_host_device_close(s_client_hdl, s_dev_hdl);
            s_dev_hdl = NULL;
            return;
        }
    }
    if (!s_dev_hdl) return;

    if (!parsed.has_ecm || parsed.ep_bulk_in == 0 || parsed.ep_bulk_out == 0) {
        ESP_LOGW(TAG, "USB device has no usable CDC-ECM endpoints");
        usb_host_device_close(s_client_hdl, s_dev_hdl);
        s_dev_hdl = NULL;
        return;
    }

    cache_store_ecm_cfg(vid, pid, act_cfg_val);
    s_comm_iface = parsed.comm_iface;
    s_data_iface = parsed.data_iface;
    s_data_alt = parsed.data_alt;
    s_ep_int_in = parsed.ep_int_in;
    s_ep_int_mps = parsed.ep_int_mps;
    s_ep_bulk_in = parsed.ep_bulk_in;
    s_ep_bulk_out = parsed.ep_bulk_out;
    s_ep_bulk_out_mps = parsed.ep_bulk_out_mps;

    if (usb_host_interface_claim(s_client_hdl, s_dev_hdl, s_comm_iface, 0) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to claim CDC-ECM comm iface %u", s_comm_iface);
        usb_host_device_close(s_client_hdl, s_dev_hdl);
        s_dev_hdl = NULL;
        return;
    }

    if (usb_host_interface_claim(s_client_hdl, s_dev_hdl, s_data_iface, s_data_alt) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to claim CDC-ECM data iface %u alt %u", s_data_iface, s_data_alt);
        usb_host_interface_release(s_client_hdl, s_dev_hdl, s_comm_iface);
        usb_host_device_close(s_client_hdl, s_dev_hdl);
        s_dev_hdl = NULL;
        return;
    }

    uint8_t mac[6] = {0};
    if (!read_ecm_mac_from_string(parsed.mac_str_idx, mac)) {
        esp_read_mac(mac, ESP_MAC_ETH);
        mac[5] ^= 0x02;
    }
    if (!s_dev_hdl) return;

    /* Enable Ethernet packet reception on adapter */
    uint16_t pkt_filter = CDC_ETH_PKT_TYPE_DIRECTED | CDC_ETH_PKT_TYPE_BROADCAST | CDC_ETH_PKT_TYPE_ALL_MCAST;
    esp_err_t filter_err = submit_ctrl_sync(0x21, CDC_REQ_SET_ETH_PKT_FILTER,
                                            pkt_filter, s_comm_iface, NULL, 0, false);
    if (filter_err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to set CDC-ECM packet filter: %s", esp_err_to_name(filter_err));
    }
    if (!s_dev_hdl) return;

    /* Allocate TX & RX USB transfers */
    esp_err_t tx_alloc_err = usb_host_transfer_alloc(ECM_TX_BUF_SIZE, 0, &s_tx_xfer);
    if (tx_alloc_err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to allocate ECM TX transfer: %s", esp_err_to_name(tx_alloc_err));
    }
    int rx_submitted = 0;
    bool transfer_submit_failed = (tx_alloc_err != ESP_OK || filter_err != ESP_OK);
    for (int i = 0; i < ECM_RX_POOL_COUNT; i++) {
        esp_err_t alloc_err = usb_host_transfer_alloc(ECM_RX_BUF_SIZE, 0, &s_rx_xfers[i]);
        if (alloc_err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to allocate ECM RX transfer %d: %s", i, esp_err_to_name(alloc_err));
            transfer_submit_failed = true;
            continue;
        }
        s_rx_xfers[i]->device_handle = s_dev_hdl;
        s_rx_xfers[i]->bEndpointAddress = s_ep_bulk_in;
        s_rx_xfers[i]->num_bytes = ECM_RX_BUF_SIZE;
        s_rx_xfers[i]->callback = ecm_rx_cb;
    }
    if (s_ep_int_in) {
        esp_err_t alloc_err = usb_host_transfer_alloc(s_ep_int_mps, 0, &s_int_xfer);
        if (alloc_err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to allocate ECM notification transfer: %s", esp_err_to_name(alloc_err));
            transfer_submit_failed = true;
        } else {
            s_int_xfer->device_handle = s_dev_hdl;
            s_int_xfer->bEndpointAddress = s_ep_int_in;
            s_int_xfer->num_bytes = s_ep_int_mps;
            s_int_xfer->callback = ecm_int_cb;
        }
    }

    s_device_connected = true;

    for (int i = 0; i < ECM_RX_POOL_COUNT; i++) {
        if (s_rx_xfers[i]) {
            esp_err_t submit_err = usb_host_transfer_submit(s_rx_xfers[i]);
            if (submit_err == ESP_OK) {
                rx_submitted++;
            } else {
                ESP_LOGE(TAG, "Failed to submit ECM RX endpoint 0x%02x: %s",
                         s_ep_bulk_in, esp_err_to_name(submit_err));
                transfer_submit_failed = true;
            }
        }
    }
    if (s_int_xfer) {
        esp_err_t submit_err = usb_host_transfer_submit(s_int_xfer);
        if (submit_err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to submit ECM notification endpoint 0x%02x: %s",
                     s_ep_int_in, esp_err_to_name(submit_err));
            transfer_submit_failed = true;
        }
    }

    esp_netif_set_mac(s_wan_netif, mac);
    if (!rcfg->wan_use_dhcp && rcfg->wan_static_ip_be != 0) {
        esp_netif_dhcpc_stop(s_wan_netif);
        esp_netif_ip_info_t ip = {
            .ip.addr = rcfg->wan_static_ip_be,
            .netmask.addr = rcfg->wan_static_mask_be,
            .gw.addr = rcfg->wan_static_gw_be,
        };
        esp_netif_set_ip_info(s_wan_netif, &ip);
        if (xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
            s_status.has_ip = true;
            s_status.ip_be = rcfg->wan_static_ip_be;
            s_status.mask_be = rcfg->wan_static_mask_be;
            s_status.gw_be = rcfg->wan_static_gw_be;
            xSemaphoreGive(s_status_mux);
        }
        wifi_router_nat_apply_portmaps();
    }

    if (rx_submitted > 0 && s_tx_xfer) {
        esp_netif_action_start(s_wan_netif, NULL, 0, NULL);
        esp_netif_action_connected(s_wan_netif, NULL, 0, NULL);
    } else {
        s_device_connected = false;
        ESP_LOGE(TAG, "CDC-ECM bind incomplete: TX transfer or all bulk-IN transfers unavailable");
    }

    if (rx_submitted > 0 && s_tx_xfer &&
        xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        memcpy(s_status.mac, mac, 6);
        s_status.state = USB_WAN_STATE_ECM_BOUND;
        s_status.link_up = true;
        xSemaphoreGive(s_status_mux);
    }

    char mac_s[18];
    format_mac_str(mac, mac_s);
    if (rx_submitted > 0 && s_tx_xfer && !transfer_submit_failed) {
        ESP_LOGI(TAG, "USB CDC-ECM WAN bound cleanly! MAC=%s (BulkIN=0x%02x BulkOUT=0x%02x)",
                 mac_s, s_ep_bulk_in, s_ep_bulk_out);
    } else if (rx_submitted > 0 && s_tx_xfer) {
        ESP_LOGW(TAG, "USB CDC-ECM WAN bound with transfer errors; RX transfers active=%d MAC=%s",
                 rx_submitted, mac_s);
    }
}

/* ---------- USB Host Daemon & Client Tasks ---------- */
static void client_event_cb(const usb_host_client_event_msg_t *msg, void *arg)
{
    (void)arg;
    if (msg->event == USB_HOST_CLIENT_EVENT_NEW_DEV) {
        s_pending_dev_addr = msg->new_dev.address;
    } else if (msg->event == USB_HOST_CLIENT_EVENT_DEV_GONE) {
        ESP_LOGW(TAG, "USB WAN device disconnected");
        teardown_ecm_device();
    }
}

static void usb_host_lib_task(void *arg)
{
    (void)arg;
    while (1) {
        uint32_t flags = 0;
        usb_host_lib_handle_events(pdMS_TO_TICKS(100), &flags);
        if (s_rebind_requested) {
            s_rebind_requested = false;
            ESP_LOGI(TAG, "Cycling USB Host root stack to apply forced CDC-ECM configuration...");
            teardown_ecm_device();
            if (s_client_hdl) {
                usb_host_client_deregister(s_client_hdl);
                s_client_hdl = NULL;
            }
            usb_host_uninstall();
            vTaskDelay(pdMS_TO_TICKS(250));

            usb_host_config_t host_cfg = {
                .skip_phy_setup = false,
                .intr_flags = ESP_INTR_FLAG_LEVEL1,
                .enum_filter_cb = usb_enum_filter_cb,
            };
            if (usb_host_install(&host_cfg) == ESP_OK) {
                usb_host_client_config_t cli_cfg = {
                    .is_synchronous = false,
                    .max_num_event_msg = 8,
                    .async = { .client_event_callback = client_event_cb, .callback_arg = NULL },
                };
                usb_host_client_register(&cli_cfg, &s_client_hdl);
            }
        }
    }
}

static void usb_client_task(void *arg)
{
    (void)arg;
    while (1) {
        if (s_client_hdl) {
            usb_host_client_handle_events(s_client_hdl, pdMS_TO_TICKS(50));
            if (s_pending_dev_addr != 0) {
                uint8_t addr = s_pending_dev_addr;
                s_pending_dev_addr = 0;
                handle_new_usb_device(addr);
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(50));
        }
    }
}

esp_err_t usb_cdc_ecm_wan_init(void)
{
    s_status_mux = xSemaphoreCreateMutex();
    s_ctrl_sem = xSemaphoreCreateBinary();
    s_tx_sem = xSemaphoreCreateBinary();
    if (!s_status_mux || !s_ctrl_sem || !s_tx_sem) {
        if (s_status_mux) {
            vSemaphoreDelete(s_status_mux);
            s_status_mux = NULL;
        }
        if (s_ctrl_sem) {
            vSemaphoreDelete(s_ctrl_sem);
            s_ctrl_sem = NULL;
        }
        if (s_tx_sem) {
            vSemaphoreDelete(s_tx_sem);
            s_tx_sem = NULL;
        }
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreGive(s_tx_sem);

#if CONFIG_ROUTER_USB_VBUS_GPIO >= 0
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << CONFIG_ROUTER_USB_VBUS_GPIO),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&io);
#if CONFIG_ROUTER_USB_VBUS_ACTIVE_LOW
    gpio_set_level(CONFIG_ROUTER_USB_VBUS_GPIO, 0);
#else
    gpio_set_level(CONFIG_ROUTER_USB_VBUS_GPIO, 1);
#endif
#endif

    /* Create custom esp_netif for USB CDC-ECM Ethernet WAN */
    esp_netif_inherent_config_t base_cfg = ESP_NETIF_INHERENT_DEFAULT_ETH();
    base_cfg.if_key = "USB_WAN";
    base_cfg.if_desc = "usb_cdc_ecm";
    base_cfg.route_prio = 50;

    esp_netif_driver_ifconfig_t drv_cfg = {
        .handle = (void *)1,
        .transmit = ecm_netif_transmit,
        .transmit_wrap = ecm_netif_transmit_wrap,
        .driver_free_rx_buffer = ecm_free_rx_buf,
    };

    esp_netif_config_t netif_cfg = {
        .base = &base_cfg,
        .driver = &drv_cfg,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_ETH,
    };

    s_wan_netif = esp_netif_new(&netif_cfg);
    if (!s_wan_netif) return ESP_FAIL;

    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, &wan_ip_event_handler, NULL));

    usb_host_config_t host_cfg = {
        .skip_phy_setup = false,
        .intr_flags = ESP_INTR_FLAG_LEVEL1,
        .enum_filter_cb = usb_enum_filter_cb,
    };
    ESP_ERROR_CHECK(usb_host_install(&host_cfg));

    usb_host_client_config_t cli_cfg = {
        .is_synchronous = false,
        .max_num_event_msg = 8,
        .async = {
            .client_event_callback = client_event_cb,
            .callback_arg = NULL,
        },
    };
    ESP_ERROR_CHECK(usb_host_client_register(&cli_cfg, &s_client_hdl));
    ESP_ERROR_CHECK(usb_host_transfer_alloc(1024, 0, &s_ctrl_xfer));

    xTaskCreatePinnedToCore(usb_host_lib_task, "usb_host_lib", 4096, NULL, 10, NULL, 0);
    xTaskCreatePinnedToCore(usb_client_task, "usb_ecm_cli", 6144, NULL, 9, NULL, 0);

    ESP_LOGI(TAG, "USB CDC-ECM WAN Host initialized (CD-ROM bypass: %s)",
             router_config_active()->usb_skip_cdrom ? "ENABLED" : "DISABLED");
    return ESP_OK;
}

esp_netif_t *usb_cdc_ecm_wan_get_netif(void)
{
    return s_wan_netif;
}

void usb_cdc_ecm_wan_get_status(usb_wan_status_t *out_status)
{
    if (!out_status) return;
    *out_status = (usb_wan_status_t) {
        .state = USB_WAN_STATE_DISCONNECTED,
    };
    if (s_status_mux && xSemaphoreTake(s_status_mux, pdMS_TO_TICKS(50)) == pdTRUE) {
        memcpy(out_status, &s_status, sizeof(*out_status));
        xSemaphoreGive(s_status_mux);
    }
}

esp_err_t usb_cdc_ecm_wan_force_eject_and_rebind(void)
{
    s_rebind_requested = true;
    return ESP_OK;
}
