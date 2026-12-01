#include "nodemcu_bridge.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "dns_server.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "router_config.h"
#include "usb_cdc_ecm_wan.h"

#define NODEMCU_UART_PORT UART_NUM_1
#define NODEMCU_UART_BUFFER_SIZE 256
#define NODEMCU_REPORT_INTERVAL_MS 30000
#define NODEMCU_STATUS_LINE_SIZE 64
#define NODEMCU_SYNC_RETRY_MS 5000
#define NODEMCU_SYNC_WAIT_MS 20

typedef struct {
    char ssid[33];
    char password[64];
    uint32_t node_ip_be;
    uint32_t router_ip_be;
    uint32_t netmask_be;
    char blocked_domains[MAX_DNS_BLOCKLIST][MAX_DNS_DOMAIN_LEN];
    uint8_t blocked_count;
} nodemcu_config_t;

typedef enum {
    SYNC_NONE,
    SYNC_WIFI,
    SYNC_BLOCKS,
} sync_action_t;

static const char *TAG = "nodemcu_bridge";
static nodemcu_config_t s_config;
static SemaphoreHandle_t s_config_lock;
static bool s_config_ready;
static bool s_node_ready;
static bool s_initialized;
static uint32_t s_wifi_revision;
static uint32_t s_blocks_revision;
static uint32_t s_wifi_done_revision;
static uint32_t s_blocks_done_revision;
static uint32_t s_wifi_inflight_revision;
static uint32_t s_blocks_inflight_revision;
static int64_t s_next_wifi_attempt_ms;
static int64_t s_next_blocks_attempt_ms;
static char s_status_line[NODEMCU_STATUS_LINE_SIZE];
static size_t s_status_length;
static bool s_status_overflow;

static bool select_node_ip(const router_config_t *cfg, uint32_t *ip_be)
{
    uint32_t router_ip = ntohl(cfg->lan_ip_be);
    uint32_t mask = ntohl(cfg->lan_mask_be);
    if (mask == 0 || mask == UINT32_MAX) return false;

    uint32_t network = router_ip & mask;
    uint32_t broadcast = network | ~mask;
    uint32_t dhcp_start = ntohl(cfg->dhcp_start_be);
    uint32_t dhcp_end = ntohl(cfg->dhcp_end_be);
    unsigned scanned = 0;

    for (uint64_t candidate = (uint64_t)network + 1;
         candidate < broadcast && scanned < 256;
         candidate++, scanned++) {
        uint32_t host_ip = (uint32_t)candidate;
        if (host_ip == router_ip ||
            (dhcp_start != 0 && host_ip >= dhcp_start && host_ip <= dhcp_end)) {
            continue;
        }

        bool reserved = false;
        for (size_t i = 0; i < MAX_STATIC_LEASES; i++) {
            if (cfg->static_leases[i].active &&
                ntohl(cfg->static_leases[i].ip_be) == host_ip) {
                reserved = true;
                break;
            }
        }
        if (!reserved) {
            *ip_be = htonl(host_ip);
            return true;
        }
    }

    return false;
}

static bool valid_domain(const char *domain)
{
    size_t length = strnlen(domain, MAX_DNS_DOMAIN_LEN);
    if (length == 0 || length >= MAX_DNS_DOMAIN_LEN || domain[0] == '.' ||
        domain[length - 1] == '.') {
        return false;
    }

    bool label_start = true;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)domain[i];
        if (c == '.') {
            if (label_start || domain[i - 1] == '-') return false;
            label_start = true;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-') {
            if (label_start && c == '-') return false;
            label_start = false;
        } else {
            return false;
        }
    }
    return !label_start && domain[length - 1] != '-';
}

esp_err_t nodemcu_bridge_sync_config(void)
{
    if (!s_initialized || !s_config_lock) return ESP_ERR_INVALID_STATE;

    const router_config_t *cfg = router_config_active();
    if (!cfg) return ESP_ERR_INVALID_STATE;

    size_t ssid_length = strnlen(cfg->ap_ssid, sizeof(cfg->ap_ssid));
    size_t password_length = strnlen(cfg->ap_pass, sizeof(cfg->ap_pass));
    if (ssid_length == 0 || ssid_length > 32 || password_length > 63) {
        return ESP_ERR_INVALID_SIZE;
    }

    uint32_t node_ip_be;
    if (!select_node_ip(cfg, &node_ip_be)) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(s_config_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    bool wifi_changed = !s_config_ready ||
        strcmp(s_config.ssid, cfg->ap_ssid) != 0 ||
        strcmp(s_config.password, cfg->ap_pass) != 0 ||
        s_config.node_ip_be != node_ip_be ||
        s_config.router_ip_be != cfg->lan_ip_be ||
        s_config.netmask_be != cfg->lan_mask_be;

    char next_domains[MAX_DNS_BLOCKLIST][MAX_DNS_DOMAIN_LEN] = {{0}};
    uint8_t next_count = 0;
    for (size_t i = 0; i < MAX_DNS_BLOCKLIST; i++) {
        if (!cfg->dns_blocklist[i].active) continue;
        const char *domain = cfg->dns_blocklist[i].domain;
        if (!valid_domain(domain)) {
            xSemaphoreGive(s_config_lock);
            ESP_LOGE(TAG, "Cannot sync invalid DNS block rule to NodeMCU");
            return ESP_ERR_INVALID_ARG;
        }
        strlcpy(next_domains[next_count], domain, sizeof(next_domains[next_count]));
        next_count++;
    }

    bool blocks_changed = !s_config_ready || s_config.blocked_count != next_count ||
        memcmp(s_config.blocked_domains, next_domains, sizeof(next_domains)) != 0;

    strlcpy(s_config.ssid, cfg->ap_ssid, sizeof(s_config.ssid));
    strlcpy(s_config.password, cfg->ap_pass, sizeof(s_config.password));
    s_config.node_ip_be = node_ip_be;
    s_config.router_ip_be = cfg->lan_ip_be;
    s_config.netmask_be = cfg->lan_mask_be;
    memcpy(s_config.blocked_domains, next_domains, sizeof(next_domains));
    s_config.blocked_count = next_count;
    s_config_ready = true;
    if (wifi_changed) s_wifi_revision++;
    if (blocks_changed) s_blocks_revision++;
    xSemaphoreGive(s_config_lock);

    return ESP_OK;
}

static esp_err_t uart_write_all(const void *data, size_t length)
{
    const uint8_t *bytes = data;
    size_t written_total = 0;
    while (written_total < length) {
        int written = uart_write_bytes(NODEMCU_UART_PORT,
                                       bytes + written_total,
                                       length - written_total);
        if (written <= 0) return ESP_FAIL;
        written_total += (size_t)written;
    }
    return uart_wait_tx_done(NODEMCU_UART_PORT, pdMS_TO_TICKS(2000));
}

static esp_err_t send_wifi_config(const nodemcu_config_t *config)
{
    char node_ip[16];
    char router_ip[16];
    char netmask[16];
    format_ipv4_be(config->node_ip_be, node_ip);
    format_ipv4_be(config->router_ip_be, router_ip);
    format_ipv4_be(config->netmask_be, netmask);

    size_t ssid_length = strnlen(config->ssid, sizeof(config->ssid));
    size_t password_length = strnlen(config->password, sizeof(config->password));
    char header[128];
    int header_length = snprintf(
        header, sizeof(header), "WIFI,%u,%u,%s,%s,%s\n",
        (unsigned)ssid_length, (unsigned)password_length,
        node_ip, router_ip, netmask);
    if (header_length < 0 || (size_t)header_length >= sizeof(header)) {
        return ESP_ERR_INVALID_SIZE;
    }

    esp_err_t err = uart_write_all(header, (size_t)header_length);
    if (err != ESP_OK) return err;

    char credentials[32 + 63];
    memcpy(credentials, config->ssid, ssid_length);
    memcpy(credentials + ssid_length, config->password, password_length);
    return uart_write_all(credentials, ssid_length + password_length);
}

static esp_err_t send_blocklist(const nodemcu_config_t *config)
{
    char header[32];
    int header_length = snprintf(header, sizeof(header), "BLOCKS,%u\n",
                                 (unsigned)config->blocked_count);
    if (header_length < 0 || (size_t)header_length >= sizeof(header)) {
        return ESP_ERR_INVALID_SIZE;
    }

    esp_err_t err = uart_write_all(header, (size_t)header_length);
    if (err != ESP_OK) return err;

    for (size_t i = 0; i < config->blocked_count; i++) {
        size_t length = strnlen(config->blocked_domains[i], MAX_DNS_DOMAIN_LEN);
        err = uart_write_all(config->blocked_domains[i], length);
        if (err != ESP_OK) return err;
        err = uart_write_all("\n", 1);
        if (err != ESP_OK) return err;
    }
    return uart_write_all("BLOCKS:END\n", sizeof("BLOCKS:END\n") - 1);
}

static void handle_node_status(const char *line)
{
    if (xSemaphoreTake(s_config_lock, pdMS_TO_TICKS(100)) != pdTRUE) return;

    bool wifi_failed = strcmp(line, "WIFI:ERROR") == 0;
    bool blocks_failed = strcmp(line, "BLOCKS:ERROR") == 0;
    if (strcmp(line, "NODEMCU:READY") == 0) {
        s_node_ready = true;
        s_wifi_revision++;
        s_blocks_revision++;
        s_next_wifi_attempt_ms = 0;
        s_next_blocks_attempt_ms = 0;
    } else if (strcmp(line, "WIFI:OK") == 0) {
        s_wifi_done_revision = s_wifi_inflight_revision;
        s_next_blocks_attempt_ms = 0;
    } else if (strcmp(line, "BLOCKS:OK") == 0) {
        s_blocks_done_revision = s_blocks_inflight_revision;
    }

    xSemaphoreGive(s_config_lock);
    if (wifi_failed) {
        ESP_LOGW(TAG, "NodeMCU rejected router Wi-Fi configuration; will retry");
    }
    if (blocks_failed) {
        ESP_LOGW(TAG, "NodeMCU rejected the DNS blocklist; will retry");
    }
}

static void read_node_status(void)
{
    uint8_t byte;
    while (uart_read_bytes(NODEMCU_UART_PORT, &byte, 1, 0) > 0) {
        if (byte == '\n') {
            if (!s_status_overflow && s_status_length > 0) {
                s_status_line[s_status_length] = '\0';
                handle_node_status(s_status_line);
            }
            s_status_length = 0;
            s_status_overflow = false;
        } else if (byte != '\r' && byte >= 0x20 && byte <= 0x7e &&
                   !s_status_overflow) {
            if (s_status_length + 1 < sizeof(s_status_line)) {
                s_status_line[s_status_length++] = (char)byte;
            } else {
                s_status_overflow = true;
            }
        }
    }
}

static void maybe_send_sync(void)
{
    nodemcu_config_t config;
    sync_action_t action = SYNC_NONE;
    int64_t now_ms = esp_timer_get_time() / 1000;

    if (xSemaphoreTake(s_config_lock, pdMS_TO_TICKS(100)) != pdTRUE) return;
    if (s_config_ready && s_node_ready) {
        if (s_wifi_done_revision != s_wifi_revision &&
            now_ms >= s_next_wifi_attempt_ms) {
            config = s_config;
            s_wifi_inflight_revision = s_wifi_revision;
            s_next_wifi_attempt_ms = now_ms + NODEMCU_SYNC_RETRY_MS;
            action = SYNC_WIFI;
        } else if (s_wifi_done_revision == s_wifi_revision &&
                   s_blocks_done_revision != s_blocks_revision &&
                   now_ms >= s_next_blocks_attempt_ms) {
            config = s_config;
            s_blocks_inflight_revision = s_blocks_revision;
            s_next_blocks_attempt_ms = now_ms + NODEMCU_SYNC_RETRY_MS;
            action = SYNC_BLOCKS;
        }
    }
    xSemaphoreGive(s_config_lock);

    if (action == SYNC_WIFI) {
        char node_ip[16];
        format_ipv4_be(config.node_ip_be, node_ip);
        ESP_LOGI(TAG, "Sending Wi-Fi configuration to NodeMCU (DNS IP %s)",
                 node_ip);
        esp_err_t err = send_wifi_config(&config);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "NodeMCU Wi-Fi configuration send failed: %s",
                     esp_err_to_name(err));
        }
    } else if (action == SYNC_BLOCKS) {
        esp_err_t err = send_blocklist(&config);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "NodeMCU blocklist sync failed: %s",
                     esp_err_to_name(err));
        }
    }
}

static esp_err_t send_system_info(void)
{
    usb_wan_status_t wan;
    usb_cdc_ecm_wan_get_status(&wan);

    dns_proxy_stats_t dns;
    dns_server_get_stats(&dns);

    char wan_ip[16];
    format_ipv4_be(wan.has_ip ? wan.ip_be : 0, wan_ip);

    const esp_app_desc_t *app = esp_app_get_description();
    int64_t uptime_seconds = esp_timer_get_time() / 1000000LL;
    unsigned long heap_free =
        (unsigned long)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    unsigned long psram_free =
        (unsigned long)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);

    char line[192];
    int length = snprintf(
        line, sizeof(line),
        "SYSINFO,%llu,%s,%lu,%lu,%s,%s,%llu,%llu,%lu,%lu\n",
        (unsigned long long)uptime_seconds, app->version, heap_free, psram_free,
        wan.link_up ? "UP" : "DOWN", wan_ip,
        (unsigned long long)wan.rx_bytes, (unsigned long long)wan.tx_bytes,
        (unsigned long)dns.queries_total,
        (unsigned long)dns.queries_blocked);
    if (length < 0 || (size_t)length >= sizeof(line)) {
        return ESP_ERR_INVALID_SIZE;
    }

    return uart_write_all(line, (size_t)length);
}

static void nodemcu_serial_task(void *arg)
{
    (void)arg;
    int64_t last_report_ms = 0;

    while (true) {
        read_node_status();
        maybe_send_sync();

        int64_t now_ms = esp_timer_get_time() / 1000;
        bool node_ready = false;
        if (xSemaphoreTake(s_config_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
            node_ready = s_node_ready;
            xSemaphoreGive(s_config_lock);
        }
        if (node_ready && now_ms - last_report_ms >= NODEMCU_REPORT_INTERVAL_MS) {
            esp_err_t err = send_system_info();
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Failed to send router telemetry: %s",
                         esp_err_to_name(err));
            }
            last_report_ms = now_ms;
        }
        vTaskDelay(pdMS_TO_TICKS(NODEMCU_SYNC_WAIT_MS));
    }
}

esp_err_t nodemcu_bridge_init(void)
{
    if (s_initialized) return ESP_ERR_INVALID_STATE;
    if (CONFIG_ROUTER_NODEMCU_UART_TX_GPIO ==
        CONFIG_ROUTER_NODEMCU_UART_RX_GPIO) {
        return ESP_ERR_INVALID_ARG;
    }

    s_config_lock = xSemaphoreCreateMutex();
    if (!s_config_lock) return ESP_ERR_NO_MEM;

    const uart_config_t config = {
        .baud_rate = CONFIG_ROUTER_NODEMCU_UART_BAUDRATE,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    esp_err_t err = uart_param_config(NODEMCU_UART_PORT, &config);
    if (err == ESP_OK) {
        err = uart_set_pin(NODEMCU_UART_PORT,
                           CONFIG_ROUTER_NODEMCU_UART_TX_GPIO,
                           CONFIG_ROUTER_NODEMCU_UART_RX_GPIO,
                           UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    }
    if (err == ESP_OK) {
        err = uart_driver_install(NODEMCU_UART_PORT,
                                  NODEMCU_UART_BUFFER_SIZE,
                                  NODEMCU_UART_BUFFER_SIZE, 0, NULL, 0);
    }
    if (err != ESP_OK) {
        vSemaphoreDelete(s_config_lock);
        s_config_lock = NULL;
        return err;
    }

    s_initialized = true;
    err = nodemcu_bridge_sync_config();
    if (err != ESP_OK) {
        uart_driver_delete(NODEMCU_UART_PORT);
        vSemaphoreDelete(s_config_lock);
        s_config_lock = NULL;
        s_initialized = false;
        return err;
    }

    if (xTaskCreate(nodemcu_serial_task, "nodemcu_serial", 6144, NULL, 3,
                    NULL) != pdPASS) {
        uart_driver_delete(NODEMCU_UART_PORT);
        vSemaphoreDelete(s_config_lock);
        s_config_lock = NULL;
        s_initialized = false;
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG,
             "NodeMCU UART1 ready on TX GPIO %d RX GPIO %d at %d baud",
             CONFIG_ROUTER_NODEMCU_UART_TX_GPIO,
             CONFIG_ROUTER_NODEMCU_UART_RX_GPIO,
             CONFIG_ROUTER_NODEMCU_UART_BAUDRATE);
    return ESP_OK;
}
