#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_ota_ops.h"

#include "router_config.h"
#include "usb_cdc_ecm_wan.h"
#include "wifi_router_nat.h"
#include "dns_server.h"
#include "mesh_host.h"
#include "ota_web_server.h"
#include "terminal_shell.h"
#include "dns_sinkhole.h"
#include "tailscale_router.h"
#include "gemini_assistant.h"

static const char *TAG = "s3_wrt_main";

#define OTA_HEALTH_WINDOW_MS (60UL * 60UL * 1000UL)

static void ota_health_check_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(OTA_HEALTH_WINDOW_MS));

    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "OTA image confirmed after one hour of operation");
    } else {
        ESP_LOGE(TAG, "Failed to confirm OTA image after health window: %s", esp_err_to_name(err));
    }
    vTaskDelete(NULL);
}

static void schedule_ota_health_check(void)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    esp_err_t err = running ? esp_ota_get_state_partition(running, &state) : ESP_FAIL;
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Unable to inspect running OTA image state: %s", esp_err_to_name(err));
        return;
    }
    if (state != ESP_OTA_IMG_PENDING_VERIFY) {
        return;
    }

    if (xTaskCreate(ota_health_check_task, "ota_health_check", 3072, NULL,
                    tskIDLE_PRIORITY + 1, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Cannot start OTA health timer; rebooting to trigger rollback");
        esp_restart();
    }
    ESP_LOGW(TAG, "OTA image is pending verification; any reset during the next hour will roll back");
}

void app_main(void)
{
    terminal_shell_log_hook_init();

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(gemini_assistant_init());

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    ESP_ERROR_CHECK(router_config_init());
    const router_config_t *cfg = router_config_active();

    ESP_LOGI(TAG, "Booting ESP32-S3-N16R8 Wireless Router (%s.%s)", cfg->hostname, cfg->local_domain);

    /* Start SoftAP + LwIP NAPT + MAC ACL + L3 Firewall */
    ESP_ERROR_CHECK(wifi_router_nat_init());

    /* Start OpenWRT-style UDP :53 DNS Proxy & Adblock */
    ESP_ERROR_CHECK(dns_server_init());

    /* Start USB Host CDC-ECM WAN with Windows CD-ROM Zero-CD bypass */
    ESP_ERROR_CHECK(usb_cdc_ecm_wan_init());

    /* Mount LittleFS and load the persisted DNS sinkhole list */
    ESP_ERROR_CHECK(dns_sinkhole_init());

    /* Tailscale is opt-in and credentials remain in the NVS tailscale namespace */
    ESP_ERROR_CHECK(tailscale_router_init());

    /* If configured to boot directly into Mesh Root Host mode, bring up ESP-WIFI-MESH */
    if (cfg->mesh.enabled) {
        ESP_LOGI(TAG, "Mesh Root Host flag enabled in NVS; starting ESP-WIFI-MESH root...");
        mesh_host_start();
    }

    /*
     * OTA Web Server remains strictly OFFLINE at boot.
     * It only goes live when explicitly started via terminal (`ota server start`).
     */
    ESP_ERROR_CHECK(terminal_shell_init());
    schedule_ota_health_check();

    ESP_LOGI(TAG, "System ready. Netcat shell on port %u | OTA web server OFFLINE", cfg->netcat_port);
}
