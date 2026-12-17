#include "temperature_monitor.h"

#include "driver/temperature_sensor.h"
#include "esp_log.h"

static const char *TAG = "temperature";
static temperature_sensor_handle_t s_sensor;

esp_err_t temperature_monitor_init(void)
{
    const temperature_sensor_config_t config =
        TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 80);
    esp_err_t err = temperature_sensor_install(&config, &s_sensor);
    if (err != ESP_OK) return err;
    err = temperature_sensor_enable(s_sensor);
    if (err != ESP_OK) {
        esp_err_t cleanup_err = temperature_sensor_uninstall(s_sensor);
        if (cleanup_err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to uninstall temperature sensor after enable error: %s",
                     esp_err_to_name(cleanup_err));
        }
        s_sensor = NULL;
    }
    return err;
}

esp_err_t temperature_monitor_read(float *out_celsius)
{
    if (!out_celsius) return ESP_ERR_INVALID_ARG;
    if (!s_sensor) return ESP_ERR_INVALID_STATE;
    return temperature_sensor_get_celsius(s_sensor, out_celsius);
}
