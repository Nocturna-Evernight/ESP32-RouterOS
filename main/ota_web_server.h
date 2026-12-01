#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool running;
    uint16_t port;
    int64_t remaining_sec; /* -1 if no auto-timeout */
    uint32_t bytes_received;
} ota_server_status_t;

esp_err_t ota_web_server_start(uint16_t port, uint32_t timeout_sec);
esp_err_t ota_web_server_stop(void);
void ota_web_server_get_status(ota_server_status_t *out_status);

#ifdef __cplusplus
}
#endif
