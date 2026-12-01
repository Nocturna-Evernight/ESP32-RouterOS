#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#define GEMINI_RESPONSE_MAX 32768

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*gemini_output_fn)(void *ctx, const char *fmt, ...);

typedef enum {
    GEMINI_ROUTE_AUTO = 0,
    GEMINI_ROUTE_S3 = 2,
} gemini_route_t;

esp_err_t gemini_assistant_init(void);
bool gemini_assistant_configured(void);

esp_err_t gemini_assistant_set_key(const char *key);
esp_err_t gemini_assistant_clear_key(void);
esp_err_t gemini_assistant_set_model(const char *model);
esp_err_t gemini_assistant_set_route(gemini_route_t route);

void gemini_assistant_status(gemini_output_fn out, void *ctx);
esp_err_t gemini_assistant_request(const char *prompt, const char *device_context,
                                   char *response, size_t response_size);

#ifdef __cplusplus
}
#endif
