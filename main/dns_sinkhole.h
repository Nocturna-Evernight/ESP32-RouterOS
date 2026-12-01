#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t dns_sinkhole_init(void);
esp_err_t dns_sinkhole_add(const char *domain);
esp_err_t dns_sinkhole_remove(const char *domain);
bool dns_sinkhole_matches(const char *domain);
int dns_sinkhole_count(void);
void dns_sinkhole_list(void (*out_fn)(void *ctx, const char *domain), void *ctx);

#ifdef __cplusplus
}
#endif
