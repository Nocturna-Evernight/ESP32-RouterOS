#pragma once

#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t queries_total;
    uint32_t queries_local;
    uint32_t queries_blocked;
    uint32_t queries_forwarded;
} dns_proxy_stats_t;

esp_err_t dns_server_init(void);
void dns_server_get_stats(dns_proxy_stats_t *out_stats);

#ifdef __cplusplus
}
#endif
