#pragma once

#include "esp_err.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool enabled;
    bool exit_node;
    bool advertise_wan;
    bool wan_napt;
    bool running;
    bool connected;
    uint32_t vpn_ip_host;
    int peer_count;
} tailscale_status_t;

esp_err_t tailscale_router_init(void);
esp_err_t tailscale_router_start(void);
esp_err_t tailscale_router_stop(void);
esp_err_t tailscale_router_set_enabled(bool enabled);
esp_err_t tailscale_router_set_auth_key(const char *auth_key);
esp_err_t tailscale_router_set_hostname(const char *hostname);
esp_err_t tailscale_router_set_exit_node(bool enabled);
esp_err_t tailscale_router_set_derp_region(uint16_t region);  /* 0 = HKG default, see DERP region IDs */
esp_err_t tailscale_router_refresh_routes(void);
esp_err_t tailscale_router_set_advertise_wan(bool enabled);
esp_err_t tailscale_router_set_wan_napt(bool enabled);
void tailscale_router_get_status(tailscale_status_t *out);

#ifdef __cplusplus
}
#endif
