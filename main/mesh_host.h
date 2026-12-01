#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_mesh.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool running;
    bool is_root;
    int layer;
    int routing_table_size;
    uint8_t mesh_id[6];
    uint8_t parent_bssid[6];
    uint32_t to_ds_packets;
    uint64_t to_ds_bytes;
} mesh_host_status_t;

esp_err_t mesh_host_prepare(void);
esp_err_t mesh_host_start(void);
esp_err_t mesh_host_stop(void);
void mesh_host_get_status(mesh_host_status_t *out_status);
int mesh_host_get_routing_table(mesh_addr_t *out_table, int max_entries);

#ifdef __cplusplus
}
#endif
