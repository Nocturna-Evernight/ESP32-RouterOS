#pragma once

/**
 * Compile-time initial factory defaults for ESP32-S3-N16R8 Router Firmware.
 * Runtime changes via terminal (`uci set ... && uci commit`) are persisted in NVS.
 */

#define ROUTER_FW_NAME              "esp32s3-wrt"
#define ROUTER_FW_VERSION           "1.0.0"

#define ROUTER_DEFAULT_HOSTNAME     "s3-wrt"
#define ROUTER_DEFAULT_LOCAL_DOMAIN "router.lan"
#define ROUTER_DEFAULT_ADMIN_USER   "root"
#define ROUTER_DEFAULT_ADMIN_PASS   "esp32s3wrt"

#define ROUTER_DEFAULT_AP_SSID      "ESP32S3-WRT"
#define ROUTER_DEFAULT_AP_PASS      "OpenWrtS3Pass"
#define ROUTER_DEFAULT_AP_CHANNEL   6
#define ROUTER_DEFAULT_AP_MAX_CONN  8

#define ROUTER_DEFAULT_LAN_IP       "192.168.4.1"
#define ROUTER_DEFAULT_LAN_NETMASK  "255.255.255.0"
#define ROUTER_DEFAULT_DHCP_START   "192.168.4.100"
#define ROUTER_DEFAULT_DHCP_END     "192.168.4.199"

#define ROUTER_DEFAULT_DNS1         "1.1.1.1"
#define ROUTER_DEFAULT_DNS2         "8.8.8.8"

#ifndef CONFIG_ROUTER_NETCAT_PORT
#define CONFIG_ROUTER_NETCAT_PORT   2323
#endif

#ifndef CONFIG_ROUTER_OTA_DEFAULT_PORT
#define CONFIG_ROUTER_OTA_DEFAULT_PORT 8080
#endif

#define ROUTER_DEFAULT_MESH_ID_HEX  "77:52:54:53:33:01"
#define ROUTER_DEFAULT_MESH_PASS    "MeshHostS3Secret"
#define ROUTER_DEFAULT_MESH_CHANNEL 6
#define ROUTER_DEFAULT_MESH_LAYERS  6
#define ROUTER_DEFAULT_MESH_MAXCONN 6
