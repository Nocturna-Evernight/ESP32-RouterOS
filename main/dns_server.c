#include "dns_server.h"
#include "router_config.h"
#include "usb_cdc_ecm_wan.h"
#include "dns_sinkhole.h"

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/select.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"

static const char *TAG = "dns_proxy";

#define DNS_PORT            53
#define DNS_MAX_PKT         512
#define MAX_PENDING_REQS    16
#define DNS_SECONDARY_RETRY_MS 1000
#define DNS_PENDING_TIMEOUT_MS 5000

typedef struct {
    bool in_use;
    bool secondary_sent;
    uint16_t tx_id;
    struct sockaddr_in client_addr;
    TickType_t created_tick;
    uint32_t primary_dns_be;
    uint32_t secondary_dns_be;
    uint16_t query_len;
    uint8_t query[DNS_MAX_PKT];
} dns_pending_t;

static dns_proxy_stats_t s_stats = {0};
static dns_pending_t s_pending[MAX_PENDING_REQS];

static bool extract_dns_qname(const uint8_t *pkt, size_t len, char *out_name, size_t max_len)
{
    if (len < 13 || max_len < 2) return false;
    size_t pos = 12;
    size_t out_pos = 0;

    while (pos < len) {
        uint8_t label_len = pkt[pos++];
        if (label_len == 0) {
            if (out_pos > 0 && out_name[out_pos - 1] == '.') {
                out_name[out_pos - 1] = '\0';
            } else {
                out_name[out_pos] = '\0';
            }
            return out_pos > 0;
        }
        if ((label_len & 0xC0) != 0 || pos + label_len > len) {
            return false;
        }
        if (out_pos + label_len + 2 >= max_len) {
            return false;
        }
        memcpy(out_name + out_pos, pkt + pos, label_len);
        out_pos += label_len;
        out_name[out_pos++] = '.';
        pos += label_len;
    }
    return false;
}

static bool domain_matches_suffix(const char *query, const char *pattern)
{
    size_t qlen = strlen(query);
    size_t plen = strlen(pattern);
    if (plen == 0 || qlen < plen) return false;
    if (strcasecmp(query, pattern) == 0) return true;
    if (qlen > plen && query[qlen - plen - 1] == '.' && strcasecmp(query + qlen - plen, pattern) == 0) {
        return true;
    }
    return false;
}

static size_t build_local_a_reply(const uint8_t *req, size_t req_len, uint8_t *resp, uint32_t ip_be)
{
    if (req_len < 12 || req_len + 16 > DNS_MAX_PKT) return 0;
    memcpy(resp, req, req_len);
    resp[2] = 0x81; /* QR=1, RD=1 */
    resp[3] = 0x80; /* RA=1, RCODE=0 */
    resp[6] = 0x00;
    resp[7] = 0x01; /* ANCOUNT = 1 */
    resp[8] = 0x00; resp[9] = 0x00;
    resp[10] = 0x00; resp[11] = 0x00;

    size_t p = req_len;
    resp[p++] = 0xC0; resp[p++] = 0x0C; /* Pointer to QNAME */
    resp[p++] = 0x00; resp[p++] = 0x01; /* TYPE A */
    resp[p++] = 0x00; resp[p++] = 0x01; /* CLASS IN */
    resp[p++] = 0x00; resp[p++] = 0x00; resp[p++] = 0x00; resp[p++] = 60; /* TTL 60s */
    resp[p++] = 0x00; resp[p++] = 0x04; /* RDLENGTH 4 */
    memcpy(resp + p, &ip_be, 4);
    p += 4;
    return p;
}

static size_t build_nxdomain_reply(const uint8_t *req, size_t req_len, uint8_t *resp)
{
    if (req_len < 12 || req_len > DNS_MAX_PKT) return 0;
    memcpy(resp, req, req_len);
    resp[2] = 0x81;
    resp[3] = 0x83; /* RCODE = 3 (NXDOMAIN) */
    resp[6] = 0x00; resp[7] = 0x00;
    resp[8] = 0x00; resp[9] = 0x00;
    resp[10] = 0x00; resp[11] = 0x00;
    return req_len;
}

static void dns_proxy_task(void *arg)
{
    (void)arg;
    int lan_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int wan_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (lan_sock < 0 || wan_sock < 0) {
        ESP_LOGE(TAG, "Failed to open DNS sockets");
        vTaskDelete(NULL);
        return;
    }

    int reuse = 1;
    setsockopt(lan_sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in bind_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(DNS_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(lan_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        ESP_LOGE(TAG, "Failed to bind UDP :53");
        close(lan_sock);
        close(wan_sock);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "OpenWRT-style DNS Forwarder & Adblock active on UDP :53");

    uint8_t buf[DNS_MAX_PKT];
    uint8_t reply[DNS_MAX_PKT];

    while (1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lan_sock, &rfds);
        FD_SET(wan_sock, &rfds);
        int maxfd = (lan_sock > wan_sock ? lan_sock : wan_sock) + 1;
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };

        int sel = select(maxfd, &rfds, NULL, NULL, &tv);
        TickType_t now = xTaskGetTickCount();
        for (int i = 0; i < MAX_PENDING_REQS; i++) {
            dns_pending_t *pending = &s_pending[i];
            if (!pending->in_use) continue;

            TickType_t age = now - pending->created_tick;
            if (!pending->secondary_sent && pending->secondary_dns_be != 0 &&
                pending->secondary_dns_be != pending->primary_dns_be &&
                age >= pdMS_TO_TICKS(DNS_SECONDARY_RETRY_MS)) {
                struct sockaddr_in secondary_addr = {
                    .sin_family = AF_INET,
                    .sin_port = htons(DNS_PORT),
                    .sin_addr.s_addr = pending->secondary_dns_be,
                };
                if (sendto(wan_sock, pending->query, pending->query_len, 0,
                           (struct sockaddr *)&secondary_addr, sizeof(secondary_addr)) < 0) {
                    ESP_LOGW(TAG, "Failed to retry DNS query with secondary resolver");
                }
                pending->secondary_sent = true;
            }
            if (age >= pdMS_TO_TICKS(DNS_PENDING_TIMEOUT_MS)) {
                pending->in_use = false;
            }
        }
        if (sel <= 0) continue;

        /* 1. Inbound query from LAN Wi-Fi Client */
        if (FD_ISSET(lan_sock, &rfds)) {
            struct sockaddr_in cli_addr;
            socklen_t clen = sizeof(cli_addr);
            ssize_t rlen = recvfrom(lan_sock, buf, sizeof(buf), 0, (struct sockaddr *)&cli_addr, &clen);
            if (rlen >= 12) {
                const router_config_t *cfg = router_config_active();
                if (!cfg->dns_proxy_enabled) continue;

                s_stats.queries_total++;
                char qname[128] = {0};
                bool has_name = extract_dns_qname(buf, (size_t)rlen, qname, sizeof(qname));

                bool handled = false;
                if (has_name) {
                    /* Local hostname resolution (<hostname>.<local_domain> or <local_domain>) */
                    char fqdn[68];
                    snprintf(fqdn, sizeof(fqdn), "%s.%s", cfg->hostname, cfg->local_domain);
                    if (strcasecmp(qname, cfg->local_domain) == 0 ||
                        strcasecmp(qname, fqdn) == 0 ||
                        strcasecmp(qname, cfg->hostname) == 0) {
                        size_t out_len = build_local_a_reply(buf, (size_t)rlen, reply, cfg->lan_ip_be);
                        if (out_len > 0) {
                            sendto(lan_sock, reply, out_len, 0, (struct sockaddr *)&cli_addr, clen);
                            s_stats.queries_local++;
                            handled = true;
                        }
                    }

                    /* Local LAN static host entries (<label>.<local_domain> or <label>) */
                    if (!handled) {
                        for (int i = 0; i < MAX_STATIC_LEASES; i++) {
                            const static_lease_t *sl = &cfg->static_leases[i];
                            if (!sl->active || sl->label[0] == '\0' || sl->ip_be == 0) continue;
                            char host_fqdn[56];
                            snprintf(host_fqdn, sizeof(host_fqdn), "%s.%s", sl->label, cfg->local_domain);
                            if (strcasecmp(qname, sl->label) == 0 || strcasecmp(qname, host_fqdn) == 0) {
                                size_t out_len = build_local_a_reply(buf, (size_t)rlen, reply, sl->ip_be);
                                if (out_len > 0) {
                                    sendto(lan_sock, reply, out_len, 0, (struct sockaddr *)&cli_addr, clen);
                                    s_stats.queries_local++;
                                    handled = true;
                                }
                                break;
                            }
                        }
                    }

                    /* DNS Adblock / Domain Blocklist */
                    if (!handled) {
                        if (has_name && dns_sinkhole_matches(qname)) {
                            size_t out_len = build_nxdomain_reply(buf, (size_t)rlen, reply);
                            if (out_len > 0) {
                                sendto(lan_sock, reply, out_len, 0, (struct sockaddr *)&cli_addr, clen);
                                s_stats.queries_blocked++;
                                handled = true;
                            }
                        }
                    }
                    if (!handled) {
                        for (int i = 0; i < MAX_DNS_BLOCKLIST; i++) {
                            if (cfg->dns_blocklist[i].active &&
                                domain_matches_suffix(qname, cfg->dns_blocklist[i].domain)) {
                                size_t out_len = build_nxdomain_reply(buf, (size_t)rlen, reply);
                                if (out_len > 0) {
                                    sendto(lan_sock, reply, out_len, 0, (struct sockaddr *)&cli_addr, clen);
                                    s_stats.queries_blocked++;
                                    handled = true;
                                }
                                break;
                            }
                        }
                    }
                }

                if (!handled) {
                    /* Forward to upstream DNS */
                    usb_wan_status_t wan;
                    usb_cdc_ecm_wan_get_status(&wan);
                    uint32_t target_dns = cfg->upstream_dns1_be;
                    if (target_dns == 0 && wan.dns1_be != 0) {
                        target_dns = wan.dns1_be;
                    }

                    if (target_dns != 0) {
                        uint16_t tx_id = ((uint16_t)buf[0] << 8) | buf[1];
                        int slot = 0;
                        TickType_t oldest = portMAX_DELAY;
                        for (int i = 0; i < MAX_PENDING_REQS; i++) {
                            if (!s_pending[i].in_use) {
                                slot = i;
                                break;
                            }
                            if (s_pending[i].created_tick < oldest) {
                                oldest = s_pending[i].created_tick;
                                slot = i;
                            }
                        }
                        s_pending[slot].in_use = true;
                        s_pending[slot].secondary_sent = false;
                        s_pending[slot].tx_id = tx_id;
                        s_pending[slot].client_addr = cli_addr;
                        s_pending[slot].created_tick = xTaskGetTickCount();
                        s_pending[slot].primary_dns_be = target_dns;
                        s_pending[slot].secondary_dns_be = cfg->upstream_dns2_be;
                        s_pending[slot].query_len = (uint16_t)rlen;
                        memcpy(s_pending[slot].query, buf, (size_t)rlen);

                        struct sockaddr_in up_addr = {
                            .sin_family = AF_INET,
                            .sin_port = htons(DNS_PORT),
                            .sin_addr.s_addr = target_dns,
                        };
                        sendto(wan_sock, buf, (size_t)rlen, 0, (struct sockaddr *)&up_addr, sizeof(up_addr));
                        s_stats.queries_forwarded++;
                    }
                }
            }
        }

        /* 2. Upstream DNS response -> Relay back to requesting LAN client */
        if (FD_ISSET(wan_sock, &rfds)) {
            struct sockaddr_in up_from;
            socklen_t ulen = sizeof(up_from);
            ssize_t rlen = recvfrom(wan_sock, buf, sizeof(buf), 0, (struct sockaddr *)&up_from, &ulen);
            if (rlen >= 12) {
                uint16_t tx_id = ((uint16_t)buf[0] << 8) | buf[1];
                for (int i = 0; i < MAX_PENDING_REQS; i++) {
                    bool from_primary = up_from.sin_addr.s_addr == s_pending[i].primary_dns_be;
                    bool from_secondary = s_pending[i].secondary_sent &&
                                          up_from.sin_addr.s_addr == s_pending[i].secondary_dns_be;
                    if (s_pending[i].in_use && s_pending[i].tx_id == tx_id &&
                        (from_primary || from_secondary)) {
                        sendto(lan_sock, buf, (size_t)rlen, 0,
                               (struct sockaddr *)&s_pending[i].client_addr,
                               sizeof(s_pending[i].client_addr));
                        s_pending[i].in_use = false;
                        break;
                    }
                }
            }
        }
    }
}

esp_err_t dns_server_init(void)
{
    xTaskCreatePinnedToCore(dns_proxy_task, "dns_proxy", 4096, NULL, 5, NULL, 1);
    return ESP_OK;
}

void dns_server_get_stats(dns_proxy_stats_t *out_stats)
{
    if (out_stats) *out_stats = s_stats;
}
