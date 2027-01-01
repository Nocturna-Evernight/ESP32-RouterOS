#include "terminal_shell.h"
#include "router_config.h"
#include "router_defaults.h"
#include "usb_cdc_ecm_wan.h"
#include "wifi_router_nat.h"
#include "dns_server.h"
#include "mesh_host.h"
#include "ota_web_server.h"
#include "dns_sinkhole.h"
#include "tailscale_router.h"
#include "microlink.h"
#include "gemini_assistant.h"
#include "task_queue.h"
#include "nodemcu_bridge.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "ping/ping_sock.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "netif/etharp.h"
#include "cJSON.h"

static const char *TAG = "term_shell";
static bool s_task_queue_ready;

/* ---------- Ring Buffer Log Tap (`logread`) ---------- */
#define LOG_RING_SIZE 8192
static char s_log_ring[LOG_RING_SIZE];
static size_t s_log_head = 0;
static bool s_log_wrapped = false;
static SemaphoreHandle_t s_log_mux = NULL;
static vprintf_like_t s_orig_vprintf = NULL;

static int ring_vprintf(const char *fmt, va_list args)
{
    va_list copy;
    va_copy(copy, args);
    char line[256];
    int len = vsnprintf(line, sizeof(line), fmt, copy);
    va_end(copy);

    if (len > 0 && s_log_mux) {
        size_t store = (size_t)len >= sizeof(line) ? sizeof(line) - 1 : (size_t)len;
        if (xSemaphoreTake(s_log_mux, 0) == pdTRUE) {
            for (size_t i = 0; i < store; i++) {
                s_log_ring[s_log_head++] = line[i];
                if (s_log_head >= LOG_RING_SIZE) {
                    s_log_head = 0;
                    s_log_wrapped = true;
                }
            }
            xSemaphoreGive(s_log_mux);
        }
    }

    return s_orig_vprintf ? s_orig_vprintf(fmt, args) : vprintf(fmt, args);
}

void terminal_shell_log_hook_init(void)
{
    s_log_mux = xSemaphoreCreateMutex();
    s_orig_vprintf = esp_log_set_vprintf(ring_vprintf);
}

/* ---------- Output Abstraction (Socket or UART) ---------- */
typedef struct {
    int sock; /* >= 0 for TCP Netcat socket, -1 for UART0 stdout */
    bool close_requested;
    char *capture;
    size_t capture_len;
    size_t capture_size;
    bool capture_truncated;
} shell_io_t;

static int shell_printf(void *ctx, const char *fmt, ...)
{
    shell_io_t *io = (shell_io_t *)ctx;
    char local_buf[512];
    char *buf = local_buf;
    va_list ap;
    va_start(ap, fmt);
    va_list measure_ap;
    va_copy(measure_ap, ap);
    int len = vsnprintf(NULL, 0, fmt, measure_ap);
    va_end(measure_ap);
    if (len <= 0) {
        va_end(ap);
        return len;
    }

    if ((size_t)len >= sizeof(local_buf)) {
        buf = heap_caps_malloc((size_t)len + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!buf) buf = malloc((size_t)len + 1);
        if (!buf) {
            va_end(ap);
            strlcpy(local_buf, "[output omitted: insufficient memory]\n", sizeof(local_buf));
            len = (int)strlen(local_buf);
        } else {
            vsnprintf(buf, (size_t)len + 1, fmt, ap);
        }
    } else {
        vsnprintf(local_buf, sizeof(local_buf), fmt, ap);
    }
    va_end(ap);

    size_t send_len = (size_t)len;
    if (io->capture && io->capture_size > 0) {
        size_t remaining = io->capture_len < io->capture_size ?
                           io->capture_size - io->capture_len - 1 : 0;
        size_t copy_len = send_len < remaining ? send_len : remaining;
        if (copy_len > 0) {
            memcpy(io->capture + io->capture_len, buf, copy_len);
            io->capture_len += copy_len;
        }
        if (copy_len < send_len) io->capture_truncated = true;
        io->capture[io->capture_len] = '\0';
        if (buf != local_buf) free(buf);
        return (int)copy_len;
    }
    if (io->sock >= 0) {
        size_t sent = 0;
        while (sent < send_len) {
            ssize_t result = send(io->sock, buf + sent, send_len - sent, 0);
            if (result <= 0) break;
            sent += (size_t)result;
        }
        send_len = sent;
    } else {
        send_len = fwrite(buf, 1, send_len, stdout);
        fflush(stdout);
    }
    if (buf != local_buf) free(buf);
    return (int)send_len;
}

/* ---------- Ping Callback Helpers ---------- */
typedef struct {
    shell_io_t *io;
    SemaphoreHandle_t done_sem;
} ping_ctx_t;

static void on_ping_success(esp_ping_handle_t hdl, void *args)
{
    ping_ctx_t *p = (ping_ctx_t *)args;
    uint8_t ttl = 0;
    uint16_t seqno = 0;
    uint32_t elapsed_time = 0, recv_len = 0;
    ip_addr_t target_addr;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TTL, &ttl, sizeof(ttl));
    esp_ping_get_profile(hdl, ESP_PING_PROF_IPADDR, &target_addr, sizeof(target_addr));
    esp_ping_get_profile(hdl, ESP_PING_PROF_SIZE, &recv_len, sizeof(recv_len));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed_time, sizeof(elapsed_time));

    shell_printf(p->io, "%lu bytes from %s: icmp_seq=%u ttl=%u time=%lu ms\n",
                 (unsigned long)recv_len, ipaddr_ntoa(&target_addr),
                 seqno, ttl, (unsigned long)elapsed_time);
}

static void on_ping_timeout(esp_ping_handle_t hdl, void *args)
{
    ping_ctx_t *p = (ping_ctx_t *)args;
    uint16_t seqno = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    shell_printf(p->io, "Request timeout for icmp_seq %u\n", seqno);
}
static void on_ping_end(esp_ping_handle_t hdl, void *args)
{
    ping_ctx_t *p = (ping_ctx_t *)args;
    uint32_t tx = 0, rx = 0, total_ms = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_REQUEST, &tx, sizeof(tx));
    esp_ping_get_profile(hdl, ESP_PING_PROF_REPLY, &rx, sizeof(rx));
    esp_ping_get_profile(hdl, ESP_PING_PROF_DURATION, &total_ms, sizeof(total_ms));
    shell_printf(p->io, "--- %lu packets transmitted, %lu received, time %lu ms ---\n",
                 (unsigned long)tx, (unsigned long)rx, (unsigned long)total_ms);
    xSemaphoreGive(p->done_sem);
}

static bool parse_cidr_or_any(const char *str, uint32_t *out_ip_be, uint32_t *out_mask_be)
{
    if (!str || !out_ip_be || !out_mask_be) return false;
    if (strcasecmp(str, "any") == 0 || strcmp(str, "0.0.0.0/0") == 0) {
        *out_ip_be = 0;
        *out_mask_be = 0;
        return true;
    }
    char tmp[32];
    size_t len = strlen(str);
    if (len == 0 || len >= sizeof(tmp)) return false;
    memcpy(tmp, str, len + 1);
    char *slash = strchr(tmp, '/');
    int prefix = 32;
    if (slash) {
        *slash = '\0';
        const char *p = slash + 1;
        if (!*p) return false;
        for (const char *digit = p; *digit; digit++) {
            if (!isdigit((unsigned char)*digit)) return false;
        }
        char *end = NULL;
        unsigned long parsed_prefix = strtoul(p, &end, 10);
        if (*end || parsed_prefix > 32) return false;
        prefix = (int)parsed_prefix;
    }
    uint32_t ip_be;
    if (!parse_ipv4_be(tmp, &ip_be)) return false;
    uint32_t mask_host = (prefix == 0) ? 0 : (0xFFFFFFFFUL << (32 - prefix));
    *out_mask_be = htonl(mask_host);
    *out_ip_be = ip_be & *out_mask_be;
    return true;
}

static void format_fw_cidr(uint32_t ip_be, uint32_t mask_be, char out[20])
{
    if (mask_be == 0) {
        strlcpy(out, "any", 20);
        return;
    }

    uint32_t mask_host = ntohl(mask_be);
    unsigned int prefix = 0;
    while (mask_host & 0x80000000U) {
        prefix++;
        mask_host <<= 1;
    }

    char ip[16];
    format_ipv4_be(ip_be, ip);
    snprintf(out, 20, "%s/%u", ip, prefix);
}

static int tokenize_args(char *line, char *argv[], int max_args)
{
    int argc = 0;
    char *p = line;
    while (*p && argc < max_args) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;

        if (*p == '"' || *p == '\'') {
            char quote = *p++;
            argv[argc++] = p;
            while (*p && *p != quote) p++;
            if (*p == quote) *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
            if (*p) *p++ = '\0';
        }
    }
    return argc;
}

static bool get_shell_station_mac(const shell_io_t *io, uint8_t mac[6])
{
    if (!io || io->sock < 0 || !mac) return false;

    struct sockaddr_in peer = {0};
    socklen_t peer_len = sizeof(peer);
    if (getpeername(io->sock, (struct sockaddr *)&peer, &peer_len) != 0 ||
        peer.sin_family != AF_INET) {
        return false;
    }

    router_sta_info_t stations[10];
    int count = wifi_router_get_clients(stations, 10);
    for (int i = 0; i < count; i++) {
        if (stations[i].ip_be == peer.sin_addr.s_addr) {
            memcpy(mac, stations[i].mac, 6);
            return true;
        }
    }
    return false;
}

static void sinkhole_list_line(void *ctx, const char *domain)
{
    shell_printf((shell_io_t *)ctx, "  %s\n", domain);
}

static bool is_secret_config_key(const char *key)
{
    return strcmp(key, "system.admin_password") == 0 ||
           strcmp(key, "wireless.ap_pass") == 0 ||
           strcmp(key, "mesh.ap_pass") == 0 ||
           strcmp(key, "mesh.router_pass") == 0;
}

static void join_shell_args(char *out, size_t out_size, char *argv[], int start, int argc)
{
    out[0] = '\0';
    for (int i = start; i < argc; i++) {
        if (i > start) strlcat(out, " ", out_size);
        strlcat(out, argv[i], out_size);
    }
}

static void gemini_normalize_command(const char *input, char *output, size_t output_size)
{
    output[0] = '\0';
    if (!input || output_size < 2) return;

    while (*input == ' ' || *input == '\t' || *input == '\r' || *input == '\n') input++;
    if (strncmp(input, "- ", 2) == 0) input += 2;
    while (*input == ' ' || *input == '\t') input++;
    if (*input == '`') input++;
    strlcpy(output, input, output_size);

    size_t len = strlen(output);
    while (len > 0 && (output[len - 1] == ' ' || output[len - 1] == '\t' ||
                       output[len - 1] == '\r' || output[len - 1] == '\n')) {
        output[--len] = '\0';
    }
    if (len > 0 && output[len - 1] == '`') output[--len] = '\0';
    if (len >= 2 && output[0] == '"' && output[len - 1] == '"') {
        memmove(output, output + 1, len - 1);
        output[len - 2] = '\0';
    }
}

static cJSON *gemini_parse_response_json(const char *response)
{
    if (!response) return NULL;

    const char *cursor = response;
    while ((cursor = strchr(cursor, '{')) != NULL) {
        const char *parse_end = NULL;
        cJSON *parsed = cJSON_ParseWithOpts(cursor, &parse_end, false);
        if (parsed && cJSON_IsObject(parsed)) return parsed;
        cJSON_Delete(parsed);
        cursor++;
    }
    return NULL;
}

static void gemini_print_unparsed_response(shell_io_t *io, char *response)
{
    char *json_start = strchr(response, '{');
    if (json_start) {
        char *text_end = json_start;
        while (text_end > response &&
               (text_end[-1] == ' ' || text_end[-1] == '\t' ||
                text_end[-1] == '\r' || text_end[-1] == '\n')) {
            text_end--;
        }
        *text_end = '\0';
        if (response[0]) {
            shell_printf(io, "Assistant: %s\n", response);
        }
        shell_printf(io, "Assistant response could not be interpreted; no commands were run.\n");
        return;
    }
    shell_printf(io, "Assistant: %s\n", response);
}

static bool gemini_command_allowed(const char *command);

static bool scheduled_router_command_allowed(const char *command)
{
    if (!command || !command[0] ||
        strpbrk(command, "&<>$()|`\n\r")) {
        return false;
    }

    if (strncmp(command, "passwd ", 7) == 0 ||
        strncmp(command, "tailscale authkey ", 17) == 0 ||
        strncmp(command, "arona key set ", 14) == 0 ||
        strncmp(command, "gemini key set ", 14) == 0) {
        return false;
    }

    if (strncmp(command, "uci set ", 8) == 0 &&
        (strstr(command, "pass") || strstr(command, "password") ||
         strstr(command, "auth") || strstr(command, "secret") ||
         strstr(command, "key"))) {
        return false;
    }

    if (strncmp(command, "mesh config ", 12) == 0 &&
        (strstr(command, "ap_pass") || strstr(command, "router_pass"))) {
        return false;
    }

    if (strncmp(command, "arona ", 6) == 0 ||
        strncmp(command, "gemini ", 7) == 0) {
        char copy[TASK_QUEUE_SCRIPT_MAX];
        strlcpy(copy, command, sizeof(copy));
        char *argv[4] = {0};
        int argc = tokenize_args(copy, argv, 4);
        bool safe = argc == 2 && strcmp(argv[1], "status") == 0;
        safe = safe || (argc == 3 &&
                        (strcmp(argv[1], "model") == 0 ||
                         strcmp(argv[1], "route") == 0));
        safe = safe || (argc == 3 && strcmp(argv[1], "key") == 0 &&
                        strcmp(argv[2], "clear") == 0);
        if (!safe) return false;
    }

    return true;
}

static bool task_script_allowed(const char *script)
{
    if (!script || !script[0] || strlen(script) >= TASK_QUEUE_SCRIPT_MAX) return false;

    char copy[TASK_QUEUE_SCRIPT_MAX];
    strlcpy(copy, script, sizeof(copy));
    char *cursor = copy;
    unsigned command_count = 0;

    while (cursor) {
        char *separator = strchr(cursor, ';');
        if (separator) *separator = '\0';

        while (*cursor == ' ' || *cursor == '\t') cursor++;
        char *end = cursor + strlen(cursor);
        while (end > cursor && (end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
        if (!cursor[0] ||
            ++command_count > 8 ||
            !scheduled_router_command_allowed(cursor)) {
            return false;
        }

        cursor = separator ? separator + 1 : NULL;
    }
    return true;
}

static bool parse_u32_arg(const char *text, uint32_t *value)
{
    if (!text || !text[0] || !value) return false;
    char *end = NULL;
    unsigned long parsed = strtoul(text, &end, 10);
    if (*end || parsed > UINT32_MAX) return false;
    *value = (uint32_t)parsed;
    return true;
}

static bool parse_hhmm_arg(const char *text, uint8_t *hour, uint8_t *minute)
{
    if (!text || strlen(text) != 5 || text[2] != ':' || !hour || !minute ||
        text[0] < '0' || text[0] > '9' ||
        text[1] < '0' || text[1] > '9' ||
        text[3] < '0' || text[3] > '9' ||
        text[4] < '0' || text[4] > '9') {
        return false;
    }

    uint8_t parsed_hour = (uint8_t)((text[0] - '0') * 10 + text[1] - '0');
    uint8_t parsed_minute = (uint8_t)((text[3] - '0') * 10 + text[4] - '0');
    if (parsed_hour > 23 || parsed_minute > 59) return false;

    *hour = parsed_hour;
    *minute = parsed_minute;
    return true;
}

static bool parse_task_schedule_arg(const char *text,
                                    task_queue_schedule_t *schedule)
{
    if (!text || !schedule) return false;
    if (strcmp(text, "once") == 0) {
        *schedule = TASK_QUEUE_SCHEDULE_ONCE;
        return true;
    }
    if (strcmp(text, "daily") == 0) {
        *schedule = TASK_QUEUE_SCHEDULE_DAILY;
        return true;
    }
    return false;
}

static bool task_command_allowed(const char *command)
{
    if (strchr(command, '|') || strchr(command, '`') ||
        strchr(command, '\n') || strchr(command, '\r')) {
        return false;
    }

    char copy[TASK_QUEUE_SCRIPT_MAX + 64];
    if (strlen(command) >= sizeof(copy)) return false;
    strlcpy(copy, command, sizeof(copy));

    char *argv[8] = {0};
    int argc = tokenize_args(copy, argv, 8);
    if (argc == 2 && strcmp(argv[0], "task") == 0 &&
        strcmp(argv[1], "list") == 0) {
        return true;
    }
    if (argc == 3 && strcmp(argv[0], "task") == 0 &&
        strcmp(argv[1], "cancel") == 0) {
        uint32_t id;
        return parse_u32_arg(argv[2], &id) && id != 0;
    }
    if (argc == 5 && strcmp(argv[0], "task") == 0 &&
        strcmp(argv[1], "add") == 0) {
        uint8_t hour;
        uint8_t minute;
        task_queue_schedule_t schedule;
        return parse_hhmm_arg(argv[2], &hour, &minute) &&
               parse_task_schedule_arg(argv[3], &schedule) &&
               task_script_allowed(argv[4]);
    }
    return false;
}

static bool gemini_command_allowed(const char *command)
{
    if (!command || !command[0]) return false;

    if (strncmp(command, "task ", 5) == 0) {
        return s_task_queue_ready && task_command_allowed(command);
    }

    if (strchr(command, ';') || strchr(command, '|') ||
        strchr(command, '`') || strchr(command, '\n') || strchr(command, '\r')) {
        return false;
    }

    static const char *exact[] = {
        "sysinfo", "sta list", "usb status", "arp", "logread",
        "uci show", "uci show staged", "uci commit", "uci revert",
        "data list", "acl list", "fw rule list", "fw rule reset",
        "fw portmap list", "dhcp host list", "dns block list",
        "mesh status", "mesh topology", "ota server status",
        "ota server stop", "tailscale status", "tailscale routes",
        "tailscale start", "tailscale stop"
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
        if (strcmp(command, exact[i]) == 0) return true;
    }

    static const char *prefixes[] = {
        "ping ", "nslookup ", "wol ", "data ", "acl ", "fw ",
        "dhcp host ", "usb skip_cdrom ", "usb force_cfg ",
        "usb rebind", "mesh ", "ota server start ", "uci set ",
        "tailscale enable ", "tailscale hostname ", "tailscale exit ",
        "tailscale derp ", "tailscale advertise_wan ", "tailscale wan_napt "
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(command, prefixes[i], strlen(prefixes[i])) == 0) {
            if (strncmp(command, "uci set ", 8) == 0 &&
                (strstr(command, "pass") || strstr(command, "password") ||
                 strstr(command, "auth") || strstr(command, "secret") || strstr(command, "key"))) {
                return false;
            }
            return true;
        }
    }

    char dns_args[256];
    if (sscanf(command, "dns block %255s", dns_args) == 1) {
        char *copy = strdup(command);
        if (!copy) return false;
        char *argv[4] = {0};
        int argc = tokenize_args(copy, argv, 4);
        bool allowed = strcmp(argv[0], "dns") == 0 &&
                       strcmp(argv[1], "block") == 0 &&
                       argc >= 3;
        if (allowed && strcmp(argv[2], "list") == 0) {
            allowed = argc == 3;
        } else if (allowed && (strcmp(argv[2], "add") == 0 || strcmp(argv[2], "del") == 0)) {
            allowed = argc == 4 && argv[3] && strlen(argv[3]) <= 48 &&
                      strpbrk(argv[3], " \t\"'`") == NULL &&
                      strspn(argv[3], "abcdefghijklmnopqrstuvwxyz"
                                      "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                      "0123456789.-") == strlen(argv[3]);
        } else {
            allowed = false;
        }
        free(copy);
        return allowed;
    }
    return false;
}

static bool read_line_fd(int sock, char *buf, size_t max_len);

typedef enum {
    GEMINI_CONFIRM_NO = 0,
    GEMINI_CONFIRM_YES = 1,
    GEMINI_CONFIRM_ALL = 2,
    GEMINI_CONFIRM_CANCEL = 3,
} gemini_confirm_result_t;

static gemini_confirm_result_t gemini_confirm_command(shell_io_t *io,
                                                       int index, int count,
                                                       const char *command)
{
    char answer[16] = {0};
    shell_printf(io, "Execute command %d/%d: %s\n", index + 1, count, command);
    shell_printf(io, "[y]es / [n]o / [a]ll / [q]uit: ");
    if (io->sock >= 0) {
        if (!read_line_fd(io->sock, answer, sizeof(answer))) return GEMINI_CONFIRM_CANCEL;
    } else {
        size_t pos = 0;
        while (pos < sizeof(answer) - 1) {
            int c = getchar();
            if (c == EOF) {
                vTaskDelay(pdMS_TO_TICKS(20));
                continue;
            }
            if (c == '\n' || c == '\r') {
                putchar('\n');
                break;
            }
            if (c == 0x08 || c == 0x7F) {
                if (pos > 0) pos--;
            } else if (c >= 0x20 && c < 0x7f) {
                putchar(c);
                fflush(stdout);
                answer[pos++] = (char)c;
            }
        }
        answer[pos] = '\0';
    }
    if (strcasecmp(answer, "y") == 0 || strcasecmp(answer, "yes") == 0) return GEMINI_CONFIRM_YES;
    if (strcasecmp(answer, "a") == 0 || strcasecmp(answer, "all") == 0) return GEMINI_CONFIRM_ALL;
    if (strcasecmp(answer, "q") == 0 || strcasecmp(answer, "quit") == 0 ||
        strcasecmp(answer, "c") == 0 || strcasecmp(answer, "cancel") == 0) {
        return GEMINI_CONFIRM_CANCEL;
    }
    return GEMINI_CONFIRM_NO;
}

static void gemini_build_context(char *context, size_t context_size)
{
    const router_config_t *cfg = router_config_active();
    usb_wan_status_t wan;
    usb_cdc_ecm_wan_get_status(&wan);
    dns_proxy_stats_t dns;
    dns_server_get_stats(&dns);
    ota_server_status_t ota;
    ota_web_server_get_status(&ota);
    router_sta_info_t stations[10];
    int station_count = wifi_router_get_clients(stations, 10);

    char lan_ip[16], wan_ip[16];
    format_ipv4_be(cfg->lan_ip_be, lan_ip);
    format_ipv4_be(wan.ip_be, wan_ip);
    snprintf(context, context_size,
             "Hostname=%s.%s LAN=%s AP_SSID=%s WAN_LINK=%s WAN_IP=%s "
             "DNS_QUERIES=%lu DNS_LOCAL=%lu DNS_BLOCKED=%lu DNS_FORWARDED=%lu "
             "OTA=%s USB_WAN_STATE=%u USB_VID_PID=%04x:%04x USB_CONFIG=%u/%u "
             "USB_LINK=%s EthernetMAC=%02x:%02x:%02x:%02x:%02x:%02x "
             "CONNECTED_WIFI_CLIENTS=%d WIFI_CLIENT_LIMIT=10 "
             "UptimeSeconds=%lld HeapFree=%lu PSRAMFree=%lu",
             cfg->hostname, cfg->local_domain, lan_ip, cfg->ap_ssid,
             wan.link_up ? "UP" : "DOWN", wan.has_ip ? wan_ip : "0.0.0.0",
             (unsigned long)dns.queries_total, (unsigned long)dns.queries_local,
             (unsigned long)dns.queries_blocked, (unsigned long)dns.queries_forwarded,
             ota.running ? "LIVE" : "OFFLINE",
             (unsigned)wan.state, (unsigned)wan.vid, (unsigned)wan.pid,
             (unsigned)wan.active_cfg, (unsigned)wan.num_configs,
             wan.link_up ? "UP" : "DOWN",
             wan.mac[0], wan.mac[1], wan.mac[2], wan.mac[3], wan.mac[4], wan.mac[5],
             station_count,
             (long long)(esp_timer_get_time() / 1000000LL),
             (unsigned long)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned long)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));

    if (s_task_queue_ready && context_size > strlen(context) + 1) {
        task_queue_job_t jobs[TASK_QUEUE_MAX_JOBS];
        size_t count = task_queue_get_jobs(jobs, TASK_QUEUE_MAX_JOBS);
        size_t used = strlen(context);
        uint64_t total_runs = task_queue_get_total_executions();
        int written = snprintf(context + used, context_size - used,
                               " TASKS(total_runs=%llu)=",
                               (unsigned long long)total_runs);
        if (written < 0 || (size_t)written >= context_size - used) return;
        used += (size_t)written;

        if (count == 0) {
            snprintf(context + used, context_size - used, "none");
            return;
        }
        for (size_t i = 0; i < count; i++) {
            char repeat_text[24];
            if (jobs[i].repeat_marker == TASK_QUEUE_DAILY_MARKER) {
                strlcpy(repeat_text, "daily", sizeof(repeat_text));
            } else {
                strlcpy(repeat_text, "once", sizeof(repeat_text));
            }
            written = snprintf(context + used, context_size - used,
                               " #%lu due=%lld repeat=%s runs=%lu cmd=%.32s",
                               (unsigned long)jobs[i].id,
                               (long long)jobs[i].due_epoch,
                               repeat_text,
                               (unsigned long)jobs[i].execution_count,
                               jobs[i].script);
            if (written < 0 || (size_t)written >= context_size - used) break;
            used += (size_t)written;
        }
    }
}

/* ---------- Command Dispatcher ---------- */
static void exec_command(shell_io_t *io, char *line)
{
    /* Tokenize in-place (supports quoted UTF-8 SSIDs with spaces) */
    char *argv[16] = {0};
    int argc = tokenize_args(line, argv, 16);
    if (argc == 0) return;

    const char *cmd = argv[0];

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        shell_printf(io,
            "ESP32-S3 ROUTER | enter one command per line\n"
            "CONFIG: uci show [staged] | set <key> <value> | commit | revert | defaults\n"
            "  Keys include system.*, wireless.*, network.*, dhcp.*, dns.*, wan.*, traffic.*.\n"
            "  Changes are staged until commit. SSID is 1-32 UTF-8 bytes; AP password is 8-63 bytes or empty.\n"
            "  DHCP pool is limited to 100 addresses and 10 Wi-Fi clients; use passwd <new-password> for admin.\n"
            "NETWORK: sysinfo | sta list | arp | ping <host> [count] | nslookup <host> | wol <mac>\n"
            "  usb status | skip_cdrom <0|1> | force_cfg <0..16> | rebind\n"
            "  dhcp host add <mac> <ip> <name> | del <mac> | list\n"
            "DNS: dns block add|del <domain> | list; dns.proxy and dns.upstream1/2 use uci.\n"
            "TRAFFIC: data list | meter <0|1> | enable <0|1> | limit <mac> <MiB>\n"
            "  data clear <mac> | exempt <mac> <0|1> (usage counters reset when a client reconnects)\n"
            "ACCESS: acl mode <disabled|allow|deny> | add|del <mac> | list | flush\n"
            "  fw rule list|reset|del <index> | fw rule add <action> <proto> <src IPv4/CIDR> <dst IPv4/CIDR> <port> [kbps] [note]\n"
            "  fw portmap list|del <index> | fw portmap add <tcp|udp> <ext> <ip> <int> [label]\n"
            "SERVICES: mesh config <key> <value> | prepare | start | stop | status | topology\n"
            "  ota server start [port] [timeout_s] | stop | status (HTTP is unencrypted; trusted LAN only)\n"
            "  OTA image rollback remains active for one hour after update; keep power on during validation.\n"
            "  tailscale status|routes|start|stop|reset; enable, authkey, hostname, exit, derp,\n"
            "  advertise_wan, wan_napt (auth keys are sensitive; do not put them in scheduled jobs)\n"
            "TASK QUEUE: task list | cancel <id> | add <HH:MM> <once|daily> \"<cmd1; cmd2>\"\n"
            "  once runs at the next Philippine time; daily repeats at that time. Persistent jobs need SNTP.\n"
            "  task list shows per-task and lifetime execution counts; counts are saved before execution.\n"
            "  Scripts run up to 8 router commands in order (including reboot); shell operators are not supported.\n"
            "ARONA: arona status | key set|clear | model <name> | route auto|s3 | ask <question> | run <request>\n"
            "  Arona asks before executing or scheduling proposed commands. task add is available to Arona.\n"
            "SYSTEM: logread | reboot | exit | help\n");
        return;
    }

    if (strcmp(cmd, "exit") == 0 || strcmp(cmd, "quit") == 0) {
        io->close_requested = true;
        return;
    }

    if (strcmp(cmd, "reboot") == 0) {
        shell_printf(io, "Rebooting ESP32-S3-N16R8...\n");
        vTaskDelay(pdMS_TO_TICKS(200));
        esp_restart();
        return;
    }

    if (strcmp(cmd, "task") == 0) {
        if (!s_task_queue_ready) {
            shell_printf(io, "Task queue is unavailable; see the task_queue startup error in the system log.\n");
            return;
        }

        if (argc == 2 && strcmp(argv[1], "list") == 0) {
            task_queue_job_t jobs[TASK_QUEUE_MAX_JOBS];
            size_t count = task_queue_get_jobs(jobs, TASK_QUEUE_MAX_JOBS);
            shell_printf(io, "Total scheduled-task executions: %llu\n",
                         (unsigned long long)task_queue_get_total_executions());
            if (count == 0) {
                shell_printf(io, "No scheduled tasks.\n");
                return;
            }

            time_t now = time(NULL);
            shell_printf(io, "ID  NEXT RUN (PHT)         REPEAT  RUNS  COMMANDS\n");
            for (size_t i = 0; i < count; i++) {
                time_t due = (time_t)jobs[i].due_epoch;
                struct tm due_tm;
                char due_text[24];
                const char *repeat_text =
                    jobs[i].repeat_marker == TASK_QUEUE_DAILY_MARKER
                        ? "daily"
                        : "no";
                if (now < 1704067200) {
                    strlcpy(due_text, "waiting for SNTP", sizeof(due_text));
                } else if (localtime_r(&due, &due_tm)) {
                    strftime(due_text, sizeof(due_text), "%Y-%m-%d %H:%M:%S", &due_tm);
                } else {
                    strlcpy(due_text, "invalid time", sizeof(due_text));
                }
                shell_printf(io, "%lu  %-20s  %-6s  %-5lu %s\n",
                             (unsigned long)jobs[i].id, due_text,
                             repeat_text,
                             (unsigned long)jobs[i].execution_count,
                             jobs[i].script);
            }
            return;
        }

        if (argc == 3 && strcmp(argv[1], "cancel") == 0) {
            uint32_t id;
            if (!parse_u32_arg(argv[2], &id) || id == 0) {
                shell_printf(io, "Usage: task cancel <id>\n");
                return;
            }
            esp_err_t err = task_queue_cancel(id);
            if (err == ESP_OK) {
                shell_printf(io, "Cancelled task %lu.\n", (unsigned long)id);
            } else {
                shell_printf(io, "Could not cancel task %lu: %s\n",
                             (unsigned long)id, esp_err_to_name(err));
            }
            return;
        }

        if (argc >= 5 && strcmp(argv[1], "add") == 0) {
            uint8_t hour;
            uint8_t minute;
            task_queue_schedule_t schedule;
            char script_input[1024] = {0};
            join_shell_args(script_input, sizeof(script_input), argv, 4, argc);
            if (argc == 16 ||
                !parse_hhmm_arg(argv[2], &hour, &minute) ||
                !parse_task_schedule_arg(argv[3], &schedule) ||
                !task_script_allowed(script_input)) {
                shell_printf(io,
                    "Usage: task add <HH:MM> <once|daily> \"<command>[; <command>...]\"\n"
                    "Use 24-hour Philippine time (00:00-23:59); once runs at the next occurrence.\n"
                    "Scripts must be 1-255 bytes and use supported router commands only (no shell syntax).\n");
                return;
            }

            char script[TASK_QUEUE_SCRIPT_MAX];
            strlcpy(script, script_input, sizeof(script));
            uint32_t id;
            esp_err_t err = task_queue_add(hour, minute, schedule, script, &id);
            if (err == ESP_OK) {
                shell_printf(io, "Scheduled task %lu for %02u:%02u PHT (%s).\n",
                             (unsigned long)id, (unsigned)hour, (unsigned)minute,
                             schedule == TASK_QUEUE_SCHEDULE_DAILY ? "daily" : "once");
            } else if (err == ESP_ERR_INVALID_STATE) {
                shell_printf(io, "Cannot schedule yet: wait for SNTP time synchronization.\n");
            } else if (err == ESP_ERR_NO_MEM) {
                shell_printf(io, "Task queue is full (maximum %u tasks).\n",
                             TASK_QUEUE_MAX_JOBS);
            } else {
                shell_printf(io, "Could not schedule task: %s\n", esp_err_to_name(err));
            }
            return;
        }

        shell_printf(io, "Usage: task list | cancel <id> | add <HH:MM> <once|daily> \"<commands>\"\n");
        return;
    }

    if (strcmp(cmd, "arona") == 0 || strcmp(cmd, "gemini") == 0) {
        if (argc < 2) {
            shell_printf(io, "Usage: arona <status|key|model|route|ask|run> ...\n");
            return;
        }

        if (strcmp(argv[1], "status") == 0) {
            gemini_assistant_status(shell_printf, io);
            return;
        }
        if (strcmp(argv[1], "key") == 0 && argc >= 3) {
            if (strcmp(argv[2], "clear") == 0) {
                esp_err_t err = gemini_assistant_clear_key();
                shell_printf(io, err == ESP_OK ? "AI API key cleared.\n" :
                             "Failed to clear AI API key: %s\n", esp_err_to_name(err));
            } else if (strcmp(argv[2], "set") == 0 && argc >= 4) {
                esp_err_t err = gemini_assistant_set_key(argv[3]);
                shell_printf(io, err == ESP_OK ? "AI API key stored in NVS.\n" :
                             "Failed to store AI API key: %s\n", esp_err_to_name(err));
            } else {
                shell_printf(io, "Usage: arona key set <key> | arona key clear\n");
            }
            return;
        }
        if (strcmp(argv[1], "model") == 0 && argc >= 3) {
            esp_err_t err = gemini_assistant_set_model(argv[2]);
            shell_printf(io, err == ESP_OK ? "AI model set to %s.\n" :
                         "Failed to set AI model: %s\n", argv[2], esp_err_to_name(err));
            return;
        }
        if (strcmp(argv[1], "route") == 0) {
            if (argc == 2) {
                gemini_assistant_status(shell_printf, io);
                return;
            }
            if (argc != 3) {
                shell_printf(io, "Usage: arona route <auto|s3>\n");
                return;
            }

            gemini_route_t route;
            if (strcmp(argv[2], "auto") == 0) {
                route = GEMINI_ROUTE_AUTO;
            } else if (strcmp(argv[2], "s3") == 0) {
                route = GEMINI_ROUTE_S3;
            } else {
                shell_printf(io, "Usage: arona route <auto|s3>\n");
                return;
            }

            esp_err_t err = gemini_assistant_set_route(route);
            if (err == ESP_OK) {
                shell_printf(io, "Gemini API route set to %s.\n", argv[2]);
                tailscale_status_t tailscale;
                tailscale_router_get_status(&tailscale);
                if (tailscale.running) {
                    shell_printf(io, "Warning: local Gemini HTTPS/TLS may increase memory pressure while Tailscale is running.\n");
                }
            } else {
                shell_printf(io, "Failed to set Gemini API route: %s\n",
                             esp_err_to_name(err));
            }
            return;
        }
        bool gemini_is_run = strcmp(argv[1], "run") == 0;
        bool gemini_is_ask = strcmp(argv[1], "ask") == 0;
        int gemini_prompt_start = 2;

        if (!gemini_is_ask && !gemini_is_run &&
            strcmp(argv[1], "status") != 0 &&
            strcmp(argv[1], "key") != 0 &&
            strcmp(argv[1], "model") != 0) {
            gemini_is_run = true;
            gemini_prompt_start = 1;
        }

        if ((gemini_is_ask || gemini_is_run) && argc >= 2) {
            if (!gemini_assistant_configured()) {
                shell_printf(io, "AI assistant is not configured. Run 'arona key set <AI-Studio-key>'.\n");
                return;
            }

            char *prompt = heap_caps_malloc(1024, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (!prompt) prompt = calloc(1024, 1);
            if (!prompt) {
                shell_printf(io, "Assistant: out of memory.\n");
                return;
            }
            join_shell_args(prompt, 1024, argv, gemini_prompt_start, argc);
            char context[1024];
            gemini_build_context(context, sizeof(context));

            char *response = heap_caps_malloc(GEMINI_RESPONSE_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (!response) response = calloc(GEMINI_RESPONSE_MAX, 1);
            if (!response) {
                shell_printf(io, "Assistant: out of memory.\n");
                free(prompt);
                return;
            }

            esp_err_t err = gemini_assistant_request(prompt, context, response, GEMINI_RESPONSE_MAX);
            free(prompt);
            if (err != ESP_OK) {
                shell_printf(io, "Gemini request failed: %s\n", esp_err_to_name(err));
                free(response);
                return;
            }

            cJSON *result = gemini_parse_response_json(response);

            if (result) {
                cJSON *answer = cJSON_GetObjectItem(result, "answer");
                cJSON *commands = cJSON_GetObjectItem(result, "commands");
                bool has_answer = cJSON_IsString(answer) && answer->valuestring;
                if (has_answer) {
                    shell_printf(io, "Assistant: %s\n", answer->valuestring);
                }

                bool has_commands = cJSON_IsArray(commands) && cJSON_GetArraySize(commands) > 0;
                if (has_commands) {
                    shell_printf(io, "Proposed commands:\n");
                    int command_count = cJSON_GetArraySize(commands);
                    if (command_count > 8) command_count = 8;
                    char normalized[512];
                    for (int i = 0; i < command_count; i++) {
                        cJSON *command = cJSON_GetArrayItem(commands, i);
                        if (!cJSON_IsString(command)) {
                            shell_printf(io, "  %d. [blocked: invalid command]\n", i + 1);
                        } else {
                            gemini_normalize_command(command->valuestring, normalized, sizeof(normalized));
                            if (!gemini_command_allowed(normalized)) {
                                shell_printf(io, "  %d. [blocked: unsafe command] %s\n", i + 1,
                                             normalized[0] ? normalized : "(empty)");
                            } else {
                                shell_printf(io, "  %d. %s\n", i + 1, normalized);
                            }
                        }
                    }

                    if (gemini_is_run) {
                        bool approve_remaining = false;
                        bool cancelled = false;
                        bool executed_any = false;
                        char *captured_output = heap_caps_malloc(8192, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
                        if (!captured_output) captured_output = calloc(8192, 1);
                        for (int i = 0; i < command_count && !cancelled; i++) {
                            cJSON *command = cJSON_GetArrayItem(commands, i);
                            if (!cJSON_IsString(command)) continue;
                            gemini_normalize_command(command->valuestring, normalized, sizeof(normalized));
                            if (!gemini_command_allowed(normalized)) continue;

                            gemini_confirm_result_t decision = approve_remaining ?
                                                               GEMINI_CONFIRM_YES :
                                                               gemini_confirm_command(io, i, command_count, normalized);
                            if (decision == GEMINI_CONFIRM_ALL) {
                                approve_remaining = true;
                                decision = GEMINI_CONFIRM_YES;
                            }
                            if (decision == GEMINI_CONFIRM_CANCEL) {
                                shell_printf(io, "Cancelled remaining commands.\n");
                                cancelled = true;
                            } else if (decision == GEMINI_CONFIRM_YES) {
                                shell_printf(io, "Executing: %s\n", normalized);
                                if (captured_output) {
                                    shell_io_t capture_io = {
                                        .sock = -1,
                                        .close_requested = false,
                                        .capture = captured_output,
                                        .capture_len = 0,
                                        .capture_size = 8192,
                                    };
                                    capture_io.capture[0] = '\0';
                                    strlcat(captured_output,
                                            "\n[command] ",
                                            8192);
                                    capture_io.capture_len = strlen(captured_output);
                                    strlcat(captured_output, normalized, 8192);
                                    capture_io.capture_len = strlen(captured_output);
                                    strlcat(captured_output, "\n", 8192);
                                    capture_io.capture_len = strlen(captured_output);
                                    exec_command(&capture_io, normalized);
                                } else {
                                    exec_command(io, normalized);
                                }
                                executed_any = true;
                            } else {
                                shell_printf(io, "Skipped: %s\n", normalized);
                            }
                        }
                        if (executed_any && captured_output && captured_output[0]) {
                            shell_printf(io, "Assistant is reviewing the command output...\n");
                            char *analysis_prompt = heap_caps_malloc(12288, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
                            if (!analysis_prompt) analysis_prompt = calloc(12288, 1);
                            if (analysis_prompt) {
                                snprintf(analysis_prompt, 12288,
                                         "The following commands were explicitly approved and executed on the router.\n"
                                         "Explain the result concisely, mention success or failure, and give the next "
                                         "safe step only if useful. Do not claim a command succeeded unless its output "
                                         "supports that.\n\nCOMMAND OUTPUT:\n%s",
                                         captured_output);
                                esp_err_t analysis_err = gemini_assistant_request(
                                    analysis_prompt, context, response, GEMINI_RESPONSE_MAX);
                                if (analysis_err == ESP_OK) {
                                    cJSON *analysis = gemini_parse_response_json(response);
                                    cJSON *answer = analysis ? cJSON_GetObjectItem(analysis, "answer") : NULL;
                                    if (cJSON_IsString(answer) && answer->valuestring) {
                                        shell_printf(io, "Assistant: %s\n", answer->valuestring);
                                    } else {
                                        gemini_print_unparsed_response(io, response);
                                    }
                                    if (analysis) cJSON_Delete(analysis);
                                } else {
                                    shell_printf(io, "Assistant could not analyze the command output: %s\n",
                                                 esp_err_to_name(analysis_err));
                                }
                                free(analysis_prompt);
                            }
                        }
                        if (captured_output) free(captured_output);
                    }
                } else if (!has_answer) {
                    shell_printf(io, "Assistant response did not contain a readable answer.\n");
                }
                cJSON_Delete(result);
            } else {
                gemini_print_unparsed_response(io, response);
            }

            free(response);
            return;
        }

        shell_printf(io, "Usage: arona <status|key|model|route|ask|run> ...\n");
        return;
    }

    if (strcmp(cmd, "sysinfo") == 0) {
        const router_config_t *cfg = router_config_active();
        const esp_partition_t *run = esp_ota_get_running_partition();
        const esp_app_desc_t *app = esp_app_get_description();
        usb_wan_status_t wan;
        usb_cdc_ecm_wan_get_status(&wan);
        dns_proxy_stats_t dns;
        dns_server_get_stats(&dns);
        ota_server_status_t ota;
        ota_web_server_get_status(&ota);
        mesh_host_status_t mesh;
        mesh_host_get_status(&mesh);

        char lan_ip[16], wan_ip[16], wan_gw[16], wan_mac[18];
        format_ipv4_be(cfg->lan_ip_be, lan_ip);
        format_ipv4_be(wan.ip_be, wan_ip);
        format_ipv4_be(wan.gw_be, wan_gw);
        format_mac_str(wan.mac, wan_mac);

        int64_t up_s = esp_timer_get_time() / 1000000LL;
        shell_printf(io,
            "Hostname: %s.%s | FW: %s (%s %s)\n"
            "OTA Partition: %s | Uptime: %lld s\n"
            "Internal Heap Free: %lu B | Octal PSRAM Free: %lu / %lu B\n"
            "LAN SoftAP: SSID='%s' IP=%s (Mode: %s)\n"
            "USB CDC-ECM WAN: Link=%s IP=%s GW=%s MAC=%s (CD-ROM bypasses=%lu, SCSI ejects=%lu)\n"
            "USB WAN Traffic: RX=%lu pkts (%llu B) TX=%lu pkts (%llu B) errors=%lu/%lu\n"
            "DNS Proxy: total=%lu local=%lu blocked=%lu fwd=%lu\n"
            "OTA Web Server: %s (port=%u)\n",
            cfg->hostname, cfg->local_domain, app->version, app->date, app->time,
            run ? run->label : "?", (long long)up_s,
            (unsigned long)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
            (unsigned long)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
            (unsigned long)heap_caps_get_total_size(MALLOC_CAP_SPIRAM),
            cfg->ap_ssid, lan_ip, mesh.running ? "MESH_ROOT_HOST" : "SOFTAP_ROUTER",
            wan.link_up ? "UP" : "DOWN", wan.has_ip ? wan_ip : "0.0.0.0",
            wan.has_ip ? wan_gw : "0.0.0.0", wan_mac,
            (unsigned long)wan.cdrom_bypasses, (unsigned long)wan.scsi_ejects,
            (unsigned long)wan.rx_packets, (unsigned long long)wan.rx_bytes,
            (unsigned long)wan.tx_packets, (unsigned long long)wan.tx_bytes,
            (unsigned long)wan.rx_errors, (unsigned long)wan.tx_errors,
            (unsigned long)dns.queries_total, (unsigned long)dns.queries_local,
            (unsigned long)dns.queries_blocked, (unsigned long)dns.queries_forwarded,
            ota.running ? "LIVE" : "OFFLINE", ota.port);
        return;
    }

    if (strcmp(cmd, "uci") == 0 && argc >= 2) {
        if (strcmp(argv[1], "show") == 0) {
            bool staged = (argc >= 3 && strcmp(argv[2], "staged") == 0);
            router_config_uci_dump(shell_printf, io, staged);
        } else if (strcmp(argv[1], "set") == 0 && argc >= 4) {
            esp_err_t err = router_config_uci_set(argv[2], argv[3]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged %s=%s (run 'uci commit' to apply)\n",
                             argv[2], is_secret_config_key(argv[2]) ? "********" : argv[3]);
            } else {
                shell_printf(io, "Error setting %s: %s\n", argv[2], esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "commit") == 0) {
            esp_err_t err = router_config_commit();
            if (err == ESP_OK) {
                err = wifi_router_nat_apply_config();
                if (err == ESP_OK) {
                    shell_printf(io, "Committed to NVS and applied runtime configuration.\n");
                } else {
                    shell_printf(io, "Committed to NVS, but runtime apply failed: %s\n", esp_err_to_name(err));
                }
            } else {
                shell_printf(io, "Commit failed: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "revert") == 0) {
            router_config_revert();
            shell_printf(io, "Reverted staged changes.\n");
        } else if (strcmp(argv[1], "defaults") == 0) {
            esp_err_t err = router_config_reset_defaults();
            if (err == ESP_OK) err = wifi_router_nat_apply_config();
            if (err == ESP_OK) {
                shell_printf(io, "Reset configuration to factory defaults.\n");
            } else {
                shell_printf(io, "Factory reset failed: %s\n", esp_err_to_name(err));
            }
        } else {
            shell_printf(io, "Usage: uci <show|set|commit|revert|defaults>\n");
        }
        return;
    }

    if (strcmp(cmd, "tailscale") == 0 && argc >= 2) {
        if (strcmp(argv[1], "enable") == 0 && argc >= 3) {
            int enabled = atoi(argv[2]);
            esp_err_t err = tailscale_router_set_enabled(enabled != 0);
            shell_printf(io, err == ESP_OK ? "Tailscale %s.\n" : "Tailscale enable failed: %s\n",
                         enabled ? "enabled" : "disabled", esp_err_to_name(err));
        } else if (strcmp(argv[1], "authkey") == 0 && argc >= 3) {
            esp_err_t err = tailscale_router_set_auth_key(argv[2]);
            shell_printf(io, err == ESP_OK ? "Tailscale auth key stored in NVS.\n" :
                         "Tailscale auth-key error: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "hostname") == 0 && argc >= 3) {
            esp_err_t err = tailscale_router_set_hostname(argv[2]);
            shell_printf(io, err == ESP_OK ? "Tailscale hostname stored.\n" :
                         "Tailscale hostname error: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "derp") == 0 && argc >= 3) {
            uint16_t region = (uint16_t)atoi(argv[2]);
            esp_err_t err = tailscale_router_set_derp_region(region);
            if (err == ESP_OK) {
                tailscale_status_t ts;
                tailscale_router_get_status(&ts);
                if (ts.enabled) {
                    tailscale_router_stop();
                    err = tailscale_router_start();
                }
            }
            if (err == ESP_OK) {
                if (region == 0)
                    shell_printf(io, "Tailscale DERP region reset to default (HKG/20); reconnecting.\n");
                else
                    shell_printf(io, "Tailscale DERP region set to %u; reconnecting.\n", region);
            } else {
                shell_printf(io, "Tailscale DERP region error: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "exit") == 0 && argc >= 3) {
            int enabled = atoi(argv[2]);
            esp_err_t err = tailscale_router_set_exit_node(enabled != 0);
            if (err == ESP_OK) {
                tailscale_status_t ts;
                tailscale_router_get_status(&ts);
                if (ts.enabled) {
                    tailscale_router_stop();
                    err = tailscale_router_start();
                }
            }
            shell_printf(io, err == ESP_OK ?
                         (enabled ? "Tailscale exit-node route enabled; restart/reconnect in progress.\n"
                                  : "Tailscale exit-node route disabled; reconnecting.\n") :
                         "Tailscale exit-node error: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "advertise_wan") == 0 && argc >= 3) {
            int enabled = atoi(argv[2]);
            esp_err_t err = tailscale_router_set_advertise_wan(enabled != 0);
            if (err == ESP_OK) err = tailscale_router_refresh_routes();
            shell_printf(io, err == ESP_OK ?
                         (enabled ? "Tailscale WAN subnet advertisement enabled; reconnecting.\n"
                                  : "Tailscale WAN subnet advertisement disabled; reconnecting.\n") :
                         "Tailscale WAN advertisement error: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "wan_napt") == 0 && argc >= 3) {
            int enabled = atoi(argv[2]);
            esp_err_t err = tailscale_router_set_wan_napt(enabled != 0);
            shell_printf(io, err == ESP_OK ?
                         (enabled ? "Tailscale WAN NAPT enabled.\n"
                                  : "Tailscale WAN NAPT disabled.\n") :
                         "Tailscale WAN NAPT error: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "routes") == 0) {
            tailscale_status_t ts;
            tailscale_router_get_status(&ts);
            usb_wan_status_t wan;
            usb_cdc_ecm_wan_get_status(&wan);
            const router_config_t *cfg = router_config_active();
            char lan_ip[16], lan_mask[16], wan_ip[16], wan_mask[16];
            format_ipv4_be(cfg->lan_ip_be, lan_ip);
            format_ipv4_be(cfg->lan_mask_be, lan_mask);
            format_ipv4_be(wan.ip_be, wan_ip);
            format_ipv4_be(wan.mask_be, wan_mask);
            shell_printf(io,
                         "Advertised routes: SoftAP=%s/%s%s WAN=%s/%s%s\n",
                         lan_ip, lan_mask,
                         ts.exit_node ? " + 0.0.0.0/0, ::/0" : "",
                         ts.advertise_wan ? wan_ip : "disabled",
                         ts.advertise_wan ? wan_mask : "-", ts.wan_napt ? " | WAN-NAPT=enabled" : " | WAN-NAPT=disabled");
        } else if (strcmp(argv[1], "start") == 0) {
            esp_err_t err = tailscale_router_start();
            shell_printf(io, err == ESP_OK ? "Tailscale start requested.\n" :
                         "Tailscale start failed: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "stop") == 0) {
            esp_err_t err = tailscale_router_stop();
            shell_printf(io, err == ESP_OK ? "Tailscale stopped.\n" :
                         "Tailscale stop failed: %s\n", esp_err_to_name(err));
        } else if (strcmp(argv[1], "status") == 0) {
            tailscale_status_t ts;
            tailscale_router_get_status(&ts);
            char vpn[16] = "0.0.0.0";
            if (ts.vpn_ip_host) {
                uint32_t nbo = htonl(ts.vpn_ip_host);
                inet_ntop(AF_INET, &nbo, vpn, sizeof(vpn));
            }
            shell_printf(io, "Tailscale: %s | exit-node=%s | connected=%s VPN=%s peers=%d\n",
                         ts.enabled ? "ENABLED" : "DISABLED",
                         ts.exit_node ? "yes" : "no",
                         ts.connected ? "yes" : "no", vpn, ts.peer_count);
            shell_printf(io, "Tailscale routes: advertise_wan=%s wan_napt=%s\n",
                         ts.advertise_wan ? "yes" : "no",
                         ts.wan_napt ? "yes" : "no");
        } else if (strcmp(argv[1], "reset") == 0) {
            tailscale_router_stop();
            microlink_factory_reset();
            shell_printf(io, "Tailscale node identity reset. Re-start after auth-key setup.\n");
        } else {
            shell_printf(io, "Usage: tailscale <enable|authkey|hostname|exit|advertise_wan|wan_napt|routes|start|stop|status|reset|derp>\n");
        }
        return;
    }

    if (strcmp(cmd, "sta") == 0 && argc >= 2 && strcmp(argv[1], "list") == 0) {
        router_sta_info_t stas[10];
        int n = wifi_router_get_clients(stas, 10);
        shell_printf(io, "Connected Wi-Fi Stations (%d):\n", n);
        shell_printf(io, "%-4s %-18s %-16s %-6s %-12s %-12s %-12s\n",
                     "AID", "MAC", "IP", "RSSI", "UPLOAD_B", "DOWNLOAD_B", "TOTAL_B");
        for (int i = 0; i < n; i++) {
            char mac[18], ip[16];
            format_mac_str(stas[i].mac, mac);
            if (stas[i].ip_be) format_ipv4_be(stas[i].ip_be, ip);
            else strlcpy(ip, "pending", sizeof(ip));
            shell_printf(io, "%-4u %-18s %-16s %-6d %-12llu %-12llu %-12llu\n",
                         stas[i].aid, mac, ip, stas[i].rssi,
                         (unsigned long long)stas[i].rx_bytes,
                         (unsigned long long)stas[i].tx_bytes,
                         (unsigned long long)stas[i].usage_bytes);
        }
        return;
    }

    if (strcmp(cmd, "data") == 0) {
        if (argc >= 2 && (strcmp(argv[1], "list") == 0 || strcmp(argv[1], "status") == 0)) {
            const router_traffic_config_t *active = router_traffic_config_active();
            router_sta_info_t stas[10];
            int n = wifi_router_get_clients(stas, 10);
            shell_printf(io, "Network metering: %s | Per-device limit enforcement: %s\n",
                         active->metering_enabled ? "ON" : "OFF",
                         active->enabled ? (active->metering_enabled ? "ENFORCED" : "PAUSED (metering off)") :
                         "DISABLED (metering only)");
            shell_printf(io, "%-18s %-10s %-8s %-12s %-12s %-12s\n",
                         "MAC", "LIMIT_MIB", "EXEMPT", "UPLOAD_B", "DOWNLOAD_B", "TOTAL_B");
            for (int i = 0; i < MAX_DATA_LIMITS; i++) {
                if (!active->devices[i].active) continue;
                char mac[18];
                format_mac_str(active->devices[i].mac, mac);
                const router_sta_info_t *sta = NULL;
                for (int s = 0; s < n; s++) {
                    if (memcmp(stas[s].mac, active->devices[i].mac, 6) == 0) {
                        sta = &stas[s];
                        break;
                    }
                }
                shell_printf(io, "%-18s %-10llu %-8s %-12llu %-12llu %-12llu\n",
                             mac,
                             (unsigned long long)(active->devices[i].limit_bytes / (1024ULL * 1024ULL)),
                             active->devices[i].exempt ? "yes" : "no",
                             (unsigned long long)(sta ? sta->rx_bytes : 0),
                             (unsigned long long)(sta ? sta->tx_bytes : 0),
                             (unsigned long long)(sta ? sta->usage_bytes : 0));
            }
            return;
        }
        if (argc >= 3 && strcmp(argv[1], "meter") == 0) {
            esp_err_t err = router_config_uci_set("traffic.metering_enabled", argv[2]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged network metering toggle (run 'uci commit' to apply).\n");
            } else {
                shell_printf(io, "Invalid metering toggle: %s\n", esp_err_to_name(err));
            }
            return;
        }
        if (argc >= 3 && strcmp(argv[1], "enable") == 0) {
            esp_err_t err = router_config_uci_set("traffic.enabled", argv[2]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged global data limiter toggle (run 'uci commit' to apply).\n");
            } else {
                shell_printf(io, "Invalid limiter toggle: %s\n", esp_err_to_name(err));
            }
            return;
        }
        if (argc >= 4 && strcmp(argv[1], "limit") == 0 && strlen(argv[2]) == 17) {
            char key[48];
            snprintf(key, sizeof(key), "traffic.device.%s.limit_mb", argv[2]);
            esp_err_t err = router_config_uci_set(key, argv[3]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged data limit for %s (run 'uci commit' to apply).\n", argv[2]);
            } else {
                shell_printf(io, "Could not set data limit: %s\n", esp_err_to_name(err));
            }
            return;
        }
        if (argc >= 4 && strcmp(argv[1], "exempt") == 0 && strlen(argv[2]) == 17) {
            char key[48];
            snprintf(key, sizeof(key), "traffic.device.%s.exempt", argv[2]);
            esp_err_t err = router_config_uci_set(key, argv[3]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged exemption for %s (run 'uci commit' to apply).\n", argv[2]);
            } else {
                shell_printf(io, "Could not set exemption: %s\n", esp_err_to_name(err));
            }
            return;
        }
        if (argc >= 3 && strcmp(argv[1], "clear") == 0 && strlen(argv[2]) == 17) {
            char key[48];
            snprintf(key, sizeof(key), "traffic.device.%s.limit_mb", argv[2]);
            esp_err_t err = router_config_uci_set(key, "0");
            if (err == ESP_OK) {
                shell_printf(io, "Staged removal of data limit for %s (run 'uci commit' to apply).\n",
                             argv[2]);
            } else {
                shell_printf(io, "Could not clear data limit: %s\n", esp_err_to_name(err));
            }
            return;
        }
        shell_printf(io, "Usage: data list | meter <0|1> | enable <0|1> | limit <mac> <MiB> | clear <mac> | exempt <mac> <0|1>\n");
        return;
    }

    if (strcmp(cmd, "acl") == 0 && argc >= 2) {
        router_config_t *cfg = router_config_staged();
        if (strcmp(argv[1], "mode") == 0 && argc >= 3) {
            bool allow_mode = strcasecmp(argv[2], "allow") == 0 || strcmp(argv[2], "1") == 0;
            bool deny_mode = strcasecmp(argv[2], "deny") == 0 || strcmp(argv[2], "2") == 0;
            bool disabled_mode = strcasecmp(argv[2], "disabled") == 0 || strcmp(argv[2], "0") == 0;
            uint8_t admin_mac[6];
            bool have_admin_station = get_shell_station_mac(io, admin_mac);

            if (!allow_mode && !deny_mode && !disabled_mode) {
                shell_printf(io, "Usage: acl mode <disabled|allow|deny>\n");
                return;
            }
            if (io->sock >= 0 && !have_admin_station && (allow_mode || deny_mode)) {
                shell_printf(io, "Cannot identify this shell's Wi-Fi station; use UART or add the station MAC first.\n");
                return;
            }

            bool add_admin_station = false;
            if (allow_mode && have_admin_station) {
                int slot = -1;
                for (int i = 0; i < MAX_ACL_MACS; i++) {
                    if (cfg->acl_list[i].active && memcmp(cfg->acl_list[i].mac, admin_mac, 6) == 0) {
                        slot = i;
                        break;
                    }
                    if (!cfg->acl_list[i].active && slot < 0) slot = i;
                }
                if (slot < 0) {
                    shell_printf(io, "ACL table full; cannot preserve the current admin station.\n");
                    return;
                }
                if (!cfg->acl_list[slot].active) {
                    cfg->acl_list[slot].active = true;
                    memcpy(cfg->acl_list[slot].mac, admin_mac, sizeof(admin_mac));
                    strlcpy(cfg->acl_list[slot].note, "admin-session", sizeof(cfg->acl_list[slot].note));
                    add_admin_station = true;
                }
            } else if (deny_mode && have_admin_station) {
                for (int i = 0; i < MAX_ACL_MACS; i++) {
                    if (cfg->acl_list[i].active && memcmp(cfg->acl_list[i].mac, admin_mac, 6) == 0) {
                        shell_printf(io, "This deny rule would disconnect the current admin station; use UART or remove it first.\n");
                        return;
                    }
                }
            }

            esp_err_t set_err = router_config_uci_set("acl.mode", argv[2]);
            if (set_err != ESP_OK) {
                shell_printf(io, "Invalid ACL mode: %s\n", esp_err_to_name(set_err));
                return;
            }

            esp_err_t err = router_config_commit();
            if (err == ESP_OK) {
                wifi_router_nat_enforce_acl();
                if (add_admin_station) {
                    char mac_s[18];
                    format_mac_str(admin_mac, mac_s);
                    shell_printf(io, "Added current admin station %s to the allow-list.\n", mac_s);
                }
                shell_printf(io, "ACL mode set to '%s' and enforced.\n", argv[2]);
            } else {
                shell_printf(io, "ACL update failed: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "add") == 0 && argc >= 3) {
            uint8_t mac[6];
            if (!parse_mac_str(argv[2], mac)) {
                shell_printf(io, "Invalid MAC format (expected aa:bb:cc:dd:ee:ff)\n");
                return;
            }
            int slot = -1;
            for (int i = 0; i < MAX_ACL_MACS; i++) {
                if (cfg->acl_list[i].active && memcmp(cfg->acl_list[i].mac, mac, 6) == 0) { slot = i; break; }
                if (!cfg->acl_list[i].active && slot < 0) slot = i;
            }
            if (slot < 0) {
                shell_printf(io, "ACL table full (%d entries)\n", MAX_ACL_MACS);
                return;
            }
            cfg->acl_list[slot].active = true;
            memcpy(cfg->acl_list[slot].mac, mac, 6);
            strlcpy(cfg->acl_list[slot].note, argc >= 4 ? argv[3] : "", sizeof(cfg->acl_list[slot].note));
            router_config_commit();
            wifi_router_nat_enforce_acl();
            shell_printf(io, "Added %s to MAC ACL and enforced.\n", argv[2]);
        } else if (strcmp(argv[1], "del") == 0 && argc >= 3) {
            uint8_t mac[6];
            if (!parse_mac_str(argv[2], mac)) { shell_printf(io, "Invalid MAC.\n"); return; }
            bool found = false;
            for (int i = 0; i < MAX_ACL_MACS; i++) {
                if (cfg->acl_list[i].active && memcmp(cfg->acl_list[i].mac, mac, 6) == 0) {
                    cfg->acl_list[i].active = false;
                    found = true;
                }
            }
            if (found) {
                router_config_commit();
                wifi_router_nat_enforce_acl();
                shell_printf(io, "Removed %s from ACL.\n", argv[2]);
            } else {
                shell_printf(io, "MAC not found in ACL.\n");
            }
        } else if (strcmp(argv[1], "flush") == 0) {
            memset(cfg->acl_list, 0, sizeof(cfg->acl_list));
            router_config_commit();
            wifi_router_nat_enforce_acl();
            shell_printf(io, "Flushed all MAC ACL entries.\n");
        } else if (strcmp(argv[1], "list") == 0) {
            const router_config_t *ac = router_config_active();
            shell_printf(io, "MAC ACL Policy: %s\n",
                         ac->acl_mode == ACL_MODE_ALLOW_LIST ? "ALLOW (Whitelist)" :
                         (ac->acl_mode == ACL_MODE_DENY_LIST ? "DENY (Blacklist)" : "DISABLED"));
            for (int i = 0; i < MAX_ACL_MACS; i++) {
                if (!ac->acl_list[i].active) continue;
                char mac[18];
                format_mac_str(ac->acl_list[i].mac, mac);
                shell_printf(io, "  [%d] %s  %s\n", i, mac, ac->acl_list[i].note);
            }
        } else {
            shell_printf(io, "Usage: acl <mode|add|del|list|flush>\n");
        }
        return;
    }

    if (strcmp(cmd, "fw") == 0 && argc >= 2) {
        router_config_t *cfg = router_config_staged();
        if (strcmp(argv[1], "stats") == 0 && argc >= 3 && strcmp(argv[2], "reset") == 0) {
            wifi_router_reset_fw_stats();
            shell_printf(io, "Firewall hit counters reset.\n");
        } else if (strcmp(argv[1], "rule") == 0 && argc >= 3) {
            if (strcmp(argv[2], "list") == 0) {
                const router_config_t *ac = router_config_active();
                shell_printf(io, "L3 Firewall & QoS Rules:\n");
                for (int i = 0; i < MAX_FW_RULES; i++) {
                    const fw_rule_t *r = &ac->fw_rules[i];
                    if (!r->active) continue;
                    fw_rule_stats_t st = {0};
                    wifi_router_get_fw_stats(i, &st);
                    char sip[20], dip[20];
                    format_fw_cidr(r->src_ip_be, r->src_mask_be, sip);
                    format_fw_cidr(r->dst_ip_be, r->dst_mask_be, dip);
                    const char *act = r->action == FW_ACTION_DROP ? "DROP" :
                                      (r->action == FW_ACTION_REJECT ? "REJECT" : "ACCEPT");
                    const char *pr = r->proto == 6 ? "TCP" : (r->proto == 17 ? "UDP" : (r->proto == 1 ? "ICMP" : "ANY"));
                    shell_printf(io, "  [%d] %s %s src=%s dst=%s port=%u..%u rate=%lukbps hits=%llu (%llu B) %s\n",
                                 i, act, pr, sip, dip,
                                 r->dst_port_min, r->dst_port_max, (unsigned long)r->rate_limit_kbps,
                                 (unsigned long long)st.packets, (unsigned long long)st.bytes, r->comment);
                }
            } else if (strcmp(argv[2], "add") == 0 && argc >= 8) {
                int slot = -1;
                for (int i = 0; i < MAX_FW_RULES; i++) {
                    if (!cfg->fw_rules[i].active) { slot = i; break; }
                }
                if (slot < 0) { shell_printf(io, "Firewall table full.\n"); return; }

                fw_rule_t nr = { .active = true };
                if (strcasecmp(argv[3], "accept") == 0) nr.action = FW_ACTION_ACCEPT;
                else if (strcasecmp(argv[3], "drop") == 0) nr.action = FW_ACTION_DROP;
                else if (strcasecmp(argv[3], "reject") == 0) nr.action = FW_ACTION_REJECT;
                else { shell_printf(io, "Invalid action (accept|drop|reject)\n"); return; }

                if (strcasecmp(argv[4], "any") == 0) nr.proto = 0;
                else if (strcasecmp(argv[4], "tcp") == 0) nr.proto = 6;
                else if (strcasecmp(argv[4], "udp") == 0) nr.proto = 17;
                else if (strcasecmp(argv[4], "icmp") == 0) nr.proto = 1;
                else { shell_printf(io, "Invalid proto (any|tcp|udp|icmp)\n"); return; }

                if (!parse_cidr_or_any(argv[5], &nr.src_ip_be, &nr.src_mask_be) ||
                    !parse_cidr_or_any(argv[6], &nr.dst_ip_be, &nr.dst_mask_be)) {
                    shell_printf(io, "Invalid CIDR address\n");
                    return;
                }
                int port = atoi(argv[7]);
                nr.dst_port_min = (uint16_t)port;
                nr.dst_port_max = (uint16_t)port;
                nr.rate_limit_kbps = (argc >= 9) ? (uint32_t)atoi(argv[8]) : 0;
                if (argc >= 10) strlcpy(nr.comment, argv[9], sizeof(nr.comment));

                cfg->fw_rules[slot] = nr;
                router_config_commit();
                shell_printf(io, "Added firewall rule [%d] and activated.\n", slot);
            } else if (strcmp(argv[2], "del") == 0 && argc >= 4) {
                int idx = atoi(argv[3]);
                if (idx >= 0 && idx < MAX_FW_RULES && cfg->fw_rules[idx].active) {
                    cfg->fw_rules[idx].active = false;
                    router_config_commit();
                    shell_printf(io, "Deleted firewall rule [%d].\n", idx);
                } else {
                    shell_printf(io, "Invalid rule index.\n");
                }
            }
        } else if (strcmp(argv[1], "portmap") == 0 && argc >= 3) {
            if (strcmp(argv[2], "list") == 0) {
                const router_config_t *ac = router_config_active();
                shell_printf(io, "DNAT Port Forwards:\n");
                for (int i = 0; i < MAX_PORTMAPS; i++) {
                    if (!ac->portmaps[i].active) continue;
                    char ip[16];
                    format_ipv4_be(ac->portmaps[i].int_ip_be, ip);
                    shell_printf(io, "  [%d] %s :%u -> %s:%u  %s\n",
                                 i, ac->portmaps[i].proto == 6 ? "TCP" : "UDP",
                                 ac->portmaps[i].ext_port, ip, ac->portmaps[i].int_port,
                                 ac->portmaps[i].label);
                }
            } else if (strcmp(argv[2], "add") == 0 && argc >= 7) {
                int slot = -1;
                for (int i = 0; i < MAX_PORTMAPS; i++) {
                    if (!cfg->portmaps[i].active) { slot = i; break; }
                }
                if (slot < 0) { shell_printf(io, "Portmap table full.\n"); return; }
                uint32_t int_ip;
                if (!parse_ipv4_be(argv[5], &int_ip)) { shell_printf(io, "Invalid internal IP\n"); return; }
                cfg->portmaps[slot].active = true;
                cfg->portmaps[slot].proto = (strcasecmp(argv[3], "udp") == 0) ? 17 : 6;
                cfg->portmaps[slot].ext_port = (uint16_t)atoi(argv[4]);
                cfg->portmaps[slot].int_ip_be = int_ip;
                cfg->portmaps[slot].int_port = (uint16_t)atoi(argv[6]);
                strlcpy(cfg->portmaps[slot].label, argc >= 8 ? argv[7] : "", sizeof(cfg->portmaps[slot].label));
                router_config_commit();
                wifi_router_nat_apply_portmaps();
                shell_printf(io, "Added portmap [%d].\n", slot);
            } else if (strcmp(argv[2], "del") == 0 && argc >= 4) {
                int idx = atoi(argv[3]);
                if (idx >= 0 && idx < MAX_PORTMAPS && cfg->portmaps[idx].active) {
                    cfg->portmaps[idx].active = false;
                    router_config_commit();
                    shell_printf(io, "Deleted portmap [%d].\n", idx);
                }
            }
        }
        return;
    }

    if (strcmp(cmd, "dhcp") == 0 && argc >= 3 && strcmp(argv[1], "host") == 0) {
        router_config_t *cfg = router_config_staged();
        if (strcmp(argv[2], "add") == 0 && argc >= 6) {
            uint8_t mac[6];
            uint32_t ip_be;
            if (!parse_mac_str(argv[3], mac) || !parse_ipv4_be(argv[4], &ip_be)) {
                shell_printf(io, "Usage: dhcp host add <mac> <ip> <hostname>\n");
                return;
            }
            int slot = -1;
            for (int i = 0; i < MAX_STATIC_LEASES; i++) {
                if (cfg->static_leases[i].active && memcmp(cfg->static_leases[i].mac, mac, 6) == 0) { slot = i; break; }
                if (!cfg->static_leases[i].active && slot < 0) slot = i;
            }
            if (slot < 0) { shell_printf(io, "Static host table full.\n"); return; }
            cfg->static_leases[slot].active = true;
            memcpy(cfg->static_leases[slot].mac, mac, 6);
            cfg->static_leases[slot].ip_be = ip_be;
            strlcpy(cfg->static_leases[slot].label, argv[5], sizeof(cfg->static_leases[slot].label));
            router_config_commit();
            shell_printf(io, "Bound %s.%s -> %s (%s)\n", argv[5], cfg->local_domain, argv[4], argv[3]);
        } else if (strcmp(argv[2], "del") == 0 && argc >= 4) {
            uint8_t mac[6];
            if (!parse_mac_str(argv[3], mac)) { shell_printf(io, "Invalid MAC.\n"); return; }
            for (int i = 0; i < MAX_STATIC_LEASES; i++) {
                if (cfg->static_leases[i].active && memcmp(cfg->static_leases[i].mac, mac, 6) == 0) {
                    cfg->static_leases[i].active = false;
                }
            }
            router_config_commit();
            shell_printf(io, "Removed static host entry for %s.\n", argv[3]);
        } else if (strcmp(argv[2], "list") == 0) {
            const router_config_t *ac = router_config_active();
            shell_printf(io, "Static LAN Hosts:\n");
            for (int i = 0; i < MAX_STATIC_LEASES; i++) {
                if (!ac->static_leases[i].active) continue;
                char mac[18], ip[16];
                format_mac_str(ac->static_leases[i].mac, mac);
                format_ipv4_be(ac->static_leases[i].ip_be, ip);
                shell_printf(io, "  [%d] %-16s %-18s %s.%s\n",
                             i, ip, mac, ac->static_leases[i].label, ac->local_domain);
            }
        }
        return;
    }

    if (strcmp(cmd, "dns") == 0 && argc >= 3 && strcmp(argv[1], "block") == 0) {
        router_config_t *cfg = router_config_staged();
        if (strcmp(argv[2], "add") == 0 && argc >= 4) {
            esp_err_t fs_err = dns_sinkhole_add(argv[3]);
            if (fs_err != ESP_OK) {
                shell_printf(io, "LittleFS sinkhole add failed: %s\n", esp_err_to_name(fs_err));
                return;
            }
            int slot = -1;
            for (int i = 0; i < MAX_DNS_BLOCKLIST; i++) {
                if (!cfg->dns_blocklist[i].active) { slot = i; break; }
            }
            if (slot < 0) { shell_printf(io, "DNS blocklist full.\n"); return; }
            cfg->dns_blocklist[slot].active = true;
            strlcpy(cfg->dns_blocklist[slot].domain, argv[3], MAX_DNS_DOMAIN_LEN);
            router_config_commit();
            shell_printf(io, "Blocked domain '%s' (returns NXDOMAIN).\n", argv[3]);
        } else if (strcmp(argv[2], "del") == 0 && argc >= 4) {
            dns_sinkhole_remove(argv[3]);
            for (int i = 0; i < MAX_DNS_BLOCKLIST; i++) {
                if (cfg->dns_blocklist[i].active && strcasecmp(cfg->dns_blocklist[i].domain, argv[3]) == 0) {
                    cfg->dns_blocklist[i].active = false;
                }
            }
            router_config_commit();
            shell_printf(io, "Unblocked '%s'.\n", argv[3]);
        } else if (strcmp(argv[2], "list") == 0) {
            const router_config_t *ac = router_config_active();
            shell_printf(io, "DNS Blocklist:\n");
            for (int i = 0; i < MAX_DNS_BLOCKLIST; i++) {
                if (ac->dns_blocklist[i].active) {
                    shell_printf(io, "  [%d] %s\n", i, ac->dns_blocklist[i].domain);
                }
            }
            shell_printf(io, "LittleFS Sinkhole (%d domains):\n", dns_sinkhole_count());
            dns_sinkhole_list(sinkhole_list_line, io);
        }
        return;
    }

    if (strcmp(cmd, "usb") == 0 && argc >= 2) {
        if (strcmp(argv[1], "status") == 0) {
            usb_wan_status_t st;
            usb_cdc_ecm_wan_get_status(&st);
            char mac[18], ip[16], gw[16], dns[16];
            format_mac_str(st.mac, mac);
            format_ipv4_be(st.ip_be, ip);
            format_ipv4_be(st.gw_be, gw);
            format_ipv4_be(st.dns1_be, dns);
            shell_printf(io,
                "USB CDC-ECM WAN Status:\n"
                "  State: %d | VID:PID=%04x:%04x | ActiveCfg=%u/%u | Link=%s\n"
                "  MAC=%s | IP=%s | GW=%s | DNS=%s\n"
                "  CD-ROM Bypasses=%lu | SCSI Zero-CD Ejects=%lu\n"
                "  RX=%lu pkts (%llu B) err=%lu | TX=%lu pkts (%llu B) err=%lu\n",
                (int)st.state, st.vid, st.pid, st.active_cfg, st.num_configs,
                st.link_up ? "UP" : "DOWN", mac, st.has_ip ? ip : "none",
                st.has_ip ? gw : "none", st.dns1_be ? dns : "none",
                (unsigned long)st.cdrom_bypasses, (unsigned long)st.scsi_ejects,
                (unsigned long)st.rx_packets, (unsigned long long)st.rx_bytes, (unsigned long)st.rx_errors,
                (unsigned long)st.tx_packets, (unsigned long long)st.tx_bytes, (unsigned long)st.tx_errors);
        } else if (strcmp(argv[1], "skip_cdrom") == 0 && argc >= 3) {
            router_config_uci_set("wan.usb_skip_cdrom", argv[2]);
            router_config_commit();
            shell_printf(io, "wan.usb_skip_cdrom committed (%s).\n", argv[2]);
        } else if (strcmp(argv[1], "force_cfg") == 0 && argc >= 3) {
            router_config_uci_set("wan.usb_force_cfg", argv[2]);
            router_config_commit();
            shell_printf(io, "wan.usb_force_cfg committed (%s).\n", argv[2]);
        } else if (strcmp(argv[1], "rebind") == 0) {
            usb_cdc_ecm_wan_force_eject_and_rebind();
            shell_printf(io, "Triggered USB Host root reset & CDC-ECM rebind.\n");
        }
        return;
    }

    if (strcmp(cmd, "mesh") == 0 && argc >= 2) {
        if (strcmp(argv[1], "config") == 0 && argc >= 4) {
            char full_key[48];
            snprintf(full_key, sizeof(full_key), "mesh.%.40s", argv[2]);
            esp_err_t err = router_config_uci_set(full_key, argv[3]);
            if (err == ESP_OK) {
                shell_printf(io, "Staged %s=%s (run 'mesh prepare' to validate & commit)\n", full_key, argv[3]);
            } else {
                shell_printf(io, "Failed to set %s: %s\n", full_key, esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "prepare") == 0) {
            esp_err_t err = mesh_host_prepare();
            if (err == ESP_OK) {
                shell_printf(io, "Mesh Root Host configuration validated & committed to NVS.\n");
            } else {
                shell_printf(io, "Mesh prepare failed: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "start") == 0) {
            router_config_uci_set("mesh.enabled", "1");
            router_config_commit();
            esp_err_t err = mesh_host_start();
            if (err == ESP_OK) {
                shell_printf(io, "Mesh Root Host STARTED.\n");
            } else {
                shell_printf(io, "Mesh start failed: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[1], "stop") == 0) {
            router_config_uci_set("mesh.enabled", "0");
            router_config_commit();
            mesh_host_stop();
            shell_printf(io, "Mesh Root Host STOPPED; restored standard SoftAP router.\n");
        } else if (strcmp(argv[1], "status") == 0 || strcmp(argv[1], "topology") == 0) {
            const router_config_t *ac = router_config_active();
            mesh_host_status_t ms;
            mesh_host_get_status(&ms);
            char mid[18];
            format_mac_str(ms.mesh_id, mid);
            shell_printf(io,
                "Mesh Host State: %s (prepared=%s, boot_enabled=%s)\n"
                "  Mesh ID=%s | Channel=%u | MaxLayer=%u | MaxConn=%u | Topo=%s\n"
                "  Root=%s | Layer=%d | RoutingTableSize=%d | toDS_pkts=%lu (%llu B)\n",
                ms.running ? "RUNNING" : "STANDBY",
                ac->mesh.prepared ? "YES" : "NO",
                ac->mesh.enabled ? "YES" : "NO",
                mid, ac->mesh.channel, ac->mesh.max_layer, ac->mesh.max_conn,
                ac->mesh.topology == MESH_TOPO_MODE_CHAIN ? "CHAIN" : "TREE",
                ms.is_root ? "YES" : "NO", ms.layer, ms.routing_table_size,
                (unsigned long)ms.to_ds_packets, (unsigned long long)ms.to_ds_bytes);
            if (ms.running && ms.routing_table_size > 0) {
                mesh_addr_t tbl[32];
                int cnt = mesh_host_get_routing_table(tbl, 32);
                shell_printf(io, "  Mesh Nodes (%d):\n", cnt);
                for (int i = 0; i < cnt; i++) {
                    char mac[18];
                    format_mac_str(tbl[i].addr, mac);
                    shell_printf(io, "    [%d] %s\n", i, mac);
                }
            }
        }
        return;
    }

    if (strcmp(cmd, "ota") == 0 && argc >= 3 && strcmp(argv[1], "server") == 0) {
        if (strcmp(argv[2], "start") == 0) {
            uint16_t port = (argc >= 4) ? (uint16_t)atoi(argv[3]) : router_config_active()->ota_port;
            uint32_t timeout = (argc >= 5) ? (uint32_t)atoi(argv[4]) : 300;
            esp_err_t err = ota_web_server_start(port, timeout);
            if (err == ESP_OK) {
                char lan_ip[16];
                format_ipv4_be(router_config_active()->lan_ip_be, lan_ip);
                shell_printf(io, "OTA-only HTTP server is now LIVE at http://%s:%u/ (auto-offline in %lus)\n",
                             lan_ip, port, (unsigned long)timeout);
            } else {
                shell_printf(io, "Failed to start OTA server: %s\n", esp_err_to_name(err));
            }
        } else if (strcmp(argv[2], "stop") == 0) {
            ota_web_server_stop();
            shell_printf(io, "OTA-only HTTP server is now OFFLINE.\n");
        } else if (strcmp(argv[2], "status") == 0) {
            ota_server_status_t st;
            ota_web_server_get_status(&st);
            shell_printf(io, "OTA Server: %s | Port=%u | TimeoutRem=%llds | LastUpload=%lu B\n",
                         st.running ? "LIVE" : "OFFLINE", st.port,
                         (long long)st.remaining_sec, (unsigned long)st.bytes_received);
        }
        return;
    }

    if (strcmp(cmd, "ping") == 0 && argc >= 2) {
        struct addrinfo hints = { .ai_family = AF_INET };
        struct addrinfo *res = NULL;
        if (getaddrinfo(argv[1], NULL, &hints, &res) != 0 || !res) {
            shell_printf(io, "ping: cannot resolve %s\n", argv[1]);
            return;
        }
        struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
        ip_addr_t target = IPADDR4_INIT(sa->sin_addr.s_addr);
        freeaddrinfo(res);

        uint32_t cnt = (argc >= 3) ? (uint32_t)atoi(argv[2]) : 4;
        if (cnt < 1 || cnt > 20) cnt = 4;

        ping_ctx_t pctx = { .io = io, .done_sem = xSemaphoreCreateBinary() };
        esp_ping_config_t pcfg = ESP_PING_DEFAULT_CONFIG();
        pcfg.target_addr = target;
        pcfg.count = cnt;
        esp_ping_callbacks_t cbs = {
            .cb_args = &pctx,
            .on_ping_success = on_ping_success,
            .on_ping_timeout = on_ping_timeout,
            .on_ping_end = on_ping_end,
        };
        esp_ping_handle_t hdl;
        if (esp_ping_new_session(&pcfg, &cbs, &hdl) == ESP_OK) {
            esp_ping_start(hdl);
            xSemaphoreTake(pctx.done_sem, pdMS_TO_TICKS((cnt + 2) * 1500));
            esp_ping_stop(hdl);
            esp_ping_delete_session(hdl);
        }
        vSemaphoreDelete(pctx.done_sem);
        return;
    }

    if (strcmp(cmd, "nslookup") == 0 && argc >= 2) {
        struct addrinfo hints = { .ai_family = AF_INET };
        struct addrinfo *res = NULL;
        if (getaddrinfo(argv[1], NULL, &hints, &res) != 0 || !res) {
            shell_printf(io, "nslookup: failed to resolve '%s'\n", argv[1]);
            return;
        }
        for (struct addrinfo *p = res; p; p = p->ai_next) {
            struct sockaddr_in *sa = (struct sockaddr_in *)p->ai_addr;
            char ip[16];
            format_ipv4_be(sa->sin_addr.s_addr, ip);
            shell_printf(io, "Name: %s -> Address: %s\n", argv[1], ip);
        }
        freeaddrinfo(res);
        return;
    }

    if (strcmp(cmd, "arp") == 0) {
        shell_printf(io, "ARP Table:\n");
        for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
            ip4_addr_t *ip = NULL;
            struct netif *nf = NULL;
            struct eth_addr *eth = NULL;
            if (etharp_get_entry(i, &ip, &nf, &eth) && ip && eth) {
                char ip_s[16], mac_s[18];
                format_ipv4_be(ip->addr, ip_s);
                format_mac_str(eth->addr, mac_s);
                shell_printf(io, "  %-16s %-18s %c%c%u\n", ip_s, mac_s, nf->name[0], nf->name[1], nf->num);
            }
        }
        return;
    }

    if (strcmp(cmd, "wol") == 0 && argc >= 2) {
        uint8_t mac[6];
        if (!parse_mac_str(argv[1], mac)) { shell_printf(io, "Invalid MAC.\n"); return; }
        esp_err_t err = wifi_router_send_wol(mac);
        if (err == ESP_OK) {
            shell_printf(io, "Sent Wake-on-LAN magic packet to %s\n", argv[1]);
        } else {
            shell_printf(io, "WoL failed: %s\n", esp_err_to_name(err));
        }
        return;
    }

    if (strcmp(cmd, "passwd") == 0 && argc >= 2) {
        if (strlen(argv[1]) < 6 || strlen(argv[1]) >= 64) {
            shell_printf(io, "Password must be 6-63 characters.\n");
            return;
        }
        router_config_set_password(router_config_staged(), argv[1]);
        esp_err_t err = router_config_commit();
        if (err != ESP_OK) {
            shell_printf(io, "Password update failed: %s\n", esp_err_to_name(err));
            return;
        }
        shell_printf(io, "Updated router admin password (salted SHA-256) in NVS.\n");
        return;
    }

    if (strcmp(cmd, "logread") == 0) {
        if (xSemaphoreTake(s_log_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
            if (s_log_wrapped && s_log_head < LOG_RING_SIZE) {
                size_t tail_len = LOG_RING_SIZE - s_log_head;
                shell_printf(io, "%.*s", (int)tail_len, s_log_ring + s_log_head);
            }
            if (s_log_head > 0) {
                shell_printf(io, "%.*s", (int)s_log_head, s_log_ring);
            }
            xSemaphoreGive(s_log_mux);
        }
        return;
    }

    shell_printf(io, "Unknown command '%s'. Type 'help' for commands.\n", cmd);
}

static void execute_scheduled_task(uint32_t id, const char *script)
{
    char script_copy[TASK_QUEUE_SCRIPT_MAX];
    strlcpy(script_copy, script, sizeof(script_copy));
    ESP_LOGI(TAG, "Running scheduled task %lu", (unsigned long)id);

    char *save = NULL;
    for (char *command = strtok_r(script_copy, ";", &save);
         command;
         command = strtok_r(NULL, ";", &save)) {
        while (*command == ' ' || *command == '\t') command++;
        char *end = command + strlen(command);
        while (end > command && (end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
        if (!scheduled_router_command_allowed(command)) {
            ESP_LOGE(TAG, "Task %lu contains a command that is no longer allowed",
                     (unsigned long)id);
            return;
        }

        char output[1024] = {0};
        shell_io_t io = {
            .sock = -1,
            .capture = output,
            .capture_size = sizeof(output),
        };
        exec_command(&io, command);
        if (output[0]) {
            ESP_LOGI(TAG, "Task %lu output:\n%s", (unsigned long)id, output);
        }
    }
}

/* ---------- Line Reader with Telnet IAC & Backspace Stripping ---------- */
static bool read_line_fd(int sock, char *buf, size_t max_len)
{
    size_t pos = 0;
    uint8_t iac_state = 0;
    while (pos < max_len - 1) {
        uint8_t ch;
        ssize_t r = recv(sock, &ch, 1, 0);
        if (r <= 0) return false;

        /* Strip Telnet IAC option negotiation (0xFF CMD OPT) */
        if (iac_state == 1) {
            iac_state = (ch >= 251 && ch <= 254) ? 2 : 0;
            continue;
        } else if (iac_state == 2) {
            iac_state = 0;
            continue;
        }
        if (ch == 0xFF) {
            iac_state = 1;
            continue;
        }

        if (ch == '\n') {
            buf[pos] = '\0';
            return true;
        } else if (ch == '\r') {
            continue;
        } else if (ch == 0x08 || ch == 0x7F) {
            /* UTF-8 aware backspace: pop continuation bytes (10xxxxxx) then leading byte */
            while (pos > 0 && (((uint8_t)buf[pos - 1] & 0xC0) == 0x80)) {
                pos--;
            }
            if (pos > 0) pos--;
        } else if ((ch >= 0x20 && ch < 0x7F) || (ch >= 0x80 && ch <= 0xF4)) {
            buf[pos++] = (char)ch;
        }
    }
    buf[pos] = '\0';
    return true;
}

/* ---------- TCP Netcat / Telnet Session Task ---------- */
static void netcat_client_task(void *arg)
{
    int sock = (int)(intptr_t)arg;
    shell_io_t io = { .sock = sock, .close_requested = false };

    struct timeval tv = { .tv_sec = 300, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    const router_config_t *cfg = router_config_active();
    shell_printf(&io, "\nESP32-S3-N16R8 Router Terminal (%s.%s)\n", cfg->hostname, cfg->local_domain);

    char user[64], pass[64];
    bool authed = false;
    for (int attempt = 0; attempt < 3; attempt++) {
        shell_printf(&io, "login: ");
        if (!read_line_fd(sock, user, sizeof(user))) goto done;
        shell_printf(&io, "password: ");
        if (!read_line_fd(sock, pass, sizeof(pass))) goto done;

        cfg = router_config_active();
        if (strcmp(user, cfg->admin_user) == 0 && router_config_verify_password(cfg, pass)) {
            authed = true;
            break;
        }
        shell_printf(&io, "Login incorrect.\n");
    }

    if (!authed) {
        shell_printf(&io, "Too many failed attempts.\n");
        goto done;
    }

    shell_printf(&io, "Authenticated. Type 'help' for router, ACL, USB, Mesh & OTA commands.\n");

    char line[1024];
    while (!io.close_requested) {
        shell_printf(&io, "%s@%s:~# ", cfg->admin_user, cfg->hostname);
        if (!read_line_fd(sock, line, sizeof(line))) break;
        exec_command(&io, line);
    }

done:
    close(sock);
    vTaskDelete(NULL);
}

static bool netcat_client_is_allowed(int client, const struct sockaddr_in *peer,
                                    const router_config_t *cfg)
{
    struct sockaddr_in local;
    socklen_t local_len = sizeof(local);
    if (getsockname(client, (struct sockaddr *)&local, &local_len) < 0) {
        return false;
    }

    uint32_t peer_ip = ntohl(peer->sin_addr.s_addr);
    uint32_t local_ip = ntohl(local.sin_addr.s_addr);
    uint32_t lan_ip = ntohl(cfg->lan_ip_be);
    uint32_t lan_mask = ntohl(cfg->lan_mask_be);
    bool peer_on_lan = lan_mask != 0 &&
                       (peer_ip & lan_mask) == (lan_ip & lan_mask);
    bool peer_on_tailnet = (peer_ip & 0xFFC00000UL) == 0x64400000UL;
    bool addressed_to_lan = local_ip == lan_ip;

    tailscale_status_t tailscale;
    tailscale_router_get_status(&tailscale);
    bool addressed_to_tailnet =
        tailscale.connected && tailscale.vpn_ip_host != 0 &&
        local_ip == tailscale.vpn_ip_host;

    return (addressed_to_lan && (peer_on_lan || peer_on_tailnet)) ||
           (addressed_to_tailnet && peer_on_tailnet);
}

static void netcat_server_task(void *arg)
{
    (void)arg;
    while (1) {
        const router_config_t *cfg = router_config_active();
        if (!cfg->netcat_enabled) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        int srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (srv < 0) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        int reuse = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_port = htons(cfg->netcat_port),
            .sin_addr.s_addr = htonl(INADDR_ANY),
        };
        if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
            listen(srv, 4) < 0) {
            close(srv);
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }

        ESP_LOGI(TAG, "Netcat/Telnet Control Shell listening on port %u (LAN and Tailscale)",
                 cfg->netcat_port);

        while (1) {
            struct sockaddr_in cli;
            socklen_t clen = sizeof(cli);
            int client = accept(srv, (struct sockaddr *)&cli, &clen);
            if (client < 0) break;
            cfg = router_config_active();
            if (!netcat_client_is_allowed(client, &cli, cfg)) {
                close(client);
                continue;
            }
            xTaskCreatePinnedToCore(netcat_client_task, "nc_sess", 16384,
                                    (void *)(intptr_t)client, 4, NULL, 1);
        }
        close(srv);
    }
}

/* ---------- UART0 Interactive Console Task ---------- */
static void uart_shell_task(void *arg)
{
    (void)arg;
    shell_io_t io = { .sock = -1, .close_requested = false };
    char line[1024];
    size_t pos = 0;

    vTaskDelay(pdMS_TO_TICKS(500));
    shell_printf(&io, "\nESP32-S3-N16R8 UART Console Ready. Type 'help' for commands.\n");
    shell_printf(&io, "%s# ", router_config_active()->hostname);

    while (1) {
        int c = getchar();
        if (c == EOF) {
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        if (c == '\n' || c == '\r') {
            putchar('\n');
            line[pos] = '\0';
            if (pos > 0) {
                exec_command(&io, line);
                pos = 0;
            }
            shell_printf(&io, "%s# ", router_config_active()->hostname);
        } else if ((c == 0x08 || c == 0x7F) && pos > 0) {
            while (pos > 0 && (((uint8_t)line[pos - 1] & 0xC0) == 0x80)) {
                pos--;
            }
            if (pos > 0) pos--;
            printf("\b \b");
            fflush(stdout);
        } else if (((c >= 0x20 && c < 0x7F) || (c >= 0x80 && c <= 0xF4)) && pos < sizeof(line) - 1) {
            line[pos++] = (char)c;
            putchar(c);
            fflush(stdout);
        }
    }
}

esp_err_t terminal_shell_init(void)
{
    esp_err_t nodemcu_err = nodemcu_bridge_init();
    if (nodemcu_err != ESP_OK) {
        ESP_LOGE(TAG, "NodeMCU telemetry UART is unavailable: %s",
                 esp_err_to_name(nodemcu_err));
    }

    esp_err_t err = task_queue_init(execute_scheduled_task);
    if (err == ESP_OK) {
        s_task_queue_ready = true;
    } else {
        ESP_LOGE(TAG, "Task queue is unavailable: %s", esp_err_to_name(err));
    }

    xTaskCreatePinnedToCore(netcat_server_task, "nc_srv", 4096, NULL, 5, NULL, 1);
    xTaskCreatePinnedToCore(uart_shell_task, "uart_cli", 16384, NULL, 4, NULL, 1);
    return ESP_OK;
}
