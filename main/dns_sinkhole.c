#include "dns_sinkhole.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>

#include "esp_littlefs.h"
#include "esp_log.h"
#include "esp_heap_caps.h"

#define SINKHOLE_MAX_ENTRIES 2048
#define SINKHOLE_DOMAIN_LEN 128
#define SINKHOLE_BASE "/storage"
#define SINKHOLE_FILE "/storage/adblock.txt"

static const char *TAG = "dns_sinkhole";
static char (*s_domains)[SINKHOLE_DOMAIN_LEN];
static int s_count;

static void normalize_domain(char *domain)
{
    for (char *p = domain; *p; p++) {
        *p = (char)tolower((unsigned char)*p);
    }
    while (domain[0] == '.') memmove(domain, domain + 1, strlen(domain));
    size_t len = strlen(domain);
    while (len > 0 && domain[len - 1] == '.') domain[--len] = '\0';
}

static bool domain_in_file(const char *domain)
{
    char needle[SINKHOLE_DOMAIN_LEN];
    strlcpy(needle, domain, sizeof(needle));
    normalize_domain(needle);
    for (int i = 0; i < s_count; i++) {
        if (strcmp(s_domains[i], needle) == 0) return true;
    }
    return false;
}

static esp_err_t reload_file(void)
{
    s_count = 0;
    FILE *f = fopen(SINKHOLE_FILE, "r");
    if (!f) return ESP_ERR_NOT_FOUND;

    char line[SINKHOLE_DOMAIN_LEN];
    while (fgets(line, sizeof(line), f) && s_count < SINKHOLE_MAX_ENTRIES) {
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';
        char *p = line;
        while (isspace((unsigned char)*p)) p++;
        if (*p == '\0') continue;
        char *end = p + strlen(p);
        while (end > p && isspace((unsigned char)end[-1])) *--end = '\0';
        normalize_domain(p);
        if (p[0] && !domain_in_file(p)) {
            strlcpy(s_domains[s_count], p, SINKHOLE_DOMAIN_LEN);
            s_count++;
        }
    }
    fclose(f);
    ESP_LOGI(TAG, "Loaded %d domains from LittleFS", s_count);
    return ESP_OK;
}

esp_err_t dns_sinkhole_init(void)
{
    if (!s_domains) {
        s_domains = heap_caps_malloc(
            SINKHOLE_MAX_ENTRIES * SINKHOLE_DOMAIN_LEN,
            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_domains) {
            ESP_LOGE(TAG, "Cannot allocate PSRAM sinkhole table");
            return ESP_ERR_NO_MEM;
        }
    }
    esp_vfs_littlefs_conf_t conf = {
        .base_path = SINKHOLE_BASE,
        .partition_label = "storage",
        .format_if_mount_failed = true,
        .dont_mount = false,
    };
    esp_err_t err = esp_vfs_littlefs_register(&conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "LittleFS mount failed: %s", esp_err_to_name(err));
        return err;
    }
    size_t total = 0, used = 0;
    if (esp_littlefs_info("storage", &total, &used) == ESP_OK) {
        ESP_LOGI(TAG, "LittleFS storage mounted: %u/%u bytes", (unsigned)used, (unsigned)total);
    }
    err = reload_file();
    if (err == ESP_ERR_NOT_FOUND) {
        FILE *f = fopen(SINKHOLE_FILE, "w");
        if (f) {
            fputs("# One domain per line. Suffix matching is enabled.\n", f);
            fputs("doubleclick.net\n", f);
            fputs("ads.example\n", f);
            fclose(f);
        }
        reload_file();
    }
    return ESP_OK;
}

esp_err_t dns_sinkhole_add(const char *domain)
{
    if (!domain || domain[0] == '\0') return ESP_ERR_INVALID_ARG;
    char entry[SINKHOLE_DOMAIN_LEN];
    strlcpy(entry, domain, sizeof(entry));
    normalize_domain(entry);
    if (entry[0] == '\0') return ESP_ERR_INVALID_ARG;
    if (domain_in_file(entry)) return ESP_OK;
    if (s_count >= SINKHOLE_MAX_ENTRIES) return ESP_ERR_NO_MEM;

    FILE *f = fopen(SINKHOLE_FILE, "a");
    if (!f) return ESP_FAIL;
    fprintf(f, "%s\n", entry);
    fclose(f);
    strlcpy(s_domains[s_count], entry, SINKHOLE_DOMAIN_LEN);
    s_count++;
    return ESP_OK;
}

esp_err_t dns_sinkhole_remove(const char *domain)
{
    if (!domain) return ESP_ERR_INVALID_ARG;
    char entry[SINKHOLE_DOMAIN_LEN];
    strlcpy(entry, domain, sizeof(entry));
    normalize_domain(entry);

    FILE *src = fopen(SINKHOLE_FILE, "r");
    if (!src) return ESP_ERR_NOT_FOUND;
    FILE *dst = fopen(SINKHOLE_FILE ".tmp", "w");
    if (!dst) {
        fclose(src);
        return ESP_FAIL;
    }
    char line[SINKHOLE_DOMAIN_LEN];
    while (fgets(line, sizeof(line), src)) {
        char *p = line;
        char *comment = strchr(p, '#');
        if (comment) *comment = '\0';
        while (isspace((unsigned char)*p)) p++;
        char *end = p + strlen(p);
        while (end > p && isspace((unsigned char)end[-1])) *--end = '\0';
        normalize_domain(p);
        if (p[0] && strcmp(p, entry) != 0) fprintf(dst, "%s\n", p);
    }
    fclose(src);
    fclose(dst);
    remove(SINKHOLE_FILE);
    rename(SINKHOLE_FILE ".tmp", SINKHOLE_FILE);
    return reload_file();
}

bool dns_sinkhole_matches(const char *domain)
{
    char query[SINKHOLE_DOMAIN_LEN];
    strlcpy(query, domain, sizeof(query));
    normalize_domain(query);
    size_t qlen = strlen(query);
    for (int i = 0; i < s_count; i++) {
        size_t plen = strlen(s_domains[i]);
        if (qlen == plen && strcmp(query, s_domains[i]) == 0) return true;
        if (qlen > plen && qlen - plen > 1 &&
            query[qlen - plen - 1] == '.' &&
            strcmp(query + qlen - plen, s_domains[i]) == 0) return true;
    }
    return false;
}

int dns_sinkhole_count(void) { return s_count; }

void dns_sinkhole_list(void (*out_fn)(void *ctx, const char *domain), void *ctx)
{
    if (!out_fn) return;
    for (int i = 0; i < s_count; i++) out_fn(ctx, s_domains[i]);
}
