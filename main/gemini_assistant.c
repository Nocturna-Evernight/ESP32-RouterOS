#include "gemini_assistant.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_http_client.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#define GEMINI_NVS_NS "gemini"
#define GEMINI_NVS_KEY "api_key"
#define GEMINI_NVS_MODEL "model"
#define GEMINI_NVS_ROUTE "route"
#define GEMINI_DEFAULT_MODEL "gemini-2.5-flash"
#define GEMINI_REQUEST_MAX 16384
#define GEMINI_ROUTE_LEGACY_C3 1

static const char *TAG = "gemini";
static char s_api_key[128];
static char s_model[64];
static gemini_route_t s_route = GEMINI_ROUTE_AUTO;
static const char s_system_prompt[] =
    "You are a cheerful, energetic, and supportive router desk assistant for an ESP32-S3 "
    "OpenWRT-style router. Speak like an original friendly digital helper: upbeat, caring, "
    "organized, encouraging, and clear. Use light enthusiasm and simple, positive wording, "
    "but never imitate any existing fictional character, use their name, or use signature "
    "catchphrases. "
    "Be precise, security-conscious, and honest about uncertainty. Use only the supplied device "
    "context and command output. "
    "Always return one JSON object with this shape: "
    "{\"answer\":\"brief, user-facing explanation\",\"commands\":[\"one existing router shell command per item\"]}. "
    "Use an empty commands array when no router command is needed. "
    "The commands array must contain plain exact shell commands, never prose, bullets, code fences, "
    "shell prompts, $ prefixes, or quoted JSON strings. Use dns block add <domain> for DNS block changes "
    "and uci commit after staged uci set changes. "
    "Allowed command families: sysinfo, sta list, usb status, arp, logread, ping, nslookup, "
    "wol, data, acl, fw, dhcp host, dns block, uci show/set/commit/revert, "
    "mesh status/topology/config/prepare/start/stop, ota server status/stop/start, "
    "tailscale status/routes/start/stop/configuration toggles. "
    "Task scheduling commands are task list, task cancel <id>, and "
    "task add <HH:MM> <once|daily> \"<router command>[; <router command>]\". "
    "Use 24-hour Philippine time; once runs at the next occurrence and daily repeats at that time. "
    "Scheduled tasks require SNTP time and only support vetted router commands; never use "
    "shell syntax, credentials, or arbitrary scripts. Schedule work only when the user asks for it. "
    "Never include credentials or API keys. Prefer read-only commands unless action is explicitly requested. "
    "For questions about device counts, distinguish connected Wi-Fi clients from Ethernet/WAN devices; "
    "do not infer a total LAN device count from Wi-Fi client count alone."
    "For random general questions, answer briefly and clearly, but do not provide any commands"
    "like a fact or something that's not related to the router like a question or a problem.";
static const char s_gts_root_certs[] =
    "-----BEGIN CERTIFICATE-----\n"
    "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\n"
    "bP6MvPJwNQzcmRk13NfIRmPVNnGuV/u3gm3c\n"
    "-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIICCTCCAY6gAwIBAgINAgPlwGjvYxqccpBQUjAKBggqhkjOPQQDAzBHMQswCQYD\n"
    "VQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIG\n"
    "A1UEAxMLR1RTIFJvb3QgUjQwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAw\n"
    "WjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2Vz\n"
    "IExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwdjAQBgcqhkjOPQIBBgUrgQQAIgNi\n"
    "AATzdHOnaItgrkO4NcWBMHtLSZ37wWHO5t5GvWvVYRg1rkDdc/eJkTBa6zzuhXyi\n"
    "QHY7qca4R9gq55KRanPpsXI5nymfopjTX15YhmUPoYRlBtHci8nHc8iMai/lxKvR\n"
    "HYqjQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW\n"
    "BBSATNbrdP9JNqPV2Py1PsVq8JQdjDAKBggqhkjOPQQDAwNpADBmAjEA6ED/g94D\n"
    "9J+uHXqnLrmvT/aDHQ4thQEd0dlq7A/Cr8deVl5c1RxYIigL9zC2L7F8AjEA8GE8\n"
    "p/SgguMh1YQdc4acLa/KNJvxn7kjNuK8YAOdgLOaVsjh4rsUecrNIdSUtUlD\n"
    "-----END CERTIFICATE-----\n";

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    bool truncated;
} http_response_t;

static esp_err_t http_event_handler(esp_http_client_event_t *event)
{
    http_response_t *response = (http_response_t *)event->user_data;
    if (event->event_id == HTTP_EVENT_ON_DATA && event->data_len > 0 && response) {
        size_t remaining = response->cap - response->len;
        size_t copy_len = event->data_len < remaining ? event->data_len : remaining;
        if (copy_len < (size_t)event->data_len) response->truncated = true;
        if (copy_len > 0) {
            memcpy(response->data + response->len, event->data, copy_len);
            response->len += copy_len;
            response->data[response->len] = '\0';
        }
    }
    return ESP_OK;
}

esp_err_t gemini_assistant_init(void)
{
    s_api_key[0] = '\0';
    strlcpy(s_model, GEMINI_DEFAULT_MODEL, sizeof(s_model));
    s_route = GEMINI_ROUTE_AUTO;

    nvs_handle_t handle;
    esp_err_t err = nvs_open(GEMINI_NVS_NS, NVS_READONLY, &handle);
    if (err == ESP_OK) {
        size_t len = sizeof(s_api_key);
        esp_err_t key_err = nvs_get_str(handle, GEMINI_NVS_KEY, s_api_key, &len);
        if (key_err != ESP_OK) s_api_key[0] = '\0';

        len = sizeof(s_model);
        esp_err_t model_err = nvs_get_str(handle, GEMINI_NVS_MODEL, s_model, &len);
        if (model_err != ESP_OK) strlcpy(s_model, GEMINI_DEFAULT_MODEL, sizeof(s_model));

        uint8_t stored_route = GEMINI_ROUTE_AUTO;
        esp_err_t route_err = nvs_get_u8(handle, GEMINI_NVS_ROUTE, &stored_route);
        if (route_err == ESP_OK && stored_route == GEMINI_ROUTE_LEGACY_C3) {
            ESP_LOGI(TAG, "Migrating retired C3 Gemini route to local S3 routing");
            s_route = GEMINI_ROUTE_AUTO;
            nvs_handle_t writable;
            esp_err_t migration_err =
                nvs_open(GEMINI_NVS_NS, NVS_READWRITE, &writable);
            if (migration_err == ESP_OK) {
                migration_err = nvs_set_u8(writable, GEMINI_NVS_ROUTE,
                                            GEMINI_ROUTE_AUTO);
                if (migration_err == ESP_OK) migration_err = nvs_commit(writable);
                nvs_close(writable);
            }
            if (migration_err != ESP_OK) {
                ESP_LOGW(TAG, "Could not persist Gemini route migration: %s",
                         esp_err_to_name(migration_err));
            }
        } else if (route_err == ESP_OK &&
            (stored_route == GEMINI_ROUTE_AUTO || stored_route == GEMINI_ROUTE_S3)) {
            s_route = (gemini_route_t)stored_route;
        } else if (route_err == ESP_OK) {
            ESP_LOGW(TAG, "Invalid stored API route; using automatic routing");
        } else if (route_err != ESP_ERR_NVS_NOT_FOUND) {
            nvs_close(handle);
            return route_err;
        }
        nvs_close(handle);
    }

    return ESP_OK;
}

bool gemini_assistant_configured(void)
{
    return s_api_key[0] != '\0';
}

esp_err_t gemini_assistant_set_key(const char *key)
{
    if (!key || !key[0] || strlen(key) >= sizeof(s_api_key)) return ESP_ERR_INVALID_ARG;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(GEMINI_NVS_NS, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;
    err = nvs_set_str(handle, GEMINI_NVS_KEY, key);
    if (err == ESP_OK) err = nvs_commit(handle);
    nvs_close(handle);
    if (err == ESP_OK) strlcpy(s_api_key, key, sizeof(s_api_key));
    return err;
}

esp_err_t gemini_assistant_clear_key(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(GEMINI_NVS_NS, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        err = nvs_erase_key(handle, GEMINI_NVS_KEY);
        if (err == ESP_OK) err = nvs_commit(handle);
        nvs_close(handle);
    }
    s_api_key[0] = '\0';
    return err;
}

esp_err_t gemini_assistant_set_model(const char *model)
{
    if (!model || strlen(model) == 0 || strlen(model) >= sizeof(s_model)) return ESP_ERR_INVALID_ARG;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(GEMINI_NVS_NS, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;
    err = nvs_set_str(handle, GEMINI_NVS_MODEL, model);
    if (err == ESP_OK) err = nvs_commit(handle);
    nvs_close(handle);
    if (err == ESP_OK) strlcpy(s_model, model, sizeof(s_model));
    return err;
}

esp_err_t gemini_assistant_set_route(gemini_route_t route)
{
    if (route != GEMINI_ROUTE_AUTO && route != GEMINI_ROUTE_S3) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(GEMINI_NVS_NS, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(handle, GEMINI_NVS_ROUTE, (uint8_t)route);
    if (err == ESP_OK) err = nvs_commit(handle);
    nvs_close(handle);
    if (err == ESP_OK) s_route = route;
    return err;
}

void gemini_assistant_status(gemini_output_fn out, void *ctx)
{
    const char *route_mode = s_route == GEMINI_ROUTE_S3 ? "s3" : "auto";
    out(ctx, "AI assistant: %s | Provider: Gemini | Model: %s | API target: S3 | Route mode: %s\n",
        gemini_assistant_configured() ? "configured" : "not configured", s_model,
        route_mode);
}

static esp_err_t gemini_assistant_request_sync(const char *prompt, const char *device_context,
                                               char *response, size_t response_size)
{
    if (!gemini_assistant_configured()) return ESP_ERR_INVALID_STATE;
    if (!prompt || !response || response_size < 2) return ESP_ERR_INVALID_ARG;

    char url[512];
    snprintf(url, sizeof(url),
             "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s",
             s_model, s_api_key);

    cJSON *root = cJSON_CreateObject();
    cJSON *system_instruction = cJSON_CreateObject();
    cJSON *system_parts = cJSON_CreateArray();
    cJSON *system_part = cJSON_CreateObject();
    cJSON_AddStringToObject(system_part, "text", s_system_prompt);
    cJSON_AddItemToArray(system_parts, system_part);
    cJSON_AddItemToObject(system_instruction, "parts", system_parts);
    cJSON_AddItemToObject(root, "systemInstruction", system_instruction);

    cJSON *contents = cJSON_CreateArray();
    cJSON *content = cJSON_CreateObject();
    cJSON *parts = cJSON_CreateArray();
    cJSON *part = cJSON_CreateObject();
    size_t prompt_len = strlen(prompt);
    size_t context_len = device_context ? strlen(device_context) : 0;
    size_t full_prompt_size = prompt_len + context_len + 64;
    char *full_prompt = heap_caps_malloc(full_prompt_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!full_prompt) full_prompt = malloc(full_prompt_size);
    if (!full_prompt) {
        cJSON_Delete(root);
        return ESP_ERR_NO_MEM;
    }
    if (device_context && device_context[0]) {
        snprintf(full_prompt, full_prompt_size,
                 "DEVICE CONTEXT:\n%s\n\nUSER REQUEST:\n%s", device_context, prompt);
    } else {
        strlcpy(full_prompt, prompt, full_prompt_size);
    }
    cJSON_AddStringToObject(part, "text", full_prompt);
    free(full_prompt);
    cJSON_AddItemToArray(parts, part);
    cJSON_AddItemToObject(content, "parts", parts);
    cJSON_AddItemToArray(contents, content);
    cJSON_AddItemToObject(root, "contents", contents);

    cJSON *generation = cJSON_CreateObject();
    cJSON_AddNumberToObject(generation, "temperature", 0.5);
    cJSON_AddNumberToObject(generation, "maxOutputTokens", 2048);
    cJSON_AddItemToObject(root, "generationConfig", generation);

    char *body = heap_caps_malloc(GEMINI_REQUEST_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!body) body = malloc(GEMINI_REQUEST_MAX);
    if (body && !cJSON_PrintPreallocated(root, body, GEMINI_REQUEST_MAX, false)) {
        free(body);
        body = NULL;
    }
    cJSON_Delete(root);
    if (!body) return ESP_ERR_NO_MEM;

    char *http_data = heap_caps_malloc(GEMINI_RESPONSE_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!http_data) {
        http_data = calloc(GEMINI_RESPONSE_MAX, 1);
    }
    if (!http_data) {
        cJSON_free(body);
        return ESP_ERR_NO_MEM;
    }
    http_response_t http_response = { .data = http_data, .len = 0, .cap = GEMINI_RESPONSE_MAX - 1 };

    /* PEM mode keeps cert_len zero; ESP-IDF passes strlen(cert_pem) + 1 to TLS. */
    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .event_handler = http_event_handler,
        .user_data = &http_response,
        .timeout_ms = 30000,
        .cert_pem = s_gts_root_certs,
        .cert_len = 0,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
        free(http_data);
        cJSON_free(body);
        return ESP_ERR_NO_MEM;
    }

    esp_http_client_set_header(client, "Content-Type", "application/json");
    esp_http_client_set_post_field(client, body, strlen(body));
    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);
    cJSON_free(body);

    if (err != ESP_OK) {
        free(http_data);
        ESP_LOGW(TAG, "Gemini HTTP request failed: %s", esp_err_to_name(err));
        return err;
    }
    if (status < 200 || status >= 300) {
        ESP_LOGW(TAG, "Gemini API returned HTTP %d", status);
        free(http_data);
        return ESP_FAIL;
    }
    if (http_response.truncated) {
        ESP_LOGW(TAG, "Gemini response exceeded the %u-byte response buffer",
                 (unsigned)GEMINI_RESPONSE_MAX);
        free(http_data);
        return ESP_ERR_INVALID_SIZE;
    }

    cJSON *api_root = cJSON_Parse(http_data);
    free(http_data);
    if (!api_root) return ESP_ERR_INVALID_RESPONSE;

    cJSON *error = cJSON_GetObjectItem(api_root, "error");
    if (error) {
        cJSON_Delete(api_root);
        return ESP_FAIL;
    }

    cJSON *candidates = cJSON_GetObjectItem(api_root, "candidates");
    cJSON *candidate = cJSON_GetArrayItem(candidates, 0);
    cJSON *api_content = cJSON_GetObjectItem(candidate, "content");
    cJSON *api_parts = cJSON_GetObjectItem(api_content, "parts");
    cJSON *api_part = cJSON_GetArrayItem(api_parts, 0);
    cJSON *text = cJSON_GetObjectItem(api_part, "text");
    if (!cJSON_IsString(text) || !text->valuestring) {
        cJSON_Delete(api_root);
        return ESP_ERR_INVALID_RESPONSE;
    }

    strlcpy(response, text->valuestring, response_size);
    cJSON_Delete(api_root);
    return ESP_OK;
}

typedef struct {
    const char *prompt;
    const char *device_context;
    char *response;
    size_t response_size;
    esp_err_t result;
    SemaphoreHandle_t done;
} gemini_request_task_t;

static void gemini_request_task(void *arg)
{
    gemini_request_task_t *request = (gemini_request_task_t *)arg;
    request->result = gemini_assistant_request_sync(request->prompt, request->device_context,
                                                    request->response, request->response_size);
    xSemaphoreGive(request->done);
    vTaskDelete(NULL);
}

esp_err_t gemini_assistant_request(const char *prompt, const char *device_context,
                                   char *response, size_t response_size)
{
    if (!prompt || !response || response_size < 2) return ESP_ERR_INVALID_ARG;

    gemini_request_task_t request = {
        .prompt = prompt,
        .device_context = device_context,
        .response = response,
        .response_size = response_size,
        .result = ESP_FAIL,
        .done = xSemaphoreCreateBinary(),
    };
    if (!request.done) return ESP_ERR_NO_MEM;

    BaseType_t created = xTaskCreate(gemini_request_task, "gemini_http", 16384,
                                     &request, 5, NULL);
    if (created != pdPASS) {
        vSemaphoreDelete(request.done);
        return ESP_ERR_NO_MEM;
    }

    if (xSemaphoreTake(request.done, portMAX_DELAY) != pdTRUE) {
        vSemaphoreDelete(request.done);
        return ESP_FAIL;
    }
    vSemaphoreDelete(request.done);
    return request.result;
}
