#include "task_queue.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_rom_crc.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"

static const char *TAG = "task_queue";

#define TASK_QUEUE_MAGIC 0x54535131UL
#define TASK_QUEUE_VERSION 3
#define TASK_QUEUE_TIME_VALID_AFTER ((time_t)1704067200)

typedef struct {
    uint32_t id;
    int64_t due_epoch;
    uint32_t repeat_marker;
    char script[TASK_QUEUE_SCRIPT_MAX];
} task_queue_job_v2_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t next_id;
    task_queue_job_v2_t jobs[TASK_QUEUE_MAX_JOBS];
    uint32_t crc32;
} task_queue_store_v2_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t next_id;
    task_queue_job_t jobs[TASK_QUEUE_MAX_JOBS];
    uint64_t total_executions;
    uint32_t crc32;
} task_queue_store_t;

static task_queue_store_t s_store;
static task_queue_store_v2_t s_legacy_store;
static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static task_queue_executor_t s_executor;

static esp_err_t persist_store(const task_queue_store_t *store);
static bool store_jobs_valid(const task_queue_store_t *store);

static uint32_t store_crc(const task_queue_store_t *store)
{
    return esp_rom_crc32_le(0, (const uint8_t *)store,
                            offsetof(task_queue_store_t, crc32));
}

static uint32_t store_v2_crc(const task_queue_store_v2_t *store)
{
    return esp_rom_crc32_le(0, (const uint8_t *)store,
                            offsetof(task_queue_store_v2_t, crc32));
}

static esp_err_t migrate_v2_store(const task_queue_store_v2_t *old_store)
{
    if (old_store->magic != TASK_QUEUE_MAGIC ||
        (old_store->version != 1 && old_store->version != 2) ||
        (old_store->version == 2 && old_store->next_id == 0) ||
        old_store->crc32 != store_v2_crc(old_store)) {
        return ESP_ERR_INVALID_STATE;
    }

    memset(&s_store, 0, sizeof(s_store));
    s_store.magic = TASK_QUEUE_MAGIC;
    s_store.version = TASK_QUEUE_VERSION;
    s_store.next_id = old_store->next_id ? old_store->next_id : 1;
    for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
        const task_queue_job_v2_t *old_job = &old_store->jobs[i];
        if (!old_job->id) continue;
        if (!old_job->script[0] ||
            !memchr(old_job->script, '\0', sizeof(old_job->script))) {
            return ESP_ERR_INVALID_STATE;
        }
        task_queue_job_t *job = &s_store.jobs[i];
        job->id = old_job->id;
        job->due_epoch = old_job->due_epoch;
        job->repeat_marker = old_job->repeat_marker;
        strlcpy(job->script, old_job->script, sizeof(job->script));
        if (old_store->version == 1 && job->id &&
            job->repeat_marker != 0 &&
            job->repeat_marker != TASK_QUEUE_DAILY_MARKER) {
            memset(job, 0, sizeof(*job));
        }
    }

    if (!store_jobs_valid(&s_store)) return ESP_ERR_INVALID_STATE;
    return persist_store(&s_store);
}

static bool store_jobs_valid(const task_queue_store_t *store)
{
    for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
        const task_queue_job_t *job = &store->jobs[i];
        if (!job->id) continue;

        if (job->due_epoch < (int64_t)TASK_QUEUE_TIME_VALID_AFTER ||
            (job->repeat_marker != 0 &&
             job->repeat_marker != TASK_QUEUE_DAILY_MARKER) ||
            !job->script[0] ||
            !memchr(job->script, '\0', sizeof(job->script))) {
            return false;
        }
        for (size_t j = i + 1; j < TASK_QUEUE_MAX_JOBS; j++) {
            if (store->jobs[j].id == job->id) return false;
        }
    }
    return true;
}

static esp_err_t persist_store(const task_queue_store_t *store)
{
    task_queue_store_t updated = *store;
    updated.crc32 = store_crc(&updated);

    esp_err_t err = nvs_set_blob(s_nvs, "jobs", &updated, sizeof(updated));
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    if (err == ESP_OK) s_store = updated;
    return err;
}

static bool time_is_valid(time_t now)
{
    return now >= TASK_QUEUE_TIME_VALID_AFTER;
}

static bool next_local_time(time_t now, uint8_t hour, uint8_t minute,
                            time_t *due)
{
    struct tm local_time;
    if (!localtime_r(&now, &local_time)) return false;

    local_time.tm_hour = hour;
    local_time.tm_min = minute;
    local_time.tm_sec = 0;
    local_time.tm_isdst = -1;
    time_t candidate = mktime(&local_time);
    if (candidate == (time_t)-1) return false;

    if (candidate < now) {
        local_time.tm_mday++;
        local_time.tm_isdst = -1;
        candidate = mktime(&local_time);
    }
    if (candidate == (time_t)-1 || candidate < now) return false;

    *due = candidate;
    return true;
}

static bool next_daily_due(int64_t scheduled_due, time_t after,
                           int64_t *next_due)
{
    /* PHT has no daylight-saving changes, so each local day is 24 hours. */
    const int64_t seconds_per_day = 24 * 60 * 60;
    int64_t elapsed = (int64_t)after - scheduled_due;
    int64_t days = elapsed >= 0 ? elapsed / seconds_per_day + 1 : 1;
    if (days > (INT64_MAX - scheduled_due) / seconds_per_day) return false;

    *next_due = scheduled_due + days * seconds_per_day;
    return true;
}

static void task_queue_worker(void *arg)
{
    (void)arg;

    for (;;) {
        task_queue_job_t due_job = {0};
        bool have_due_job = false;
        time_t now = time(NULL);

        if (time_is_valid(now) && xSemaphoreTake(s_lock, portMAX_DELAY) == pdTRUE) {
            for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
                if (!s_store.jobs[i].id || s_store.jobs[i].due_epoch > (int64_t)now) {
                    continue;
                }

                task_queue_store_t updated = s_store;
                if (updated.jobs[i].execution_count < UINT32_MAX) {
                    updated.jobs[i].execution_count++;
                }
                if (updated.total_executions < UINT64_MAX) {
                    updated.total_executions++;
                }
                esp_err_t err = persist_store(&updated);
                if (err == ESP_OK) {
                    due_job = s_store.jobs[i];
                    have_due_job = true;
                } else {
                    ESP_LOGE(TAG, "Task %lu is due, but saving its execution counter failed: %s",
                             (unsigned long)s_store.jobs[i].id,
                             esp_err_to_name(err));
                }
                break;
            }
            xSemaphoreGive(s_lock);
        }

        if (have_due_job && s_executor) {
            s_executor(due_job.id, due_job.script);

            if (xSemaphoreTake(s_lock, portMAX_DELAY) == pdTRUE) {
                task_queue_store_t updated = s_store;
                size_t i;
                for (i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
                    if (updated.jobs[i].id == due_job.id) break;
                }

                if (i < TASK_QUEUE_MAX_JOBS) {
                    if (due_job.repeat_marker == TASK_QUEUE_DAILY_MARKER) {
                        time_t completed_at = time(NULL);
                        int64_t next_due;
                        if (!time_is_valid(completed_at)) completed_at = now;
                        if (next_daily_due(due_job.due_epoch, completed_at,
                                           &next_due)) {
                            updated.jobs[i].due_epoch = next_due;
                        } else {
                            ESP_LOGE(TAG, "Task %lu ran, but its next daily run could not be calculated",
                                     (unsigned long)due_job.id);
                            memset(&updated.jobs[i], 0,
                                   sizeof(updated.jobs[i]));
                        }
                    } else {
                        memset(&updated.jobs[i], 0, sizeof(updated.jobs[i]));
                    }

                    esp_err_t err = persist_store(&updated);
                    if (err != ESP_OK) {
                        updated.crc32 = store_crc(&updated);
                        s_store = updated;
                        ESP_LOGE(TAG, "Task %lu ran, but saving its next state failed: %s",
                                 (unsigned long)due_job.id, esp_err_to_name(err));
                    }
                }
                xSemaphoreGive(s_lock);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

esp_err_t task_queue_init(task_queue_executor_t executor)
{
    if (!executor) return ESP_ERR_INVALID_ARG;
    if (s_lock) return ESP_ERR_INVALID_STATE;

    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;

    esp_err_t err = nvs_open("task_sched", NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return err;
    }

    size_t stored_size = 0;
    err = nvs_get_blob(s_nvs, "jobs", NULL, &stored_size);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        memset(&s_store, 0, sizeof(s_store));
        s_store.magic = TASK_QUEUE_MAGIC;
        s_store.version = TASK_QUEUE_VERSION;
        s_store.next_id = 1;
        err = persist_store(&s_store);
    } else if (err == ESP_OK && stored_size == sizeof(s_store)) {
        err = nvs_get_blob(s_nvs, "jobs", &s_store, &stored_size);
        if (err == ESP_OK &&
            (s_store.magic != TASK_QUEUE_MAGIC ||
             s_store.version != TASK_QUEUE_VERSION ||
             s_store.crc32 != store_crc(&s_store) ||
             s_store.next_id == 0 ||
             !store_jobs_valid(&s_store))) {
            err = ESP_ERR_INVALID_STATE;
        }
    } else if (err == ESP_OK && stored_size == sizeof(task_queue_store_v2_t)) {
        err = nvs_get_blob(s_nvs, "jobs", &s_legacy_store, &stored_size);
        if (err == ESP_OK) err = migrate_v2_store(&s_legacy_store);
    } else if (err == ESP_OK) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Unable to load persistent task queue: %s", esp_err_to_name(err));
        nvs_close(s_nvs);
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return err;
    }

    s_executor = executor;
    if (xTaskCreate(task_queue_worker, "task_queue", 16384, NULL, 3, NULL) != pdPASS) {
        s_executor = NULL;
        nvs_close(s_nvs);
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "Loaded %u persistent scheduled jobs",
             (unsigned)task_queue_get_jobs(NULL, 0));
    return ESP_OK;
}

esp_err_t task_queue_add(uint8_t hour, uint8_t minute,
                         task_queue_schedule_t schedule, const char *script,
                         uint32_t *job_id)
{
    if (!s_lock || !script || !script[0] || !job_id) return ESP_ERR_INVALID_ARG;
    if (strlen(script) >= TASK_QUEUE_SCRIPT_MAX || hour > 23 || minute > 59 ||
        (schedule != TASK_QUEUE_SCHEDULE_ONCE &&
         schedule != TASK_QUEUE_SCHEDULE_DAILY)) {
        return ESP_ERR_INVALID_ARG;
    }

    time_t now = time(NULL);
    if (!time_is_valid(now)) return ESP_ERR_INVALID_STATE;
    time_t due;
    if (!next_local_time(now, hour, minute, &due)) return ESP_ERR_INVALID_STATE;

    if (xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return ESP_ERR_TIMEOUT;
    task_queue_store_t updated = s_store;
    size_t free_slot = TASK_QUEUE_MAX_JOBS;
    for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
        if (updated.jobs[i].id == 0) {
            free_slot = i;
            break;
        }
    }
    if (free_slot == TASK_QUEUE_MAX_JOBS) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_NO_MEM;
    }

    uint32_t id = updated.next_id;
    for (size_t attempts = 0; attempts <= TASK_QUEUE_MAX_JOBS; attempts++) {
        bool in_use = id == 0;
        for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS && !in_use; i++) {
            in_use = updated.jobs[i].id == id;
        }
        if (!in_use) break;
        id++;
    }
    if (id == 0) id = 1;
    updated.next_id = id + 1;
    if (updated.next_id == 0) updated.next_id = 1;
    updated.jobs[free_slot].id = id;
    updated.jobs[free_slot].due_epoch = (int64_t)due;
    updated.jobs[free_slot].repeat_marker =
        schedule == TASK_QUEUE_SCHEDULE_DAILY ? TASK_QUEUE_DAILY_MARKER : 0;
    strlcpy(updated.jobs[free_slot].script, script,
            sizeof(updated.jobs[free_slot].script));
    esp_err_t err = persist_store(&updated);
    if (err == ESP_OK) *job_id = id;
    xSemaphoreGive(s_lock);
    return err;
}

esp_err_t task_queue_cancel(uint32_t job_id)
{
    if (!s_lock || job_id == 0) return ESP_ERR_INVALID_ARG;
    if (xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return ESP_ERR_TIMEOUT;

    task_queue_store_t updated = s_store;
    size_t i;
    for (i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
        if (updated.jobs[i].id == job_id) break;
    }
    if (i == TASK_QUEUE_MAX_JOBS) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_NOT_FOUND;
    }

    memset(&updated.jobs[i], 0, sizeof(updated.jobs[i]));
    esp_err_t err = persist_store(&updated);
    xSemaphoreGive(s_lock);
    return err;
}

size_t task_queue_get_jobs(task_queue_job_t *jobs, size_t capacity)
{
    if (!s_lock || xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return 0;
    size_t count = 0;
    for (size_t i = 0; i < TASK_QUEUE_MAX_JOBS; i++) {
        if (!s_store.jobs[i].id) continue;
        if (jobs && count < capacity) jobs[count] = s_store.jobs[i];
        count++;
    }
    xSemaphoreGive(s_lock);
    return count;
}

uint64_t task_queue_get_total_executions(void)
{
    if (!s_lock || xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return 0;
    uint64_t count = s_store.total_executions;
    xSemaphoreGive(s_lock);
    return count;
}
