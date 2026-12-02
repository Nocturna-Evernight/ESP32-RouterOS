#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#define TASK_QUEUE_MAX_JOBS 8
#define TASK_QUEUE_SCRIPT_MAX 256
#define TASK_QUEUE_DAILY_MARKER 1U

typedef enum {
    TASK_QUEUE_SCHEDULE_ONCE,
    TASK_QUEUE_SCHEDULE_DAILY,
} task_queue_schedule_t;

typedef struct {
    uint32_t id;
    int64_t due_epoch;
    uint32_t repeat_marker;
    uint32_t execution_count;
    char script[TASK_QUEUE_SCRIPT_MAX];
} task_queue_job_t;

typedef void (*task_queue_executor_t)(uint32_t id, const char *script);

esp_err_t task_queue_init(task_queue_executor_t executor);
esp_err_t task_queue_add(uint8_t hour, uint8_t minute,
                         task_queue_schedule_t schedule, const char *script,
                         uint32_t *job_id);
esp_err_t task_queue_cancel(uint32_t job_id);
size_t task_queue_get_jobs(task_queue_job_t *jobs, size_t capacity);
uint64_t task_queue_get_total_executions(void);

