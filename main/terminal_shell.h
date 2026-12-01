#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

void terminal_shell_log_hook_init(void);
esp_err_t terminal_shell_init(void);

#ifdef __cplusplus
}
#endif
