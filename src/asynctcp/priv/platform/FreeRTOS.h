// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Included by asynctcp/priv/Platform.h; include that instead.

#include "asynctcp/Config.h"
#include "asynctcp/priv/Logging.h"
#include "asynctcp/priv/Macros.h"

#if defined(LIBRETINY)
// xTaskCreatePinnedToCore is not available, force single-core operation
#define CONFIG_FREERTOS_UNICORE 1
// ESP watchdog is not available
#undef CONFIG_ASYNC_TCP_USE_WDT
#define CONFIG_ASYNC_TCP_USE_WDT 0
#endif  // LIBRETINY

extern "C" {
#ifndef LIBRETINY
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#else
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
#endif
}

#if CONFIG_ASYNC_TCP_USE_WDT
#include "esp_task_wdt.h"
#define ASYNC_TCP_MAX_TASK_SLEEP (pdMS_TO_TICKS(1000 * CONFIG_ESP_TASK_WDT_TIMEOUT_S) / 4)
#else
#define ASYNC_TCP_MAX_TASK_SLEEP portMAX_DELAY
#endif

/*
  The async task on FreeRTOS: a service task drains the event queue, and a mutex guards the
  queue.  The task sleeps on a direct-to-task notification, which is faster than a semaphore.
*/

// Global queue mutex
inline SemaphoreHandle_t &async_queue_mutex() {
  static SemaphoreHandle_t mutex = nullptr;
  return mutex;
}

inline TaskHandle_t &async_task_handle() {
  static TaskHandle_t handle = NULL;
  return handle;
}

// Created by async_task_start(), which every path that can queue an event passes first.
// Unsynchronized, as async_task_start() always has been.
inline bool async_queue_mutex_init() {
  if (!async_queue_mutex()) {
    async_queue_mutex() = xSemaphoreCreateMutex();
    if (!async_queue_mutex()) {
      async_tcp_log_e("Failed to create the queue mutex");
    }
  }
  return async_queue_mutex() != nullptr;
}

// Guard class for the global queue
class queue_mutex_guard {
  bool holds_mutex;

public:
  // For paths that can only run once async_task_start() has succeeded.
  ASYNCTCP_ALWAYS_INLINE queue_mutex_guard() : holds_mutex(xSemaphoreTake(async_queue_mutex(), portMAX_DELAY)) {};
  // For paths that can run before it ever has: takes nothing if the mutex was never created,
  // in which case nothing can have been queued and no task is reading.
  enum if_created_t {
    if_created
  };
  ASYNCTCP_ALWAYS_INLINE explicit queue_mutex_guard(if_created_t) : holds_mutex(async_queue_mutex() && xSemaphoreTake(async_queue_mutex(), portMAX_DELAY)){};
  ASYNCTCP_ALWAYS_INLINE ~queue_mutex_guard() {
    if (holds_mutex) {
      xSemaphoreGive(async_queue_mutex());
    }
  };
  inline explicit operator bool() const {
    return holds_mutex;
  };
};

// Wakes the service task to drain the queue.
ASYNCTCP_ALWAYS_INLINE void async_task_wake() {
  xTaskNotifyGive(async_task_handle());
}

inline void async_task_main(void *pvParameters) {
  async_tcp_log_d("Task 'async_tcp' started on core %d", static_cast<int>(xPortGetCoreID()));
#if CONFIG_ASYNC_TCP_USE_WDT
  if (esp_task_wdt_add(NULL) != ESP_OK) {
    async_tcp_log_w("Failed to add async task to WDT");
  }
#endif
  for (;;) {
    while (async_service_event()) {
#if CONFIG_ASYNC_TCP_USE_WDT
      esp_task_wdt_reset();
#endif
    }
    // queue is empty
    // DEBUG_PRINTF("Async task waiting 0x%08",(intptr_t)_async_queue_head);
    ulTaskNotifyTake(pdTRUE, ASYNC_TCP_MAX_TASK_SLEEP);
    // DEBUG_PRINTF("Async task woke = %d 0x%08x",q, (intptr_t)_async_queue_head);
#if CONFIG_ASYNC_TCP_USE_WDT
    esp_task_wdt_reset();
#endif
  }
#if CONFIG_ASYNC_TCP_USE_WDT
  esp_task_wdt_delete(NULL);
#endif
  vTaskDelete(NULL);
  async_task_handle() = NULL;
}

/*
inline void async_task_stop(){
    if(async_task_handle()){
        vTaskDelete(async_task_handle());
        async_task_handle() = NULL;
    }
}
*/

inline bool customTaskCreateUniversal(
  TaskFunction_t pxTaskCode, const char *const pcName, const uint32_t usStackDepth, void *const pvParameters, UBaseType_t uxPriority,
  TaskHandle_t *const pxCreatedTask, const BaseType_t xCoreID
) {
#ifndef CONFIG_FREERTOS_UNICORE
  if (xCoreID >= 0 && xCoreID < 2) {
    return xTaskCreatePinnedToCore(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask, xCoreID);
  } else {
#endif
    return xTaskCreate(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask);
#ifndef CONFIG_FREERTOS_UNICORE
  }
#endif
}

ASYNCTCP_NOINLINE bool async_task_start() {
  if (!async_queue_mutex_init()) {
    return false;
  }

  if (!async_task_handle()) {
    customTaskCreateUniversal(
      async_task_main, "async_tcp", CONFIG_ASYNC_TCP_STACK_SIZE, NULL, CONFIG_ASYNC_TCP_PRIORITY, &async_task_handle(), CONFIG_ASYNC_TCP_RUNNING_CORE
    );
    if (!async_task_handle()) {
      return false;
    }
  }
  return true;
}
