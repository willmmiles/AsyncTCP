// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Included by asynctcp/priv/Platform.h; include that instead.

#include "asynctcp/priv/Macros.h"

#include <Schedule.h>

/*
  The async task on a cooperative scheduler (the ESP8266 Arduino core).  LwIP callbacks and
  scheduled functions never preempt each other, so the queue needs no lock.  Each scheduled
  call services one event, so loop() and the network stack run between events.
*/

// No-op guard: there is nothing to exclude.
class queue_mutex_guard {
public:
  ASYNCTCP_ALWAYS_INLINE queue_mutex_guard() {};
  enum if_created_t {
    if_created
  };
  ASYNCTCP_ALWAYS_INLINE explicit queue_mutex_guard(if_created_t){};
  inline explicit operator bool() const {
    return true;
  };
};

// Whether async_task_service() is scheduled.  The scheduler holds only SCHEDULED_FN_MAX_COUNT
// functions, so at most one request is kept outstanding.
inline bool &async_task_scheduled() {
  static bool scheduled = false;
  return scheduled;
}

inline void async_task_service();

ASYNCTCP_ALWAYS_INLINE void async_task_wake() {
  if (!async_task_scheduled()) {
    async_task_scheduled() = schedule_function(async_task_service);
  }
}

inline void async_task_service() {
  async_task_scheduled() = false;
  if (async_service_event()) {
    async_task_wake();  // Schedule the next event
  }
}

ASYNCTCP_ALWAYS_INLINE bool async_task_start() {
  return true;
}
