// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/priv/Macros.h"

/*
  The platform layer services the event queue and guards it.  Each platform header must provide:

  - queue_mutex_guard: holds the queue lock for its lifetime.  The if_created form takes
    nothing if the platform has never started, and converts to false when it holds nothing.
  - async_task_wake(): has the platform call async_service_event() until it returns false.
  - async_task_start(): readies the platform to do so; false if it cannot.
*/

// Provided by the core: handles the next queued event.  False once the queue is empty.
ASYNCTCP_ALWAYS_INLINE bool async_service_event();

#if defined(ESP8266)
#include "asynctcp/priv/platform/Scheduler.h"
#else
#include "asynctcp/priv/platform/FreeRTOS.h"
#endif
