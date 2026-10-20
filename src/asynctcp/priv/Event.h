// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include <cstdint>

extern "C" {
#include "lwip/tcp.h"
}

typedef enum {
  LWIP_TCP_NONE,
  LWIP_TCP_SENT,
  LWIP_TCP_RECV,
  LWIP_TCP_FIN,
  LWIP_TCP_ERROR,
  LWIP_TCP_POLL,
  LWIP_TCP_CONNECTED
} lwip_tcp_event_t;

// One thing the async task takes from a client to deliver.  It lives on the task's stack.
struct lwip_tcp_event_packet_t {
  lwip_tcp_event_t event;
  tcp_pcb *pcb;
  union {
    struct {
      int8_t err;
    } error;
    struct {
      uint32_t len;
      uint32_t time;
    } sent;
    struct {
      pbuf *pb;
    } recv;
  };
};
