// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/AsyncServer.h"
#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/util/ReadyFifo.h"

#include <memory>

class AsyncClientImpl;

extern "C" {
#include "lwip/tcp.h"
}

/*
  Server implementation class

  This has the same basic pattern as AsyncClient: the async task takes over the facade's
  reference if the application destroys it while the task still has the implementation
  listed, or is delivering a connection from it.

  Accepted connections wait in _accepts, and the server on the ready list, until the async
  task hands them to onClient.  end() closes any still waiting; one the task has already
  taken is delivered, as a client's callback is after close().
*/
class AsyncServerImpl {
public:
  AsyncServerImpl(ip_addr_t addr, uint16_t port)
    : _pcb(nullptr), _ready_next(this), _addr(addr), _port(port), _noDelay(false), _connect_cb(nullptr), _connect_cb_arg(nullptr) {}
  ~AsyncServerImpl() {
    // Every path that releases the implementation has already stopped it listening.
    ASYNCTCP_ASSERT(!_pcb);
    ASYNCTCP_ASSERT(!ready_fifo<AsyncServerImpl>::listed(this));
  }

  AsyncServerImpl(const AsyncServerImpl &) = delete;
  AsyncServerImpl &operator=(const AsyncServerImpl &) = delete;

  // Written only inside the LwIP context; null once we have stopped listening.
  tcp_pcb *_pcb;

  // Held under the queue mutex.  Each accepted client holds itself in _ready_self until delivered.
  ready_fifo<AsyncClientImpl> _accepts;
  // The facade owns us; this holds us instead once it is destroyed while the async task still
  // has us listed or in hand.
  std::shared_ptr<AsyncServerImpl> _ready_self;
  AsyncServerImpl *_ready_next;

  // Not synchronized: set up before begin() and read afterwards.
  ip_addr_t _addr;
  uint16_t _port;
  bool _noDelay;
  AcConnectHandler _connect_cb;
  void *_connect_cb_arg;

  ASYNCTCP_ALWAYS_INLINE void onClient(AcConnectHandler cb, void *arg);
  ASYNCTCP_ALWAYS_INLINE void begin();
  ASYNCTCP_ALWAYS_INLINE void end();
  ASYNCTCP_ALWAYS_INLINE void setNoDelay(bool nodelay);
  ASYNCTCP_ALWAYS_INLINE bool getNoDelay() const;
  ASYNCTCP_ALWAYS_INLINE uint8_t status() const;
  int8_t _accepted(AsyncClient *client);
};
