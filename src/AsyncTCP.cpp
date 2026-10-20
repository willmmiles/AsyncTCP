// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include "AsyncTCP.h"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <memory>
#include <new>
#include <type_traits>

extern "C" {
#include "lwip/dns.h"
#include "lwip/err.h"
#include "lwip/inet.h"
#include "lwip/opt.h"
#include "lwip/tcp.h"
#include "lwip/tcpip.h"
#include "lwip/priv/tcpip_priv.h"
}

#include "asynctcp/Config.h"
#include "asynctcp/priv/AsyncClientImpl.h"
#include "asynctcp/priv/AsyncServerImpl.h"
#include "asynctcp/priv/Event.h"
#include "asynctcp/priv/Logging.h"
#include "asynctcp/priv/LwipLock.h"
#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/Platform.h"
#include "asynctcp/priv/util/MakeSharedNothrow.h"
#include "asynctcp/priv/util/PbufRing.h"
#include "asynctcp/priv/util/ReadyFifo.h"

/*
  The queue guard and async task that asynctcp/priv/Platform.h chooses.

  A queue_guard/ header provides:

  - queue_guard: holds the queue lock for its lifetime.  The if_created form takes nothing if
    the lock was never created, and converts to false when it holds nothing.
  - queue_guard_init(): creates the lock; false if it cannot.

  An async_task/ header provides:

  - async_task_wake(): has the task call async_service_event() until it returns false.
  - async_task_start(): calls queue_guard_init() and readies the task; false if either cannot.
*/

// Defined below: delivers one thing a client is owed.  False once there is nothing to deliver.
ASYNCTCP_ALWAYS_INLINE bool async_service_event();

// Provided by the queue_guard/ header, for the async_task/ header.
inline bool queue_guard_init();

#include ASYNC_TCP_QUEUE_GUARD
#include ASYNC_TCP_ASYNC_TASK

/*
  TCP poll interval is specified in terms of the TCP coarse timer interval, which is called twice a second
  https://github.com/espressif/esp-lwip/blob/2acf959a2bb559313cd2bf9306c24612ba3d0e19/src/core/tcp.c#L1895
*/
#define CONFIG_ASYNC_TCP_POLL_TIMER 1

/*
 * TCP/IP Event Task
 * */

// Detail class for interacting with AsyncClient internals, but without exposing the API
class AsyncTCP_detail {
public:
  // Helper functions
  static bool __attribute__((visibility("internal"))) service();
  static bool __attribute__((visibility("internal"))) service_accept();

  // LwIP TCP event callbacks that (will) require privileged access
  static err_t __attribute__((visibility("internal"))) tcp_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *pb, err_t err);
  static err_t __attribute__((visibility("internal"))) tcp_sent(void *arg, struct tcp_pcb *pcb, uint16_t len);
  static void __attribute__((visibility("internal"))) tcp_error(void *arg, err_t err);
  static err_t __attribute__((visibility("internal"))) tcp_poll(void *arg, struct tcp_pcb *pcb);
  static err_t __attribute__((visibility("internal"))) tcp_accept(void *arg, tcp_pcb *pcb, err_t err);
  static void __attribute__((visibility("internal"))) tcp_dns_found(const char *name, const ip_addr_t *ipaddr, void *arg);
};

/*
  Ready list

  What LwIP reports for a client is recorded on the client itself, and the client goes on
  this list - once, however much it is owed.  The async task takes the client at the front
  and delivers one thing; if more is owed, the client goes to the back.  Recording an event
  never allocates, so nothing LwIP reports can be lost for want of memory.

  A client that has not yet been handed to the application (it has no facade) is not
  listed; what it is owed waits until it is.  Guarded by the queue mutex.
*/
enum : uint8_t {
  pending_connected = 1 << 0,
  pending_fin = 1 << 1,
  pending_poll = 1 << 2,
};

static ready_fifo<AsyncClientImpl> _ready_clients;
static ready_fifo<AsyncServerImpl> _ready_servers;  // servers with accepted connections waiting

// The task sleeps only once it has found both lists empty, so only then does it need waking.
static bool _ready_idle() {
  return !_ready_clients.head && !_ready_servers.head;
}

// The client whose callback the async task is running, if any.  Guarded by the queue mutex.
static AsyncClientImpl *_servicing = nullptr;
static AsyncServerImpl *_servicing_server = nullptr;  // likewise, the server whose onClient is running

static bool _is_owed(const AsyncClientImpl *client) {
  return client->_pending_err || client->_pending || client->_acked || !client->_rx.empty();
}

// List a client that is owed something, unless it already is, or has no facade yet.
static void _ready_client(AsyncClientImpl *client) {
  if (!ready_fifo<AsyncClientImpl>::listed(client) && client->_facade) {
    const bool idle = _ready_idle();
    _ready_clients.push_back(client);
    if (idle) {
      async_task_wake();
    }
  }
}

// Must hold the queue mutex.  Forget everything a client is owed, returning its data for
// the caller to free once the mutex is released.
static pbuf_ring _discard_locked(AsyncClientImpl *client) {
  client->_pending_err = 0;
  client->_pending = 0;
  client->_acked = 0;
  return client->_rx.take();
}

// Must hold the queue mutex.  End the connection with err, which replaces anything else
// still owed, including a connect not yet reported.
static pbuf_ring _fail_locked(AsyncClientImpl *client, int8_t err) {
  ASYNCTCP_ASSERT(err != ERR_OK);
  pbuf_ring rx = _discard_locked(client);
  client->_pending_err = err;
  _ready_client(client);
  return rx;
}

// Forget everything a client is owed.  Must be called in LwIP context, so nothing new can
// arrive behind it.  Returns whether an error was pending.
static bool _clear_pending(AsyncClientImpl *client) {
  pbuf_ring rx;
  bool had_error;
  {
    queue_guard guard(queue_guard::if_created);
    if (!guard) {
      // Never started, so nothing can have been recorded.
      return false;
    }
    had_error = client->_pending_err != 0;
    rx = _discard_locked(client);
  }
  rx.free();
  return had_error;
}

// Release an implementation whose facade was destroyed while the async task had it.  Out
// of line: it is rare.
template<typename T> static void __attribute__((noinline)) _release(T *impl) {
  impl->_ready_self.reset();
}

// Must hold the queue mutex.  Finished with impl: return it if its facade went meanwhile, as
// it is then ours to release.
template<typename T> static ASYNCTCP_ALWAYS_INLINE T *_finish(T *&servicing) {
  T *impl = servicing;
  servicing = nullptr;
  return (impl && impl->_ready_self && !ready_fifo<T>::listed(impl)) ? impl : nullptr;
}

// Deliver one accepted connection.  Out of line: accepts are rare.
bool __attribute__((noinline)) AsyncTCP_detail::service_accept() {
  AsyncServerImpl *server;
  AsyncServerImpl *orphan;
  std::shared_ptr<AsyncClientImpl> client;  // released after the mutex
  int8_t err = 0;
  {
    queue_guard guard;
    orphan = _finish(_servicing_server);
    server = _ready_servers.pop_front();
    ASYNCTCP_ASSERT(server);  // only this task takes servers off the list
    _servicing_server = server;
    if (AsyncClientImpl *accepted = server->_accepts.pop_front()) {
      client = std::move(accepted->_ready_self);
      err = accepted->_pending_err;
    }
    if (server->_accepts.head) {
      _ready_servers.push_back(server);
    }
  }
  if (orphan) {
    _release(orphan);
  }
  // One that failed before it could be delivered is dropped as though it never arrived.
  if (client && !err) {
    AsyncClient *c = new (std::nothrow) AsyncClient(client);
    if (c) {
      server->_accepted(c);
    } else {
      client->close();  // Failed to create a client facade
    }
  }
  return true;
}

/*
  Must hold the queue mutex.  Take the one thing next owed to a client: connected, ack, data,
  FIN, then poll.  A pending error is taken alone, as it discarded the rest when it arrived.
*/
static ASYNCTCP_ALWAYS_INLINE lwip_tcp_event_packet_t _take_event(AsyncClientImpl *client) {
  lwip_tcp_event_packet_t e;
  e.pcb = client->_pcb;
  if (client->_pending_err) {
    e.event = LWIP_TCP_ERROR;
    e.error.err = client->_pending_err;
    client->_pending_err = 0;
  } else if (client->_pending & pending_connected) {
    e.event = LWIP_TCP_CONNECTED;
    client->_pending &= ~pending_connected;
  } else if (client->_acked) {
    e.event = LWIP_TCP_SENT;
    e.sent.len = client->_acked;
    e.sent.time = client->_acked_time;
    client->_acked = 0;
  } else if (!client->_rx.empty()) {
    e.event = LWIP_TCP_RECV;
    e.recv.pb = client->_rx.pop();
  } else if (client->_pending & pending_fin) {
    e.event = LWIP_TCP_FIN;
    client->_pending &= ~pending_fin;
  } else if (client->_pending & pending_poll) {
    e.event = LWIP_TCP_POLL;
    client->_pending &= ~pending_poll;
  } else {
    e.event = LWIP_TCP_NONE;  // closed since it was listed
  }
  return e;
}

static ASYNCTCP_ALWAYS_INLINE void handle_async_event(AsyncClientImpl *client, lwip_tcp_event_packet_t &e) {
  if (!client->_facade) {
    // Detached since it was taken: closing discarded the rest, but not what we took.  The
    // check is unlocked, so a facade destroyed on another task can still slip past it into
    // a callback, as the facade pointer handed to callbacks always could.
    if (e.event == LWIP_TCP_RECV) {
      pbuf_free(e.recv.pb);
    }
    return;
  }
  switch (e.event) {
    case LWIP_TCP_ERROR:     client->_error(e.error.err); break;
    case LWIP_TCP_CONNECTED: client->_connected(e.pcb, ERR_OK); break;
    case LWIP_TCP_SENT:      client->_sent(e.pcb, e.sent.len, e.sent.time); break;
    case LWIP_TCP_RECV:      client->_recv(e.pcb, e.recv.pb, ERR_OK); break;
    case LWIP_TCP_FIN:       client->_fin(e.pcb, ERR_OK); break;
    case LWIP_TCP_POLL:      client->_poll(e.pcb); break;
    case LWIP_TCP_NONE:      break;
  }
}

/*
  Deliver one thing.  Accepted connections come first, so the application learns of a
  connection promptly; what it is owed waits regardless, as it is not listed until it has a
  facade.  Otherwise, deliver one thing owed to the client at the front of the ready list.
  Returns false if there was nothing to do.
*/
bool AsyncTCP_detail::service() {
  AsyncClientImpl *client = nullptr;
  AsyncClientImpl *orphan;
  AsyncServerImpl *orphan_server = nullptr;
  bool accept;
  lwip_tcp_event_packet_t e;
  {
    queue_guard guard;
    orphan = _finish(_servicing);
    accept = _ready_servers.head;
    if (!accept && _servicing_server) {
      orphan_server = _finish(_servicing_server);
    }
    if (!accept && (client = _ready_clients.pop_front())) {
      _servicing = client;
      e = _take_event(client);
      if (_is_owed(client)) {
        _ready_clients.push_back(client);
      }
    }
  }
  if (orphan) {
    _release(orphan);
  }
  if (orphan_server) {
    _release(orphan_server);
  }
  if (accept) {
    return service_accept();
  }
  if (!client) {
    return false;
  }
  handle_async_event(client, e);
  return true;
}

ASYNCTCP_ALWAYS_INLINE bool async_service_event() {
  return AsyncTCP_detail::service();
}

#if CONFIG_ASYNC_TCP_MANUAL_SERVICE
void AsyncTCP_service() {
  // Peeks without the lock, so an idle call costs next to nothing.  Nothing is listed until
  // async_task_start() has created the lock, and a client missed here waits for the next call.
  if (_ready_idle()) {
    return;
  }
  for (unsigned n = CONFIG_ASYNC_TCP_SERVICE_BATCH; n && async_service_event(); --n) {}
}
#endif

/*
 * LwIP Callbacks
 * */

// Defined below; tcp_dns_found() dials through it directly, being in LwIP context already.
static err_t _tcp_connect_in_context(AsyncClientImpl *client, const ip_addr_t *addr, uint16_t port);

// Attach an AsyncClient to a TCP PCB by setting the appropriate LwIP callbacks and argument.
static void _bind_tcp_callbacks(tcp_pcb *pcb, AsyncClientImpl *client) {
  tcp_arg(pcb, client);
  tcp_recv(pcb, &AsyncTCP_detail::tcp_recv);
  tcp_sent(pcb, &AsyncTCP_detail::tcp_sent);
  tcp_err(pcb, &AsyncTCP_detail::tcp_error);
  tcp_poll(pcb, &AsyncTCP_detail::tcp_poll, CONFIG_ASYNC_TCP_POLL_TIMER);
}

static void _reset_tcp_callbacks(tcp_pcb *pcb, AsyncClientImpl *client) {
  tcp_arg(pcb, NULL);
  tcp_sent(pcb, NULL);
  tcp_recv(pcb, NULL);
  tcp_err(pcb, NULL);
  tcp_poll(pcb, NULL, 0);
#if CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS
  // Every path that lets go of a pcb passes here; give back its server's slot, if it has one.
  // LwIP gives it back itself on an abort, but not on a close until the connection is gone.
  tcp_backlog_accepted(pcb);
#endif
  if (client) {
    _clear_pending(client);
  }
}

//  Stand down any outstanding name lookup.  Run in LwIP context to ensure atomicity with the tcp_dns_found() callback.
static void _abandon_resolve(AsyncClientImpl *client) {
  if (client && client->_dns_token) {
    client->_dns_token->client = nullptr;
    client->_dns_token = nullptr;
  }
}

// Callback when a connection is established.  pcb is already bound to the client.
static err_t _tcp_connected(void *arg, tcp_pcb *pcb, err_t err) {
  // ets_printf("+C: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  client->_rx_last_packet = millis();
  queue_guard guard;
  client->_pending |= pending_connected;
  _ready_client(client);
  return ERR_OK;
}

err_t AsyncTCP_detail::tcp_poll(void *arg, struct tcp_pcb *pcb) {
  if (pcb->state < ESTABLISHED) {
    // Still connecting; LwIP handles the SYN timeout itself
    return ERR_OK;
  }

  // ets_printf("+P: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  queue_guard guard;
  client->_pending |= pending_poll;
  _ready_client(client);
  return ERR_OK;
}

err_t AsyncTCP_detail::tcp_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *pb, err_t err) {
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  client->_rx_last_packet = millis();
  pbuf *end = pb ? pbuf_ring::end_of(pb) : nullptr;
  queue_guard guard;
  if (pb) {
    // ets_printf("+R: 0x%08x\n", pcb);
    client->_rx.push(pb, end);
  } else {
    // ets_printf("+F: 0x%08x\n", pcb);
    client->_pending |= pending_fin;
  }
  _ready_client(client);
  return ERR_OK;
}

err_t AsyncTCP_detail::tcp_sent(void *arg, struct tcp_pcb *pcb, uint16_t len) {
  // ets_printf("+S: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  uint32_t now = millis();
  // Update timeout tracking
  if (client->_ack_since) {
    // Re-arm the timer if we've still got outstanding data; otherwise cancel it
    client->_ack_since = (tcp_sndqueuelen(pcb) ? (now - (now == 0)) : 0);
  }
  client->_rx_last_packet = now;

  queue_guard guard;
  // Acks not yet delivered are merged; the time is the latest one's.
  client->_acked += len;
  client->_acked_time = now - client->_tx_last_packet;
  _ready_client(client);
  return ERR_OK;
}

void AsyncTCP_detail::tcp_error(void *arg, err_t err) {
  // ets_printf("+E: 0x%08x\n", arg);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  if ((client == nullptr) || (client->_pcb == nullptr)) {
    // Not the client that owns this pcb: there is nothing to report, and LwIP's
    // reference was already released when we forgot the pcb.
    async_tcp_log_e("error callback for a client with no pcb");
    return;
  }

  // LwIP has already freed the pcb; do not attempt to clear the callbacks.  Clear the
  // saved value in the client object to avoid future use.
  client->_pcb = nullptr;

  pbuf_ring rx;
  {
    queue_guard guard;
    rx = _fail_locked(client, err);
  }
  rx.free();
}

void AsyncTCP_detail::tcp_dns_found(const char *name, const ip_addr_t *ipaddr, void *arg) {
  // ets_printf("+DNS: name=%s ipaddr=0x%08x arg=%x\n", name, ipaddr, arg);
  // 'name' points into LwIP's DNS table, which the next lookup recycles; don't keep it.
  (void)name;
  // Adopt ownership of the lookup from the argument passed by LwIP.
  std::unique_ptr<dns_lookup> lookup(reinterpret_cast<dns_lookup *>(arg));
  AsyncClientImpl *client = lookup->client;
  if (!client) {
    return;  // close(), abort() or a newer lookup superseded this query
  }
  const uint16_t port = client->_connect_port;
  client->_dns_token = nullptr;  // lookup complete

  // Check that client isn't already open?
  if (client->_pcb) {
    return;  // connected by some other route while we were resolving
  }

  // Treat any-address or blocklist responses as failed lookups.
  const bool resolved = (ipaddr != nullptr) && !ip_addr_isany_val(*ipaddr);

  // Start the connection right away; we're already in LwIP context
  if (resolved && _tcp_connect_in_context(client, ipaddr, port) == ERR_OK) {
    return;
  }

  // The original DNS-based connect() reported "success" to the caller, so we must notify
  // them of the failure.
  pbuf_ring rx;
  {
    queue_guard guard;
    rx = _fail_locked(client, resolved ? ERR_CONN : -55);
  }
  rx.free();
}

/*
 * TCP/IP API Calls
 * */

static err_t _tcp_recved(AsyncClientImpl *client, size_t len) {
  if (!client->_pcb) {
    return ERR_CONN;
  }
  return with_tcp_core_lock([&]() -> err_t {
    if (!client->_pcb) {
      return ERR_CONN;
    }
    tcp_recved(client->_pcb, len);
    return ERR_OK;
  });
}

static err_t _tcp_connect_in_context(AsyncClientImpl *client, const ip_addr_t *addr, uint16_t port) {
#if LWIP_IPV4 && LWIP_IPV6
  tcp_pcb *pcb = tcp_new_ip_type(addr->type);
#else
  tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
#endif
  if (!pcb) {
    async_tcp_log_e("pcb == NULL");
    return ERR_MEM;
  }

  // Take ownership of the pcb
  client->_adopt(pcb);

  err_t err = tcp_connect(pcb, addr, port, &_tcp_connected);
  if (err != ERR_OK) {
    // Failure - clean up
    _reset_tcp_callbacks(pcb, nullptr);
    // Work around LwIP bug
    // tcp_connect() may have taken a local port without adding the pcb to
    // tcp_bound_pcbs.  Clear it, or tcp_close() will try to remove the pcb from a list
    // it was never on.
    pcb->local_port = 0;
    if (tcp_close(pcb) != ERR_OK) {
      tcp_abort(pcb);
    }
    client->_pcb = nullptr;
    // Note that _adopt() armed _dispose_owed; the caller will need to clear it if it is no longer needed.
  }

  return err;
}

/*
  Async TCP Client
 */

AsyncClientImpl::AsyncClientImpl(AsyncClient *facade)
  : _pcb(nullptr), _connect_port(0), _dns_token(nullptr), _dispose_owed(false), _pending_err(0), _pending(0), _acked(0), _acked_time(0), _ready_next(this),
    _facade(facade), _connect_cb(0), _connect_cb_arg(0), _discard_cb(0), _discard_cb_arg(0), _sent_cb(0), _sent_cb_arg(0), _error_cb(0), _error_cb_arg(0),
    _recv_cb(0), _recv_cb_arg(0), _pb_cb(0), _pb_cb_arg(0), _timeout_cb(0), _timeout_cb_arg(0), _poll_cb(0), _poll_cb_arg(0), _ack_pcb(true),
    _tx_last_packet(0), _rx_ack_len(0), _rx_last_packet(0), _rx_timeout(0), _ack_since(0), _ack_timeout(CONFIG_ASYNC_TCP_MAX_ACK_TIME),
    _in_callback_ack_len(0) {}

AsyncClientImpl::~AsyncClientImpl() {
  // Every path that drops the last reference must ensure the binding was cleared first.
  ASYNCTCP_ASSERT(!_pcb);
  ASYNCTCP_ASSERT(!ready_fifo<AsyncClientImpl>::listed(this));
}

AsyncClient::AsyncClient(tcp_pcb *pcb) : _impl(make_shared_nothrow<AsyncClientImpl>(this)) {
  if (pcb) {
    // The pcb's callbacks list the client, so the task must be there to service it.
    if (!_impl) {
      async_tcp_log_e("failed to allocate client");
    } else if (!async_task_start()) {
      async_tcp_log_e("failed to start task");
    } else {
      _impl->_adopt(pcb);
      return;
    }
    // The pcb is ours, and nothing could deliver its events.  Close rather than abort:
    // in an accept callback, only the callback's return value can report ERR_ABRT.
    if (tcp_close(pcb) != ERR_OK) {
      async_tcp_log_e("failed to close pcb");
    }
  }
}

AsyncClient::AsyncClient(std::shared_ptr<AsyncClientImpl> impl) : _impl(std::move(impl)) {
  // Under the queue mutex, so LwIP either holds what it reports until now, or lists it.
  queue_guard guard;
  _impl->_facade = this;
  if (_is_owed(_impl.get())) {
    _ready_client(_impl.get());
  }
}

AsyncClient::~AsyncClient() {
  // Given up first, so the onDisconnect the close below runs cannot connect again: nothing
  // could report that connection.
  std::shared_ptr<AsyncClientImpl> impl = std::move(_impl);
  if (!impl) {
    return;
  }
  // Unconditional, because whether there is anything to close is not knowable from here -
  // _pcb and the lookup token are both written by the LwIP thread, and a name lookup can
  // still turn into a bound pcb after we have looked.
  impl->close();
  // Detach: the async task may still reach the implementation, but must not run user code
  // against a facade that no longer exists.  If it has the implementation listed or in hand,
  // it takes over our reference and releases it once done.
  queue_guard guard(queue_guard::if_created);
  impl->_facade = nullptr;
  if (ready_fifo<AsyncClientImpl>::listed(impl.get()) || _servicing == impl.get()) {
    impl->_ready_self = std::move(impl);
  }
}

/*
 * Operators
 * */

bool AsyncClient::operator==(const AsyncClient &other) const {
  return _impl->_pcb == other._impl->_pcb;
}

/*
 * Callback Setters
 * */

/*
 * Main Public Methods
 * */

bool AsyncClientImpl::connect(ip_addr_t addr, uint16_t port) {
  if (_pcb) {
    async_tcp_log_d("already connected, state %d", _pcb->state);
    return false;
  }
  if (_dns_token) {
    async_tcp_log_d("name resolution in progress");
    return false;
  }
  if (_dispose_owed) {
    // A previous failed connection has not reported yet - the error is
    // still pending (otherwise we'd have _pcb).  Treat this as "not ready
    // for a new connection".
    async_tcp_log_d("previous connection not yet reported");
    return false;
  }
  if (!async_task_start()) {
    async_tcp_log_e("failed to start task");
    return false;
  }

  // One pass through the LwIP context for the whole sequence; see
  // _tcp_connect_in_context().  On failure it has already disposed of the pcb and cleared
  // _pcb, and no callbacks were raised.
  const err_t err = with_tcp_core_lock([&]() -> err_t {
    const err_t err = _tcp_connect_in_context(this, &addr, port);
    if (err != ERR_OK) {
      _dispose_owed = false;  // nothing was promised; released while we still hold the lock
    }
    return err;
  });
  if (err == ERR_OK) {
    return true;
  }
  async_tcp_log_d("connect failed");
  return false;
}
#ifdef ARDUINO
bool AsyncClientImpl::connect(const IPAddress &ip, uint16_t port) {
  return connect(to_ip_addr(ip), port);
}
#endif

#if ASYNC_TCP_HAS_IPV6ADDRESS
bool AsyncClientImpl::connect(const IPv6Address &ip, uint16_t port) {
  return connect(to_ip_addr(ip), port);
}
#endif

bool AsyncClientImpl::connect(const char *host, uint16_t port) {
  ip_addr_t addr;

  if (_pcb) {
    async_tcp_log_d("already connected, state %d", _pcb->state);
    return false;
  }
  // For compatibility, calling `connect()` with a lookup outstanding supersedes
  // the previous lookup.
  if (_dispose_owed && !_dns_token) {
    // The previous connection has errored out but its error hasn't been delivered.
    // We can't cancel it -- it may already be pending on the async task.
    // So we treat this as "not ready for a new connection".
    async_tcp_log_d("previous connection not yet reported");
    return false;
  }

  if (!async_task_start()) {
    async_tcp_log_e("failed to start task");
    return false;
  }

  // A lookup already in flight is superseded rather than refused.  Ignoring the new
  // call would silently dial the *previous* host and port and report success for it;
  // refusing would be the better API, but previous versions would (brokenly) accept
  // this (and then leak).  The classic case is a client retrying a "wedged" lookup --
  // it's not really wedged, LwIP guarantees a return, but the timeouts might be longer
  // than a client might expect.
  // To avoid this leak, we allocate a unique "lookup context" for each request, and
  // disown it if the request is superseded.  Ownership of the context lives in the
  // LwIP DNS callback once triggered.
  std::unique_ptr<dns_lookup> callback_state(new (std::nothrow) dns_lookup{this});
  if (!callback_state) {
    async_tcp_log_e("Failed to allocate the lookup context");
    return false;
  }

  // Start the lookup and publish its token as one transaction.  LwIP answers on its own
  // thread, so a token published after dns_gethostbyname() returns could point at a lookup
  // the answer has already freed.
  dns_lookup *token = callback_state.get();
  const err_t err = with_tcp_core_lock([&]() -> err_t {
    // Supersedes any lookup already outstanding; that one will find itself disowned.
    if (_dns_token) {
      _dns_token->client = nullptr;
      // The displaced lookup will never report, so its obligation dies with it rather than
      // passing to this attempt - which may answer from cache and never arm one of its own,
      // and would then refuse itself on a notice nobody can ever deliver.
      _dispose_owed = false;
    }
    _connect_port = port;
    _dns_token = token;

    const err_t err = dns_gethostbyname(host, &addr, (dns_found_callback)&AsyncTCP_detail::tcp_dns_found, token);
    if (err == ERR_INPROGRESS) {
      // Reporting success promises onConnect or onError, and a dispose with it, even though no
      // pcb exists yet (and may never).  Armed here rather than on return: the answer can land
      // the instant this transaction ends, and an error reported before the caller had armed it
      // would consume a notification that was not yet owed - and then rearm it forever.
      _dispose_owed = true;
    } else {
      _dns_token = nullptr;  // no callback is coming
    }
    return err;
  });

  if (err == ERR_INPROGRESS) {
    // DNS lookup in progress; _dispose_owed was armed inside the transaction
    callback_state.release();  // now tcp_dns_found's to destroy
    return true;
  }

  if (err == ERR_OK) {
    // Answered from the cache, or the name was a literal address
    // Validate the resolved address (same rules as tcp_dns_found)
    if (ip_addr_isany_val(addr)) {
      async_tcp_log_d("lookup returned the any-address");
      return false;
    }
    // We can delegate to the direct connection function here.
    return connect(addr, port);
  }
  async_tcp_log_d("error: %d", err);
  return false;
}

void AsyncClientImpl::close() {
  if (!_dispose_owed) {
    return;  // no pcb, lookup or error to clear: skip LwIP, which may not be started yet
  }
  // Ack anything withheld by ackLater(), plus the packet onData is holding right now if
  // we are being called from inside it.  Without this the peer gets an RST rather than a
  // FIN for data the application did in fact process.
  const size_t pending = _rx_ack_len + _in_callback_ack_len;
  _rx_ack_len = 0;
  _in_callback_ack_len = 0;
  bool owed;
  // Unconditional: an outstanding lookup is also held by LwIP, and a pending error must be
  // discarded.  The notification is claimed here too, as _error() does, so an error the
  // async task has already taken cannot report this connection again.
  with_tcp_core_lock([&]() -> err_t {
    _abandon_resolve(this);
    if (_pcb) {
      // Ack in this same pass.  Were the LwIP thread to run in between, the peer would get an
      // RST rather than a FIN for data that was in fact processed.
      if (pending) {
        tcp_recved(_pcb, pending);
      }
      _reset_tcp_callbacks(_pcb, this);
      if (tcp_close(_pcb) != ERR_OK) {
        tcp_abort(_pcb);  // we do not permit failure here
      }
      _pcb = nullptr;  // now the property of LwIP
    } else {
      _clear_pending(this);
    }
    owed = _dispose_owed;
    _dispose_owed = false;
    return ERR_OK;
  });
  if (owed && _facade && _discard_cb) {
    auto self = shared_from_this();  // ensure our object stays in scope during the callback
    async_tcp_log_elapsed("onDisconnect", _discard_cb(_discard_cb_arg, _facade));
  }
}

int8_t AsyncClientImpl::abort() {
  if (!_dispose_owed) {
    return ERR_CONN;  // as in close()
  }
  bool owed;
  // ERR_ABRT: the pcb was aborted.  ERR_OK: a pending error was discarded.
  // ERR_CONN: nothing to abort.
  const int8_t err = with_tcp_core_lock([&]() -> err_t {
    _abandon_resolve(this);
    owed = _dispose_owed;
    _dispose_owed = false;
    if (_pcb) {
      _reset_tcp_callbacks(_pcb, this);
      tcp_abort(_pcb);
      _pcb = nullptr;  // now the property of LwIP
      return ERR_ABRT;
    }
    return _clear_pending(this) ? ERR_OK : ERR_CONN;
  });
  // LwIP invokes the error callback when abort is issued; preserve this semantic.  Any error
  // already pending was discarded, so the report is always ERR_ABRT.
  if (owed) {
    _report_error(ERR_ABRT);
  }
  return err;
}

size_t AsyncClientImpl::space() const {
  auto st = state();
  if (st == ESTABLISHED || st == CLOSE_WAIT) {
    return tcp_sndbuf(_pcb);
  }
  return 0;
}

// Callers must hold the TCP core lock
size_t AsyncClientImpl::_add_locked(const char *data, size_t size, uint8_t apiflags) {
  size = std::min(size, space());
  if (size == 0 || tcp_write(_pcb, data, size, apiflags) != ERR_OK) {
    return 0;
  }
  return size;
}

err_t AsyncClientImpl::_send_locked() {
  uint32_t now = millis();
  _tx_last_packet = now;  // Save timestamp for `sent` callback
  // Re-arm the timer only if it's not already active and there's something to send
  if (!_ack_since && tcp_sndqueuelen(_pcb)) {
    _ack_since = now - (now == 0);  // ensure is nonzero
  }
  return tcp_output(_pcb);
}

size_t AsyncClientImpl::add(const char *data, size_t size, uint8_t apiflags) {
  if (size == 0 || data == NULL) {
    return 0;
  }
  with_tcp_core_lock([&]() -> err_t {
    if (!_pcb) {
      size = 0;
      return ERR_CONN;
    };
    size = _add_locked(data, size, apiflags);
    return ERR_OK;
  });
  return size;
}

bool AsyncClientImpl::send() {
  auto err = with_tcp_core_lock([&]() -> err_t {
    if (!_pcb) {
      return ERR_CONN;
    };
    return _send_locked();
  });
  return (err == ERR_OK);
}

size_t AsyncClientImpl::write(const char *data, size_t size, uint8_t apiflags) {
  if (size == 0 || data == NULL) {
    return 0;
  }
  size_t added = 0;
  with_tcp_core_lock([&]() -> err_t {
    if (_pcb) {
      added = _add_locked(data, size, apiflags);
      if (added) {
        _send_locked();  // on failure lwIP keeps the data queued and retries
      }
    }
    return ERR_OK;
  });
  return added;
}

size_t AsyncClientImpl::ack(size_t len) {
  if (len > _rx_ack_len) {
    len = _rx_ack_len;
  }
  if (len) {
    _tcp_recved(this, len);
  }
  _rx_ack_len -= len;
  return len;
}

void AsyncClientImpl::ackPacket(struct pbuf *pb) {
  if (!pb) {
    return;
  }
  _tcp_recved(this, pb->len);
  pbuf_free(pb);
}

void AsyncClientImpl::ackLater() {
  _ack_pcb = false;
}

/*
 * Main Private Methods
 * */

/*
 * Private Callbacks
 * */

// Adopt a pcb and reset all per-connection state.  Callers must already be
// serialized against the LwIP core - called from inside a transaction, or from a callback.
void AsyncClientImpl::_adopt(tcp_pcb *pcb) {
  _dispose_owed = true;  // a bound pcb owes the application a terminal notification
  _pcb = pcb;
  _rx_ack_len = 0;
  _tx_last_packet = 0;
  _ack_since = 0;
  _rx_last_packet = millis();
  _bind_tcp_callbacks(pcb, this);
}

int8_t AsyncClientImpl::_connected(tcp_pcb *pcb, int8_t err) {
  if (pcb != _pcb) {
    // Stale event for a pcb we no longer own
    async_tcp_log_d("%p != %p", (const void *)pcb, (const void *)_pcb);
    return ERR_OK;
  }
  if (_connect_cb) {
    async_tcp_log_elapsed("onConnect", _connect_cb(_connect_cb_arg, _facade));
  }
  return ERR_OK;
}

void AsyncClientImpl::_error(int8_t err) {
  // Claim the notification before running anything: onError may destroy the AsyncClient,
  // and ~AsyncClient() closes, which would otherwise report this same connection again.
  // Under the lock, as close() and abort() claim it; if they won, they have reported it.
  // A pcb or a lookup means the client has started a new attempt, which connect() allows only
  // once this connection has been reported: the error is stale, and what is owed is the new
  // attempt's.
  bool owed;
  with_tcp_core_lock([&]() -> err_t {
    owed = _dispose_owed && !_pcb && !_dns_token;
    if (owed) {
      _dispose_owed = false;
    }
    return ERR_OK;
  });
  if (owed) {
    _report_error(err);
  }
}

// The notification must already be claimed.
void AsyncClientImpl::_report_error(int8_t err) {
  // Hold a reference to self to ensure this remains valid throughout the user callbacks.
  auto self = shared_from_this();
  if (_error_cb) {
    async_tcp_log_elapsed("onError", _error_cb(_error_cb_arg, _facade, err));
  }
  // Things could have been changed under that callback:
  // - User might have deleted the AsyncClient (_facade is now nullptr)
  // - User might have reconnected the object (re-armed _dispose_owed)
  // In either case, we skip the dispose.
  if (_facade && !_dispose_owed && _discard_cb) {
    async_tcp_log_elapsed("onDisconnect", _discard_cb(_discard_cb_arg, _facade));
  }
}

int8_t AsyncClientImpl::_fin(tcp_pcb *pcb, int8_t err) {
  if (_pcb != pcb) {
    return ERR_CONN;
  }
  close();
  return ERR_OK;
}

int8_t AsyncClientImpl::_sent(tcp_pcb *pcb, uint32_t len, uint32_t time) {
  if (_pcb != pcb) {
    return ERR_CONN;
  }
  if (_sent_cb) {
    async_tcp_log_elapsed("onAck", _sent_cb(_sent_cb_arg, _facade, len, time));
  }
  return ERR_OK;
}

int8_t AsyncClientImpl::_recv(tcp_pcb *pcb, pbuf *pb, int8_t err) {
  while (pb != NULL) {
    // Ensure the object is still valid and the pcb we're processing for is still the one held.
    // The callback (or other user code) could close the connection, destroy the client, or
    // replace the connection outright while we're in the loop.
    if (_pcb != pcb || !_facade) {
      break;
    }

    // we should not ack before we assimilate the data
    _ack_pcb = true;
    // Inline pbuf pop, similar to pbuf_dechain
    pbuf *b = pb;
    pb = b->next;
    b->next = NULL;
    b->tot_len = b->len;
    if (_pb_cb) {
      // The callback owns b now, and must ackPacket() or free it
      async_tcp_log_elapsed("onPacket", _pb_cb(_pb_cb_arg, _facade, b));
    } else {
      // Visible to close(), so closing from inside onData still acks this packet
      _in_callback_ack_len = b->len;
      if (_recv_cb) {
        async_tcp_log_elapsed("onData", _recv_cb(_recv_cb_arg, _facade, b->payload, b->len));
      }
      pbuf_free(b);
      if (_pcb != pcb) {
        // Bizarre as it might sound, it's actually possible for the user callback to reconnect.
        _in_callback_ack_len = 0;
        break;
      }
      if (_in_callback_ack_len) {
        if (!_ack_pcb) {
          _rx_ack_len += _in_callback_ack_len;
        } else {
          _tcp_recved(this, _in_callback_ack_len);
        }
        _in_callback_ack_len = 0;
      }
    }
  }
  if (pb) {
    pbuf_free(pb);  // release whatever we did not get to
  }
  return ERR_OK;
}

int8_t AsyncClientImpl::_poll(tcp_pcb *pcb) {
  if (!_pcb) {
    // async_tcp_log_d("pcb is NULL");
    return ERR_OK;
  }

  if (pcb != _pcb) {
    async_tcp_log_d("0x%08" PRIx32 " != 0x%08" PRIx32, (uint32_t)(uintptr_t)pcb, (uint32_t)(uintptr_t)_pcb);
    return ERR_OK;
  }

  uint32_t now = millis();

  // RX Timeout
  if (_rx_timeout && (now - _rx_last_packet) >= (_rx_timeout * 1000)) {
    async_tcp_log_d("rx timeout %d", state());
    close();
    return ERR_OK;  // connection is now closed; don't call poll callback
  }

  // ACK Timeout
  if (_ack_timeout) {
    uint32_t since = _ack_since;  // Not quite interlocked with LwIP - safe enough
    // If timeout is armed and timeout has expired
    if (since && (now - since) >= _ack_timeout) {
      async_tcp_log_d("ack timeout %d", state());
      if (_timeout_cb) {
        async_tcp_log_elapsed("onTimeout", _timeout_cb(_timeout_cb_arg, _facade, (now - since)));
        return ERR_OK;  // do not call poll callback
      }
      // Otherwise fall through to poll
    }
  }

  // Everything is fine
  if (_poll_cb) {
    async_tcp_log_elapsed("onPoll", _poll_cb(_poll_cb_arg, _facade));
  }
  return ERR_OK;
}

/*
 * Public Helper Methods
 * */

bool AsyncClientImpl::free() {
  return this->freeable();  // these are synonymous
}

void AsyncClientImpl::setRxTimeout(uint32_t timeout) {
  _rx_timeout = timeout;
}

uint32_t AsyncClientImpl::getRxTimeout() const {
  return _rx_timeout;
}

uint32_t AsyncClientImpl::getAckTimeout() const {
  return _ack_timeout;
}

void AsyncClientImpl::setAckTimeout(uint32_t timeout) {
  _ack_timeout = timeout;
}

void AsyncClientImpl::setNoDelay(bool nodelay) const {
  if (!_pcb) {
    return;  // without a pcb, skip the lock: LwIP may not be started yet
  }
  with_tcp_core_lock([&]() {
    if (!_pcb) {
      return ERR_CONN;
    }
    if (nodelay) {
      tcp_nagle_disable(_pcb);
    } else {
      tcp_nagle_enable(_pcb);
    }
    return ERR_OK;
  });
}

bool AsyncClientImpl::getNoDelay() {
  if (!_pcb) {
    return false;
  }
  return tcp_nagle_disabled(_pcb);
}

void AsyncClientImpl::setKeepAlive(uint32_t ms, uint8_t cnt) {
  if (!_pcb) {
    return;  // without a pcb, skip the lock: LwIP may not be started yet
  }
  with_tcp_core_lock([&]() {
    if (!_pcb) {
      return ERR_CONN;
    }
    if (ms != 0) {
      _pcb->so_options |= SOF_KEEPALIVE;  // Turn on TCP Keepalive for the given pcb
      // Set the time between keepalive messages in milli-seconds
      _pcb->keep_idle = ms;
      _pcb->keep_intvl = ms;
      _pcb->keep_cnt = cnt;  // The number of unanswered probes required to force closure of the socket
    } else {
      _pcb->so_options &= ~SOF_KEEPALIVE;  // Turn off TCP Keepalive for the given pcb
    }
    return ERR_OK;
  });
}

uint16_t AsyncClientImpl::getMss() const {
  if (!_pcb) {
    return 0;
  }
  return tcp_mss(_pcb);
}

uint32_t AsyncClientImpl::getRemoteAddress() const {
  return getRemoteAddress4().addr;
}

#if LWIP_IPV6
ip6_addr_t AsyncClientImpl::getRemoteAddress6() const {
  if (_pcb && _pcb->remote_ip.type == IPADDR_TYPE_V6) {
    return _pcb->remote_ip.u_addr.ip6;
  } else {
    ip6_addr_t nulladdr;
    ip6_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

ip6_addr_t AsyncClientImpl::getLocalAddress6() const {
  if (_pcb && _pcb->local_ip.type == IPADDR_TYPE_V6) {
    return _pcb->local_ip.u_addr.ip6;
  } else {
    ip6_addr_t nulladdr;
    ip6_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}
#ifdef ARDUINO
#if ASYNC_TCP_HAS_IPV6ADDRESS
IPv6Address AsyncClientImpl::remoteIP6() const {
  return IPv6Address(getRemoteAddress6().addr);
}

IPv6Address AsyncClientImpl::localIP6() const {
  return IPv6Address(getLocalAddress6().addr);
}
#else
IPAddress AsyncClientImpl::remoteIP6() const {
  return to_IPAddress(_pcb ? _pcb->remote_ip : *IP6_ADDR_ANY);
}

IPAddress AsyncClientImpl::localIP6() const {
  return to_IPAddress(_pcb ? _pcb->local_ip : *IP6_ADDR_ANY);
}
#endif
#endif
#endif

uint16_t AsyncClientImpl::getRemotePort() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->remote_port;
}

uint32_t AsyncClientImpl::getLocalAddress() const {
  return getLocalAddress4().addr;
}

uint16_t AsyncClientImpl::getLocalPort() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->local_port;
}

ip4_addr_t AsyncClientImpl::getRemoteAddress4() const {
#if LWIP_IPV4 && LWIP_IPV6
  if (_pcb && _pcb->remote_ip.type == IPADDR_TYPE_V4) {
    return _pcb->remote_ip.u_addr.ip4;
  }
#else
  if (_pcb) {
    return _pcb->remote_ip;
  }
#endif
  else {
    ip4_addr_t nulladdr;
    ip4_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

ip4_addr_t AsyncClientImpl::getLocalAddress4() const {
#if LWIP_IPV4 && LWIP_IPV6
  if (_pcb && _pcb->local_ip.type == IPADDR_TYPE_V4) {
    return _pcb->local_ip.u_addr.ip4;
  }
#else
  if (_pcb) {
    return _pcb->local_ip;
  }
#endif
  else {
    ip4_addr_t nulladdr;
    ip4_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

#ifdef ARDUINO
IPAddress AsyncClientImpl::remoteIP() const {
  return _pcb ? to_IPAddress(_pcb->remote_ip) : IPAddress();
}

IPAddress AsyncClientImpl::localIP() const {
  return _pcb ? to_IPAddress(_pcb->local_ip) : IPAddress();
}
#endif

uint8_t AsyncClientImpl::state() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->state;
}

bool AsyncClientImpl::connected() const {
  if (!_pcb) {
    return false;
  }
  return _pcb->state == ESTABLISHED;
}

bool AsyncClientImpl::connecting() const {
  if (_dns_token) {
    return true;  // resolving the hostname
  }
  if (!_pcb) {
    return false;
  }
  return _pcb->state > CLOSED && _pcb->state < ESTABLISHED;
}

bool AsyncClientImpl::disconnecting() const {
  if (!_pcb) {
    return false;
  }
  return _pcb->state > ESTABLISHED && _pcb->state < TIME_WAIT;
}

bool AsyncClientImpl::disconnected() const {
  if (_dns_token) {
    return false;  // resolving the hostname
  }
  if (!_pcb) {
    return true;
  }
  return _pcb->state == CLOSED || _pcb->state == TIME_WAIT;
}

bool AsyncClientImpl::freeable() const {
  return !connecting() && !connected();
}

bool AsyncClientImpl::canSend() const {
  return space() > 0;
}

const char *AsyncClient::errorToString(int8_t error) {
  switch (error) {
    case ERR_OK:         return "OK";
    case ERR_MEM:        return "Out of memory error";
    case ERR_BUF:        return "Buffer error";
    case ERR_TIMEOUT:    return "Timeout";
    case ERR_RTE:        return "Routing problem";
    case ERR_INPROGRESS: return "Operation in progress";
    case ERR_VAL:        return "Illegal value";
    case ERR_WOULDBLOCK: return "Operation would block";
    case ERR_USE:        return "Address in use";
    case ERR_ALREADY:    return "Already connecting";
    case ERR_ISCONN:     return "Already connected";
    case ERR_CONN:       return "Not connected";
    case ERR_IF:         return "Low-level netif error";
    case ERR_ABRT:       return "Connection aborted";
    case ERR_RST:        return "Connection reset";
    case ERR_CLSD:       return "Connection closed";
    case ERR_ARG:        return "Illegal argument";
    case -55:            return "DNS failed";
    default:             return "UNKNOWN";
  }
}

const char *AsyncClientImpl::stateToString() const {
  switch (state()) {
    case 0:  return "Closed";
    case 1:  return "Listen";
    case 2:  return "SYN Sent";
    case 3:  return "SYN Received";
    case 4:  return "Established";
    case 5:  return "FIN Wait 1";
    case 6:  return "FIN Wait 2";
    case 7:  return "Close Wait";
    case 8:  return "Closing";
    case 9:  return "Last ACK";
    case 10: return "Time Wait";
    default: return "UNKNOWN";
  }
}

/*
 * AsyncClient - the application-facing facade.
 *
 * Every method below forwards to the reference-counted implementation.  _impl is null only
 * if it could not be allocated.  Such a client can never connect, so only the methods used
 * before connecting, and to clean up, check for it.
 */

bool AsyncClient::connect(ip_addr_t addr, uint16_t port) {
  return _impl && _impl->connect(addr, port);
}

bool AsyncClient::connect(const char *host, uint16_t port) {
  return _impl && _impl->connect(host, port);
}

#ifdef ARDUINO
bool AsyncClient::connect(const IPAddress &ip, uint16_t port) {
  return _impl && _impl->connect(ip, port);
}
#if ASYNC_TCP_HAS_IPV6ADDRESS
bool AsyncClient::connect(const IPv6Address &ip, uint16_t port) {
  return _impl && _impl->connect(ip, port);
}
#endif
#endif

void AsyncClient::close() {
  if (_impl) {
    _impl->close();
  }
}

int8_t AsyncClient::abort() {
  if (!_impl) {
    return ERR_CONN;
  }
  return _impl->abort();
}

bool AsyncClient::free() {
  return _impl->free();
}

bool AsyncClient::canSend() const {
  return _impl->canSend();
}

size_t AsyncClient::space() const {
  return _impl->space();
}

size_t AsyncClient::add(const char *data, size_t size, uint8_t apiflags) {
  return _impl->add(data, size, apiflags);
}

bool AsyncClient::send() {
  return _impl->send();
}

size_t AsyncClient::write(const char *data, size_t size, uint8_t apiflags) {
  return _impl->write(data, size, apiflags);
}

uint8_t AsyncClient::state() const {
  return _impl->state();
}

bool AsyncClient::connecting() const {
  return _impl->connecting();
}

bool AsyncClient::connected() const {
  return _impl->connected();
}

bool AsyncClient::disconnecting() const {
  return _impl->disconnecting();
}

bool AsyncClient::disconnected() const {
  return _impl->disconnected();
}

bool AsyncClient::freeable() const {
  return _impl->freeable();
}

uint16_t AsyncClient::getMss() const {
  return _impl->getMss();
}

uint32_t AsyncClient::getRxTimeout() const {
  return _impl->getRxTimeout();
}

void AsyncClient::setRxTimeout(uint32_t timeout) {
  _impl->setRxTimeout(timeout);
}

uint32_t AsyncClient::getAckTimeout() const {
  return _impl->getAckTimeout();
}

void AsyncClient::setAckTimeout(uint32_t timeout) {
  _impl->setAckTimeout(timeout);
}

void AsyncClient::setNoDelay(bool nodelay) const {
  _impl->setNoDelay(nodelay);
}

bool AsyncClient::getNoDelay() {
  return _impl->getNoDelay();
}

void AsyncClient::setKeepAlive(uint32_t ms, uint8_t cnt) {
  _impl->setKeepAlive(ms, cnt);
}

uint32_t AsyncClient::getRemoteAddress() const {
  return _impl->getRemoteAddress();
}

uint16_t AsyncClient::getRemotePort() const {
  return _impl->getRemotePort();
}

uint32_t AsyncClient::getLocalAddress() const {
  return _impl->getLocalAddress();
}

uint16_t AsyncClient::getLocalPort() const {
  return _impl->getLocalPort();
}

ip4_addr_t AsyncClient::getRemoteAddress4() const {
  return _impl->getRemoteAddress4();
}

ip4_addr_t AsyncClient::getLocalAddress4() const {
  return _impl->getLocalAddress4();
}

#if LWIP_IPV6
ip6_addr_t AsyncClient::getRemoteAddress6() const {
  return _impl->getRemoteAddress6();
}

ip6_addr_t AsyncClient::getLocalAddress6() const {
  return _impl->getLocalAddress6();
}
#ifdef ARDUINO
#if ASYNC_TCP_HAS_IPV6ADDRESS
IPv6Address AsyncClient::remoteIP6() const {
  return _impl->remoteIP6();
}

IPv6Address AsyncClient::localIP6() const {
  return _impl->localIP6();
}
#else
IPAddress AsyncClient::remoteIP6() const {
  return _impl->remoteIP6();
}

IPAddress AsyncClient::localIP6() const {
  return _impl->localIP6();
}
#endif
#endif
#endif

#ifdef ARDUINO
IPAddress AsyncClient::remoteIP() const {
  return _impl->remoteIP();
}

IPAddress AsyncClient::localIP() const {
  return _impl->localIP();
}
#endif

void AsyncClient::ackPacket(struct pbuf *pb) {
  _impl->ackPacket(pb);
}

size_t AsyncClient::ack(size_t len) {
  return _impl->ack(len);
}

void AsyncClient::ackLater() {
  _impl->ackLater();
}

const char *AsyncClient::stateToString() const {
  return _impl->stateToString();
}

int8_t AsyncClient::_recv(tcp_pcb *pcb, pbuf *pb, int8_t err) {
  return _impl->_recv(pcb, pb, err);
}

tcp_pcb *AsyncClient::pcb() {
  return _impl->_pcb;
}

void AsyncClient::onConnect(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_connect_cb = cb;
    _impl->_connect_cb_arg = arg;
  }
}

void AsyncClient::onDisconnect(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_discard_cb = cb;
    _impl->_discard_cb_arg = arg;
  }
}

void AsyncClient::onAck(AcAckHandler cb, void *arg) {
  if (_impl) {
    _impl->_sent_cb = cb;
    _impl->_sent_cb_arg = arg;
  }
}

void AsyncClient::onError(AcErrorHandler cb, void *arg) {
  if (_impl) {
    _impl->_error_cb = cb;
    _impl->_error_cb_arg = arg;
  }
}

void AsyncClient::onData(AcDataHandler cb, void *arg) {
  if (_impl) {
    _impl->_recv_cb = cb;
    _impl->_recv_cb_arg = arg;
  }
}

void AsyncClient::onPacket(AcPacketHandler cb, void *arg) {
  if (_impl) {
    _impl->_pb_cb = cb;
    _impl->_pb_cb_arg = arg;
  }
}

void AsyncClient::onTimeout(AcTimeoutHandler cb, void *arg) {
  if (_impl) {
    _impl->_timeout_cb = cb;
    _impl->_timeout_cb_arg = arg;
  }
}

void AsyncClient::onPoll(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_poll_cb = cb;
    _impl->_poll_cb_arg = arg;
  }
}

/*
  Async TCP Server
 */

AsyncServer::AsyncServer(ip_addr_t addr, uint16_t port) : _impl(make_shared_nothrow<AsyncServerImpl>(addr, port)) {}

#ifdef ARDUINO
AsyncServer::AsyncServer(IPAddress addr, uint16_t port) {
  _impl = make_shared_nothrow<AsyncServerImpl>(to_ip_addr(addr), port);
}
#if ASYNC_TCP_HAS_IPV6ADDRESS
AsyncServer::AsyncServer(IPv6Address addr, uint16_t port) {
  _impl = make_shared_nothrow<AsyncServerImpl>(to_ip_addr(addr), port);
}
#endif
#endif

AsyncServer::AsyncServer(uint16_t port) {
  ip_addr_t a;
#if LWIP_IPV4 && LWIP_IPV6
  a.type = IPADDR_TYPE_ANY;
  a.u_addr.ip4.addr = INADDR_ANY;
#else
  a.addr = INADDR_ANY;
#endif
  _impl = make_shared_nothrow<AsyncServerImpl>(a, port);
}

AsyncServer::~AsyncServer() {
  if (!_impl) {
    return;
  }
  _impl->end();
  // If the async task has the implementation listed or in hand, it takes over our reference
  // and releases it once done.
  queue_guard guard(queue_guard::if_created);
  if (guard && (ready_fifo<AsyncServerImpl>::listed(_impl.get()) || _servicing_server == _impl.get())) {
    _impl->_ready_self = std::move(_impl);
  }
}

void AsyncServer::onClient(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->onClient(cb, arg);
  }
}
void AsyncServer::begin() {
  if (_impl) {
    _impl->begin();
  }
}
void AsyncServer::end() {
  if (_impl) {
    _impl->end();
  }
}
void AsyncServer::setNoDelay(bool nodelay) {
  if (_impl) {
    _impl->setNoDelay(nodelay);
  }
}
bool AsyncServer::getNoDelay() const {
  return _impl && _impl->getNoDelay();
}
uint8_t AsyncServer::status() const {
  return _impl ? _impl->status() : 0;
}

void AsyncServerImpl::begin() {
  if (_pcb) {
    return;
  }

  if (!async_task_start()) {
    async_tcp_log_e("failed to start task");
    return;
  }

  /*
    Allocate, bind, listen and hook up the accept callback as one transaction.  This used
    to be five separate entries into the LwIP context, three of them taking only the core
    lock - which does not exist without CONFIG_LWIP_TCPIP_CORE_LOCKING - so the LwIP thread
    could see a pcb bound but not listening, or listening with no accept callback and no
    argument, and _pcb itself was published in stages.
  */
  auto err = with_tcp_core_lock([&]() -> err_t {
#if LWIP_IPV4 && LWIP_IPV6
    tcp_pcb *pcb = tcp_new_ip_type(_addr.type);
#else
    tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
#endif
    if (!pcb) {
      return ERR_MEM;
    }

    auto err = tcp_bind(pcb, &_addr, _port);
    if (err != ERR_OK) {
      // Never registered, so nothing can reach it; dispose of it here.
      if (tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
      }
      return err;
    }

    // With a cap, accepted connections keep their place in the backlog until we close them, so
    // it bounds open connections.  Without one, it bounds only handshakes in progress.
    const uint8_t backlog = CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS ? CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS : 5;
    tcp_pcb *listen_pcb = tcp_listen_with_backlog(pcb, backlog);
    if (!listen_pcb) {
      // LwIP frees the original only on success; ours is still bound, and holds the
      // port reserved until we release it.
      if (tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
      }
      return ERR_MEM;
    }

    // Published last, and with its callbacks already attached: an accept cannot arrive
    // against a server that is not ready for it.
    tcp_arg(listen_pcb, this);
    tcp_accept(listen_pcb, &AsyncTCP_detail::tcp_accept);
    _pcb = listen_pcb;
    return ERR_OK;
  });  // end LwIP scope

  if (err != ERR_OK) {
    async_tcp_log_e("begin failed: %d", (int)err);
  }
}

void AsyncServerImpl::end() {
  // The mirror of begin(): stop listening, and close anything accepted but not yet delivered.
  // Those are released once we are out of the LwIP context.
  ready_fifo<AsyncClientImpl> orphans;
  with_tcp_core_lock([&]() -> err_t {
    if (_pcb) {
      tcp_arg(_pcb, NULL);
      tcp_accept(_pcb, NULL);
      if (tcp_close(_pcb) != ERR_OK) {
        tcp_abort(_pcb);
      }
      _pcb = NULL;  // PCB is now the property of LwIP
    }
    // Inside the transaction, so nothing more can be accepted behind it.
    {
      queue_guard guard(queue_guard::if_created);
      if (guard) {
        orphans = std::move(_accepts);
      }
    }
    for (AsyncClientImpl *c = orphans.head; c; c = c->_ready_next) {
      if (c->_pcb) {
        _reset_tcp_callbacks(c->_pcb, c);
        if (tcp_close(c->_pcb) != ERR_OK) {
          tcp_abort(c->_pcb);
        }
        c->_pcb = nullptr;
      }
    }
    return ERR_OK;
  });
  while (AsyncClientImpl *c = orphans.pop_front()) {
    c->_ready_self.reset();
  }
}

// runs on LwIP thread
err_t AsyncTCP_detail::tcp_accept(void *arg, tcp_pcb *pcb, err_t err) {
  // Note LwIP return value semantics:
  //  - ERR_OK: delivery successful
  //  - ERR_ABRT: the connection was aborted, discard your reference
  //  - Anything else: abort the connection

  if (!pcb) {
    async_tcp_log_e("_accept failed: pcb is NULL");
    return ERR_ABRT;
  }

  auto server = reinterpret_cast<AsyncServerImpl *>(arg);
  if (!server->_connect_cb) {
    async_tcp_log_e("_accept failed: no onConnect callback");
    tcp_abort(pcb);
    return ERR_ABRT;
  }

  // Apply our nodelay setting
  if (server->_noDelay) {
    tcp_nagle_disable(pcb);
  } else {
    tcp_nagle_enable(pcb);
  }
#if CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS
  tcp_backlog_delayed(pcb);  // hold its slot until we close it
#endif

  // Allocate and initialize the AsyncClient implementation for this accepted connection.
  // The facade will be constructed by the async task when it delivers it -- if the connection
  // errors out before then, it is dropped as there's no API to inform the server of the error.
  auto client = make_shared_nothrow<AsyncClientImpl>(nullptr);
  if (!client) {
    async_tcp_log_e("_accept failed: couldn't allocate client");
    tcp_abort(pcb);
    return ERR_ABRT;
  }
  client->_adopt(pcb);

  queue_guard guard;
  AsyncClientImpl *c = client.get();
  c->_ready_self = std::move(client);
  server->_accepts.push_back(c);
  if (!ready_fifo<AsyncServerImpl>::listed(server)) {
    const bool idle = _ready_idle();
    _ready_servers.push_back(server);
    if (idle) {
      async_task_wake();
    }
  }
  return ERR_OK;
}

int8_t AsyncServerImpl::_accepted(AsyncClient *client) {
  if (_connect_cb) {
    async_tcp_log_elapsed("onClient", _connect_cb(_connect_cb_arg, client));
  } else {
    delete client;  // nowhere to go
  }
  return ERR_OK;
}

void AsyncServerImpl::onClient(AcConnectHandler cb, void *arg) {
  _connect_cb = cb;
  _connect_cb_arg = arg;
}

void AsyncServerImpl::setNoDelay(bool nodelay) {
  _noDelay = nodelay;
}

bool AsyncServerImpl::getNoDelay() const {
  return _noDelay;
}

uint8_t AsyncServerImpl::status() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->state;
}
