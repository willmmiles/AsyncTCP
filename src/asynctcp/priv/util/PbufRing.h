// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

extern "C" {
#include "lwip/pbuf.h"
}

/*
  Received chains waiting to be delivered, each as LwIP delivered it.

  The chains are threaded into a ring through the pbufs' own links and held by the ring's
  last pbuf, so any number of them costs one pointer.  tot_len is left alone: each chain keeps
  LwIP's end marker - its last pbuf has tot_len == len - which is how pop() finds where the
  oldest one ends.
*/
class pbuf_ring {
public:
  pbuf_ring() : _last(nullptr) {}

  bool empty() const {
    return !_last;
  }

  // A chain's last pbuf; separate from push() so the walk can be made before taking a lock.
  static pbuf *end_of(pbuf *chain) {
    while (chain->next) {
      chain = chain->next;
    }
    return chain;
  }

  // Append a chain, given its last pbuf.
  void push(pbuf *chain, pbuf *end) {
    end->next = _last ? _last->next : chain;
    if (_last) {
      _last->next = chain;
    }
    _last = end;
  }

  // Remove the oldest chain, null-terminated; nullptr if there is none.
  pbuf *pop() {
    pbuf *end;
    return unlink_oldest(end);
  }

  // Remove the oldest chain, as a ring of its own.
  pbuf_ring take_oldest() {
    pbuf_ring taken;
    pbuf *end;
    if (pbuf *head = unlink_oldest(end)) {
      end->next = head;
      taken._last = end;
    }
    return taken;
  }

  // Remove everything, so it can be freed outside a lock.
  pbuf_ring take() {
    pbuf_ring taken;
    taken._last = _last;
    _last = nullptr;
    return taken;
  }

  // Chain by chain: pbuf_free() stops at a pbuf someone else still holds.
  void free() {
    while (pbuf *pb = pop()) {
      pbuf_free(pb);
    }
  }

private:
  pbuf *_last;

  // Remove the oldest chain, null-terminated, and find its last pbuf.
  pbuf *unlink_oldest(pbuf *&end) {
    if (!_last) {
      return nullptr;
    }
    pbuf *head = _last->next;
    end = head;
    while (end != _last && end->tot_len != end->len) {
      end = end->next;
    }
    if (end == _last) {
      _last = nullptr;
    } else {
      _last->next = end->next;
    }
    end->next = nullptr;
    return head;
  }
};
