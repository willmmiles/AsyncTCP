// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/priv/Macros.h"

// A FIFO linked through T::_ready_next, which points back at its own object while that is
// on no list.  It does not own what it holds.  Moving empties the source.
template<typename T> struct ready_fifo {
  T *head = nullptr;
  T **tail = &head;

  ready_fifo() = default;

  ready_fifo &operator=(ready_fifo &&o) {
    ASYNCTCP_ASSERT(!head);
    head = o.head;
    tail = head ? o.tail : &head;
    o.head = nullptr;
    o.tail = &o.head;
    return *this;
  }

  static bool listed(const T *t) {
    return t->_ready_next != t;
  }

  void push_back(T *t) {
    t->_ready_next = nullptr;
    *tail = t;
    tail = &t->_ready_next;
  }

  T *pop_front() {
    T *t = head;
    if (t) {
      head = t->_ready_next;
      if (!head) {
        tail = &head;
      }
      t->_ready_next = t;
    }
    return t;
  }
};
