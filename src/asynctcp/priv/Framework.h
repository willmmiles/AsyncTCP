// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

/**
 * LibreTiny specific configurations
 */
#if defined(LIBRETINY)
#include <Arduino.h>
// LibreTiny does not support IDF - disable code that expects it to be available
#define ESP_IDF_VERSION_MAJOR (0)
#endif  // LIBRETINY

/**
 * ESP8266 specific configurations
 */
#if defined(ESP8266)
#include <Arduino.h>
// The ESP8266 core is not built on IDF
#define ESP_IDF_VERSION_MAJOR (0)
typedef int esp_err_t;
#endif  // ESP8266

/**
 * ESP32 Arduino specific configurations
 */
#if defined(ARDUINO) && !defined(LIBRETINY) && !defined(ESP8266)
#include <Arduino.h>
#include <esp_idf_version.h>
#if (ESP_IDF_VERSION_MAJOR >= 5)
// Required for:
// https://github.com/espressif/arduino-esp32/blob/3.0.3/libraries/Network/src/NetworkInterface.cpp#L37-L47
#include <NetworkInterface.h>
#endif  // ESP_IDF_VERSION_MAJOR
#endif  // ARDUINO

/**
 * ESP-IDF specific configurations
 */
#if !defined(LIBRETINY) && !defined(ARDUINO)
#include "esp_timer.h"
inline unsigned long millis() {
  return (unsigned long)(esp_timer_get_time() / 1000ULL);
}
inline unsigned long micros() {
  return static_cast<unsigned long>(esp_timer_get_time());
}
#endif  // !LIBRETINY && !ARDUINO
