// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_TIME_UTILS_H_
#define NOBEACON_UTIL_TIME_UTILS_H_

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <chrono>
#include <cstdint>

namespace nobeacon {
namespace util {

// Time conversion utilities for Windows FILETIME and ETW timestamps.
class TimeUtils {
 public:
  // Convert Windows FILETIME to milliseconds since Unix epoch (1970-01-01).
  // FILETIME represents time in 100-nanosecond intervals since 1601-01-01.
  static std::chrono::milliseconds FileTimeToMilliseconds(FILETIME filetime);
  static std::chrono::milliseconds FileTimeToMilliseconds(int64_t filetime);

  // Get current time as milliseconds since Unix epoch.
  static std::chrono::milliseconds Now();

 private:
  TimeUtils() = delete;
  ~TimeUtils() = delete;
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_TIME_UTILS_H_
