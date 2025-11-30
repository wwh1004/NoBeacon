// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/time_utils.h"

namespace nobeacon {
namespace util {

// 100-nanosecond intervals per millisecond
constexpr uint64_t kFileTimeTicksPerMs = 10000ULL;

// Number of milliseconds between Windows epoch (1601-01-01) and Unix epoch
// (1970-01-01)
constexpr int64_t kEpochDifferenceMs = 11644473600000ULL;

std::chrono::milliseconds TimeUtils::FileTimeToMilliseconds(FILETIME filetime) {
  ULARGE_INTEGER ull;
  ull.LowPart = filetime.dwLowDateTime;
  ull.HighPart = filetime.dwHighDateTime;
  return FileTimeToMilliseconds(static_cast<int64_t>(ull.QuadPart));
}

std::chrono::milliseconds TimeUtils::FileTimeToMilliseconds(int64_t filetime) {
  // Convert from 100-nanosecond intervals to milliseconds
  int64_t ms_since_epoch = filetime / kFileTimeTicksPerMs - kEpochDifferenceMs;
  return std::chrono::milliseconds(ms_since_epoch);
}

std::chrono::milliseconds TimeUtils::Now() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch());
}

}  // namespace util
}  // namespace nobeacon
