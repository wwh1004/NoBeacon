// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_PROCESS_PROTECTION_H_
#define NOBEACON_UTIL_PROCESS_PROTECTION_H_

#include <windows.h>

namespace nobeacon {
namespace util {

// Process protection utilities for PPL (Protected Process Light).
class ProcessProtection {
 public:
  // Check if current process is running as Protected Process Light (PPL).
  // Returns true if the process is PPL-protected, false otherwise.
  static bool IsProtectedProcess();

  // Enable PPL (Protected Process Light) for the current process.
  // This function is not yet implemented and will return false.
  // PPL must be enabled before process starts (via signed driver or ELAM).
  // Returns true if PPL was successfully enabled, false otherwise.
  static bool EnableProtectedProcess();

 private:
  ProcessProtection() = delete;
  ~ProcessProtection() = delete;
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_PROCESS_PROTECTION_H_
