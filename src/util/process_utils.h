// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_PROCESS_UTILS_H_
#define NOBEACON_UTIL_PROCESS_UTILS_H_

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <optional>

namespace nobeacon {
namespace util {

// Process utilities for privilege management, protection checks, and process
// information retrieval.
class ProcessUtils {
 public:
  // Enables the specified privilege for the current process token.
  // Returns true on success (privilege enabled), false otherwise.
  // Example: EnablePrivilege(SE_SYSTEM_PROFILE_NAME)
  static bool EnablePrivilege(LPCWSTR privilege_name) noexcept;

  // Check if current process is running as Protected Process Light (PPL).
  // Returns true if the process is PPL-protected, false otherwise.
  static bool IsProtectedProcess();

  // Check if specified process is running as Protected Process Light (PPL).
  // @param process_id The process ID to check.
  // Returns true if the process is PPL-protected, false otherwise.
  static bool IsProtectedProcess(uint32_t process_id);

  // Get the creation time of a process.
  // @param process_id The process ID to query.
  // Returns the process creation time in milliseconds, or 0 if failed.
  static std::chrono::milliseconds GetProcessCreationTime(uint32_t process_id);

  // Check if memory region at the given address is executable.
  // @param process_id The process ID to query.
  // @param address The memory address to check.
  // Returns true if memory is executable, false if not, nullopt if check fails.
  static std::optional<bool> IsExecutableMemory(uint32_t process_id,
                                                uint64_t address);

  // Enable PPL (Protected Process Light) for the current process.
  // This function is not yet implemented and will return false.
  // PPL must be enabled before process starts (via signed driver or ELAM).
  // Returns true if PPL was successfully enabled, false otherwise.
  static bool EnableProtectedProcess();

 private:
  ProcessUtils() = delete;
  ~ProcessUtils() = delete;

  // Helper function to check protection status of a process handle.
  static bool CheckProcessProtection(HANDLE process_handle,
                                     uint32_t process_id);
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_PROCESS_UTILS_H_
