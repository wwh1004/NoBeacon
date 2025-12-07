// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_PROCESS_UTILS_H_
#define NOBEACON_UTIL_PROCESS_UTILS_H_

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <optional>

#include "src/process/process_state.h"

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

  // Query memory information for a given address.
  // @param process_id The process ID to query.
  // @param address The memory address to check.
  // Returns MemoryInfo with region and is_exec fields set, nullopt if failed.
  static std::optional<process::MemoryInfo> QueryMemoryInfo(uint32_t process_id,
                                                            uint64_t address);

  // Check if PPL can be enabled (ppl.bat exists).
  // Returns true if ppl.bat is found in current directory, false otherwise.
  static bool CanEnableProtectedProcess();

  // Enable or disable PPL (Protected Process Light) for the current process.
  // Executes ppl.bat script with current PID and enable flag.
  // @param enable true to enable PPL, false to disable PPL.
  // Returns true if PPL was successfully changed, false otherwise.
  // Returns false if ppl.bat does not exist.
  static bool EnableProtectedProcess(bool enable);

 private:
  ProcessUtils() = delete;
  ~ProcessUtils() = delete;

  // Helper function to check protection status of a process handle.
  static bool CheckProcessProtection(HANDLE process_handle,
                                     uint32_t process_id);

  // Core implementation for enabling/disabling PPL via ppl.bat.
  // Returns true if ppl.bat executed successfully, false otherwise.
  static bool EnableProtectedProcessCore(bool enable);
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_PROCESS_UTILS_H_
