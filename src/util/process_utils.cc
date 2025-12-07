// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/process_utils.h"

#include <winternl.h>

#include "src/util/logger.h"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace util {

// PS_PROTECTED_TYPE enumeration
typedef enum _PS_PROTECTED_TYPE {
  PsProtectedTypeNone = 0,
  PsProtectedTypeProtectedLight = 1,
  PsProtectedTypeProtected = 2
} PS_PROTECTED_TYPE;

// PS_PROTECTED_SIGNER enumeration
typedef enum _PS_PROTECTED_SIGNER {
  PsProtectedSignerNone = 0,
  PsProtectedSignerAuthenticode = 1,
  PsProtectedSignerCodeGen = 2,
  PsProtectedSignerAntimalware = 3,
  PsProtectedSignerLsa = 4,
  PsProtectedSignerWindows = 5,
  PsProtectedSignerWinTcb = 6,
  PsProtectedSignerWinSystem = 7,
  PsProtectedSignerApp = 8,
  PsProtectedSignerMax = 9
} PS_PROTECTED_SIGNER;

// PS_PROTECTION structure
typedef struct _PS_PROTECTION {
  union {
    UCHAR Level;
    struct {
      UCHAR Type : 3;
      UCHAR Audit : 1;
      UCHAR Signer : 4;
    };
  };
} PS_PROTECTION, *PPS_PROTECTION;

// ProcessProtectionInformation class
constexpr ULONG ProcessProtectionInformation = 61;

bool ProcessUtils::EnablePrivilege(LPCWSTR privilege_name) noexcept {
  HANDLE token = nullptr;

  // Open the process token with adjust and query privileges
  if (!::OpenProcessToken(::GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    return false;
  }

  // Look up the LUID for the privilege
  TOKEN_PRIVILEGES tp;
  LUID luid;
  if (!::LookupPrivilegeValueW(nullptr, privilege_name, &luid)) {
    ::CloseHandle(token);
    return false;
  }

  // Set up the privilege structure
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

  // Adjust token privileges
  ::AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  bool success = (::GetLastError() == ERROR_SUCCESS);

  ::CloseHandle(token);
  return success;
}

bool ProcessUtils::CheckProcessProtection(HANDLE process_handle,
                                          uint32_t process_id) {
  PS_PROTECTION protection = {};
  ULONG return_length = 0;

  // Query process protection information
  NTSTATUS status = ::NtQueryInformationProcess(
      process_handle,
      static_cast<PROCESSINFOCLASS>(ProcessProtectionInformation), &protection,
      sizeof(protection), &return_length);

  if (status != 0) {
    if (process_id == 0) {
      LOG_DEBUG("NtQueryInformationProcess failed with status: 0x{:08X}",
                static_cast<unsigned int>(status));
    } else {
      LOG_DEBUG(
          "NtQueryInformationProcess failed for PID {} with status: 0x{:08X}",
          process_id, static_cast<unsigned int>(status));
    }
    return false;
  }

  // Check if process is protected
  bool is_protected = (protection.Type == PsProtectedTypeProtectedLight ||
                       protection.Type == PsProtectedTypeProtected);

  if (is_protected) {
    LOG_DEBUG("Protection Level for PID {}: Type={}, Signer={}, Audit={}",
              process_id, protection.Type, protection.Signer, protection.Audit);
  } else {
    LOG_DEBUG("Process {} is NOT protected (Type={})", process_id,
              protection.Type);
  }

  return is_protected;
}

bool ProcessUtils::IsProtectedProcess() {
  return CheckProcessProtection(::GetCurrentProcess(), 0);
}

bool ProcessUtils::IsProtectedProcess(uint32_t process_id) {
  HANDLE process_handle =
      ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
  if (process_handle == nullptr) {
    LOG_DEBUG("Failed to open process {} for protection check: {}", process_id,
              ::GetLastError());
    return false;
  }

  bool result = CheckProcessProtection(process_handle, process_id);
  ::CloseHandle(process_handle);
  return result;
}

std::chrono::milliseconds ProcessUtils::GetProcessCreationTime(
    uint32_t process_id) {
  HANDLE process_handle =
      ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
  if (process_handle == nullptr) {
    LOG_DEBUG("Failed to open process {} to get creation time: {}", process_id,
              ::GetLastError());
    return std::chrono::milliseconds(0);
  }

  FILETIME creation_time, exit_time, kernel_time, user_time;
  if (!::GetProcessTimes(process_handle, &creation_time, &exit_time,
                         &kernel_time, &user_time)) {
    LOG_DEBUG("GetProcessTimes failed for PID {}: {}", process_id,
              ::GetLastError());
    ::CloseHandle(process_handle);
    return std::chrono::milliseconds(0);
  }

  ::CloseHandle(process_handle);

  // Convert FILETIME to milliseconds since epoch
  return TimeUtils::FileTimeToMilliseconds(creation_time);
}

std::optional<bool> ProcessUtils::IsExecutableMemory(uint32_t process_id,
                                                     uint64_t address) {
  // Open target process with query permissions
  HANDLE process_handle = ::OpenProcess(
      PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
  if (!process_handle) {
    return std::nullopt;
  }

  MEMORY_BASIC_INFORMATION mbi = {};

  // Query memory region protection
  if (::VirtualQueryEx(process_handle, reinterpret_cast<LPCVOID>(address), &mbi,
                       sizeof(mbi)) != sizeof(mbi)) {
    ::CloseHandle(process_handle);
    return std::nullopt;
  }

  ::CloseHandle(process_handle);

  // Check if memory has executable protection flags
  // PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
  // PAGE_EXECUTE_WRITECOPY
  bool is_executable = (mbi.Protect & PAGE_EXECUTE) ||
                       (mbi.Protect & PAGE_EXECUTE_READ) ||
                       (mbi.Protect & PAGE_EXECUTE_READWRITE) ||
                       (mbi.Protect & PAGE_EXECUTE_WRITECOPY);

  return is_executable;
}

std::optional<process::MemoryInfo> ProcessUtils::QueryMemoryInfo(
    uint32_t process_id, uint64_t address) {
  // Open target process with query permissions
  HANDLE process_handle = ::OpenProcess(
      PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
  if (!process_handle) {
    return std::nullopt;
  }

  MEMORY_BASIC_INFORMATION mbi = {};

  // First query: Get the allocation base for the given address
  if (::VirtualQueryEx(process_handle, reinterpret_cast<LPCVOID>(address), &mbi,
                       sizeof(mbi)) != sizeof(mbi)) {
    ::CloseHandle(process_handle);
    return std::nullopt;
  }

  // Save the allocation base
  uint64_t allocation_base = reinterpret_cast<uint64_t>(mbi.AllocationBase);
  if (allocation_base == 0) {
    ::CloseHandle(process_handle);
    return std::nullopt;
  }

  // Traverse all memory regions with the same AllocationBase
  uint64_t current_address = allocation_base;
  uint64_t region_end = allocation_base;
  bool has_executable = false;

  while (true) {
    MEMORY_BASIC_INFORMATION current_mbi = {};
    if (::VirtualQueryEx(
            process_handle, reinterpret_cast<LPCVOID>(current_address),
            &current_mbi, sizeof(current_mbi)) != sizeof(current_mbi)) {
      break;
    }

    // Stop if we've moved to a different allocation
    if (reinterpret_cast<uint64_t>(current_mbi.AllocationBase) !=
        allocation_base) {
      break;
    }

    // Update region end
    region_end = reinterpret_cast<uint64_t>(current_mbi.BaseAddress) +
                 current_mbi.RegionSize;

    // Check if any part of the allocation has executable protection
    if ((current_mbi.Protect & PAGE_EXECUTE) ||
        (current_mbi.Protect & PAGE_EXECUTE_READ) ||
        (current_mbi.Protect & PAGE_EXECUTE_READWRITE) ||
        (current_mbi.Protect & PAGE_EXECUTE_WRITECOPY)) {
      has_executable = true;
    }

    // Move to next region
    current_address = region_end;
  }

  ::CloseHandle(process_handle);

  process::MemoryInfo info = {};
  info.region.start = allocation_base;
  info.region.end = region_end;
  info.is_exec = has_executable;

  return info;
}

bool ProcessUtils::CanEnableProtectedProcess() {
  DWORD file_attr = ::GetFileAttributesW(L"ppl.bat");
  return (file_attr != INVALID_FILE_ATTRIBUTES);
}

bool ProcessUtils::EnableProtectedProcessCore(bool enable) {
  // Get current process ID
  DWORD current_pid = ::GetCurrentProcessId();

  // Build command: ppl.bat {pid} {0|1}
  wchar_t command[MAX_PATH];
  ::swprintf_s(command, MAX_PATH, L"ppl.bat %lu %d", current_pid,
               enable ? 1 : 0);

  // Execute ppl.bat
  STARTUPINFOW si = {sizeof(si)};
  PROCESS_INFORMATION pi = {};

  BOOL success = ::CreateProcessW(nullptr,           // lpApplicationName
                                  command,           // lpCommandLine
                                  nullptr,           // lpProcessAttributes
                                  nullptr,           // lpThreadAttributes
                                  FALSE,             // bInheritHandles
                                  CREATE_NO_WINDOW,  // dwCreationFlags
                                  nullptr,           // lpEnvironment
                                  nullptr,           // lpCurrentDirectory
                                  &si,               // lpStartupInfo
                                  &pi);              // lpProcessInformation

  if (!success) {
    LOG_DEBUG("Failed to execute ppl.bat: {}", ::GetLastError());
    return false;
  }

  // Wait for ppl.bat to complete (max 10 seconds)
  DWORD wait_result = ::WaitForSingleObject(pi.hProcess, 10000);
  if (wait_result != WAIT_OBJECT_0) {
    LOG_DEBUG("ppl.bat execution timeout or failed");
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(pi.hThread);
    return false;
  }

  // Check exit code
  DWORD exit_code = 0;
  ::GetExitCodeProcess(pi.hProcess, &exit_code);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(pi.hThread);

  if (exit_code != 0) {
    LOG_DEBUG("ppl.bat returned non-zero exit code: {}", exit_code);
    return false;
  }

  LOG_DEBUG("Successfully {} PPL", enable ? "enabled" : "disabled");
  return true;
}

bool ProcessUtils::EnableProtectedProcess(bool enable) {
  // Check if ppl.bat exists
  if (!CanEnableProtectedProcess()) {
    LOG_DEBUG("ppl.bat not found in current directory");
    return false;
  }

  // Try up to 5 times
  constexpr int kMaxRetries = 5;
  constexpr DWORD kRetryDelayMs = 3000;

  for (int attempt = 1; attempt <= kMaxRetries; ++attempt) {
    LOG_DEBUG("Attempt {}/{} to {} PPL", attempt, kMaxRetries,
              enable ? "enable" : "disable");

    // Execute ppl.bat
    if (!EnableProtectedProcessCore(enable)) {
      LOG_DEBUG("EnableProtectedProcessCore failed on attempt {}", attempt);
      if (attempt < kMaxRetries) {
        ::Sleep(kRetryDelayMs);
      }
      continue;
    }

    // Verify PPL status matches expectation
    bool is_protected = IsProtectedProcess();
    if (is_protected == enable) {
      LOG_DEBUG("Successfully {} PPL on attempt {}",
                enable ? "enabled" : "disabled", attempt);
      return true;
    }

    LOG_DEBUG(
        "PPL status verification failed on attempt {}: expected {}, got {}",
        attempt, enable, is_protected);

    if (attempt < kMaxRetries) {
      ::Sleep(kRetryDelayMs);
    }
  }

  LOG_ERROR("Failed to {} PPL after {} attempts", enable ? "enable" : "disable",
            kMaxRetries);
  return false;
}

}  // namespace util
}  // namespace nobeacon
