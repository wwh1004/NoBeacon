// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/windows_privilege.h"

namespace nobeacon {
namespace util {

bool EnablePrivilege(LPCWSTR privilege_name) noexcept {
  HANDLE token = nullptr;
  
  // Open the process token with adjust and query privileges
  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    return false;
  }

  // Look up the LUID for the privilege
  TOKEN_PRIVILEGES tp;
  LUID luid;
  if (!LookupPrivilegeValueW(nullptr, privilege_name, &luid)) {
    CloseHandle(token);
    return false;
  }

  // Set up the privilege structure
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

  // Adjust token privileges
  AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  bool success = (GetLastError() == ERROR_SUCCESS);
  
  CloseHandle(token);
  return success;
}

}  // namespace util
}  // namespace nobeacon
