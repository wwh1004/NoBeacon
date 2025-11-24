// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_WINDOWS_PRIVILEGE_H_
#define NOBEACON_UTIL_WINDOWS_PRIVILEGE_H_

#include "src/util/windows.h"

namespace nobeacon {
namespace util {

// Enables the specified privilege for the current process token.
// Returns true on success (privilege enabled), false otherwise.
// Example: EnablePrivilege(SE_SYSTEM_PROFILE_NAME)
bool EnablePrivilege(LPCWSTR privilege_name) noexcept;

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_WINDOWS_PRIVILEGE_H_
