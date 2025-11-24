// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_WINDOWS_H_
#define NOBEACON_UTIL_WINDOWS_H_

// Define WIN32_LEAN_AND_MEAN to exclude rarely-used services from Windows
// headers. This reduces compilation time and avoids conflicts with winsock
// definitions.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#endif  // NOBEACON_UTIL_WINDOWS_H_
