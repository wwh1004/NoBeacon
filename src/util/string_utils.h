// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_STRING_UTILS_H_
#define NOBEACON_UTIL_STRING_UTILS_H_

#include <string>

namespace nobeacon {
namespace util {

// Converts a wide string (UTF-16) to a UTF-8 string.
std::string WideToUtf8(const std::wstring& wide);

// Converts a UTF-8 string to a wide string (UTF-16).
std::wstring Utf8ToWide(const std::string& utf8);

// Converts an ANSI string to a wide string (UTF-16).
// Uses the system's default ANSI code page.
std::wstring AnsiToWide(const std::string& ansi);

// Converts a wide string (UTF-16) to an ANSI string.
// Uses the system's default ANSI code page.
std::string WideToAnsi(const std::wstring& wide);

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_STRING_UTILS_H_
