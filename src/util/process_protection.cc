// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/process_protection.h"

#include <winternl.h>

#include "src/util/logger.h"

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

// PROCESS_BASIC_INFORMATION structure
typedef struct _PROCESS_BASIC_INFORMATION {
  PVOID Reserved1;
  PVOID PebBaseAddress;
  PVOID Reserved2[2];
  ULONG_PTR UniqueProcessId;
  PVOID Reserved3;
} PROCESS_BASIC_INFORMATION;

// ProcessProtectionInformation class
constexpr ULONG ProcessProtectionInformation = 61;

bool ProcessProtection::IsProtectedProcess() {
  HANDLE process_handle = ::GetCurrentProcess();
  
  PS_PROTECTION protection = {};
  ULONG return_length = 0;

  // Query process protection information
  NTSTATUS status = ::NtQueryInformationProcess(
      process_handle,
      static_cast<PROCESSINFOCLASS>(ProcessProtectionInformation),
      &protection,
      sizeof(protection),
      &return_length);

  if (status != 0) {
    LOG_DEBUG("NtQueryInformationProcess failed with status: 0x{:08X}", 
              static_cast<unsigned int>(status));
    return false;
  }

  // Check if process is PPL (Protected Process Light)
  bool is_ppl = (protection.Type == PsProtectedTypeProtectedLight ||
                 protection.Type == PsProtectedTypeProtected);

  if (is_ppl) {
    LOG_INFO("Current process is Protected Process Light (PPL)");
    LOG_DEBUG("Protection Level: Type={}, Signer={}, Audit={}", 
              protection.Type, protection.Signer, protection.Audit);
  } else {
    LOG_DEBUG("Current process is NOT protected (Type={})", protection.Type);
  }

  return is_ppl;
}

bool ProcessProtection::EnableProtectedProcess() {
  // TODO: Implement PPL enablement
  // PPL can only be enabled during process creation via:
  // 1. Signed ELAM (Early Launch Anti-Malware) driver
  // 2. Bootstart driver with proper signature
  // 3. Process creation with PROCESS_CREATION_MITIGATION_POLICY_PROTECTION_LEVEL_*
  //
  // Runtime enablement is not supported by Windows kernel.
  // This would require kernel-mode driver with proper signing.

  return false;
}

}  // namespace util
}  // namespace nobeacon
