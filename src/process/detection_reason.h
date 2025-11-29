#ifndef NOBEACON_PROCESS_DETECTION_REASON_H_
#define NOBEACON_PROCESS_DETECTION_REASON_H_

#include <cstddef>

namespace nobeacon {
namespace detection {

enum class DetectionReason {
  kEncryptedExecVm,
  kNoExecVm,
  kInjectedExecVm,
  kSpoofedCallStack,
  kUnbackedCallStack,
  kMemoryPe,
  kStealthMemoryPe,
  kUntrustedNetworkActivity,
  kMax
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_DETECTION_REASON_H_
