#ifndef NOBEACON_PROCESS_DETECTION_REASON_H_
#define NOBEACON_PROCESS_DETECTION_REASON_H_

#include <cstddef>

namespace nobeacon {
namespace process {

enum class DetectionReason {
  kEncryptedExecVm,
  kInjectedExecVm,
  kSpoofedCallStack,
  kUnbackedCallStack,
  kMemoryPe,
  kStealthMemoryPe,
  kUntrustedNetworkActivity,
  kMax
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_DETECTION_REASON_H_
