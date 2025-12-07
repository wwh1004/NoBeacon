#include "src/detection/detector.h"

#include "src/detection/detection_reason.h"
#include "src/detection/detection_service.h"
#include "src/process/process_state.h"

namespace nobeacon {
namespace detection {

bool Detector::OnRegister(
    std::weak_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service) {
  detection_service_ = detection_service;
  process_service_ = process_service;
  return true;
}

bool Detector::Start() { return true; }

bool Detector::Stop() { return true; }

void Detector::Report(std::shared_ptr<process::ProcessState> process,
                      uint64_t address, DetectionReason reason) {
  auto detection_service = detection_service_.lock();
  if (detection_service) {
    detection_service->Report(process, address, reason);
  }
}

}  // namespace detection
}  // namespace nobeacon
