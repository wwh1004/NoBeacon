#include "src/detection/detector.h"

#include "src/detection/detection_service.h"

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

}  // namespace detection
}  // namespace nobeacon
