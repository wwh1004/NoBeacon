#include "src/detection/detector.h"

namespace nobeacon {
namespace detection {

Detector::Detector(std::shared_ptr<DetectionService> detection_service,
                   std::shared_ptr<process::ProcessService> process_service)
    : detection_service_(detection_service),
      process_service_(process_service) {}

Detector::~Detector() {}

}  // namespace detection
}  // namespace nobeacon
