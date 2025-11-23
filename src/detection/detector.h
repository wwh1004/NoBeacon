#ifndef NOBEACON_DETECTION_DETECTOR_H_
#define NOBEACON_DETECTION_DETECTOR_H_

#include <memory>

#include "src/detection/detection_service.h"
#include "src/process/process_service.h"
#include "src/telemetry/telemetry_event.h"

namespace nobeacon {
namespace detection {

class Detector {
 public:
  Detector(std::shared_ptr<DetectionService> detection_service,
           std::shared_ptr<process::ProcessService> process_service);
  virtual ~Detector();

  // Disable copy and move operations
  Detector(const Detector&) = delete;
  Detector& operator=(const Detector&) = delete;
  Detector(Detector&&) = delete;
  Detector& operator=(Detector&&) = delete;

  // Starts the detector
  virtual bool Start() = 0;

  // Stops the detector
  virtual bool Stop() = 0;

 protected:
  friend class DetectionService;

  // Handles telemetry events
  virtual void HandleEvent(telemetry::TelemetryEvent* event) = 0;

  std::shared_ptr<DetectionService> detection_service_;
  std::shared_ptr<process::ProcessService> process_service_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_DETECTOR_H_
