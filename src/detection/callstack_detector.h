#ifndef NOBEACON_DETECTION_CALLSTACK_DETECTOR_H_
#define NOBEACON_DETECTION_CALLSTACK_DETECTOR_H_

#include <memory>

#include "src/detection/detector.h"

namespace nobeacon {
namespace detection {

// Detects spoofed and unbacked call stacks
// Telemetry: *CallStack
class CallStackDetector : public Detector {
 public:
  CallStackDetector(std::shared_ptr<DetectionService> detection_service,
                    std::shared_ptr<process::ProcessService> process_service);
  ~CallStackDetector() override;

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // TODO: Add private members as needed
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_CALLSTACK_DETECTOR_H_
