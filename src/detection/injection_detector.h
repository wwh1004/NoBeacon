#ifndef NOBEACON_DETECTION_INJECTION_DETECTOR_H_
#define NOBEACON_DETECTION_INJECTION_DETECTOR_H_

#include <memory>

#include "src/detection/detector.h"

namespace nobeacon {
namespace detection {

// Detects memory injection through VirtualAllocEx, VirtualProtectEx, and MapViewOfFile
// Telemetry: AllocExecVm, ProtectExecVm, MapExecVm
class InjectionDetector : public Detector {
 public:
  InjectionDetector(std::shared_ptr<DetectionService> detection_service,
                    std::shared_ptr<process::ProcessService> process_service);
  ~InjectionDetector() override;

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // TODO: Add private members as needed
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_INJECTION_DETECTOR_H_
