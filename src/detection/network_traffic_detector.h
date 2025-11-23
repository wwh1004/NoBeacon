#ifndef NOBEACON_DETECTION_NETWORK_TRAFFIC_DETECTOR_H_
#define NOBEACON_DETECTION_NETWORK_TRAFFIC_DETECTOR_H_

#include <memory>

#include "src/detection/detector.h"

namespace nobeacon {
namespace detection {

// Detects untrusted network activity
// Telemetry: ConnectTcp4, QueryDNS
class NetworkTrafficDetector : public Detector {
 public:
  NetworkTrafficDetector(
      std::shared_ptr<DetectionService> detection_service,
      std::shared_ptr<process::ProcessService> process_service);
  ~NetworkTrafficDetector() override;

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // TODO: Add private members as needed
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_NETWORK_TRAFFIC_DETECTOR_H_
