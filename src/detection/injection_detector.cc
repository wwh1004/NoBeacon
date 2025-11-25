#include "src/detection/injection_detector.h"

namespace nobeacon {
namespace detection {

void InjectionDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Handle AllocExecVm, ProtectExecVm, MapExecVm events
}

}  // namespace detection
}  // namespace nobeacon
