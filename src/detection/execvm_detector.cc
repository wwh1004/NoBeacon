#include "src/detection/execvm_detector.h"

namespace nobeacon {
namespace detection {

ExecVmDetector::ExecVmDetector(
    std::shared_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service)
    : Detector(detection_service, process_service) {}

ExecVmDetector::~ExecVmDetector() { Stop(); }

bool ExecVmDetector::Start() {
  // Start worker thread
  worker_ = std::thread(&ExecVmDetector::Worker, this);
  return true;
}

bool ExecVmDetector::Stop() {
  queue_.stop();
  if (worker_.joinable()) {
    worker_.join();
  }
  return true;
}

void ExecVmDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Parse CPU sampling events and enqueue (pid, ip) pairs
}

void ExecVmDetector::Worker() {
  // TODO: Process queued items and check for encrypted memory
}

bool ExecVmDetector::IsEncryptedMemory(uint32_t pid, uint64_t address) {
  // TODO: Check if entropy >= 7.0
  return false;
}

}  // namespace detection
}  // namespace nobeacon
