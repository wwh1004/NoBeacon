#include "src/detection/detection_service.h"

#include <filesystem>
#include <fstream>
#include <regex>

#include "src/detection/detector.h"
#include "src/util/logger.h"

namespace nobeacon {
namespace detection {

DetectionService::DetectionService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service,
    std::shared_ptr<process::ProcessService> process_service)
    : telemetry_service_(telemetry_service),
      process_service_(process_service) {}

void DetectionService::Register(
    std::unique_ptr<Detector> detector,
    std::shared_ptr<process::ProcessService> process_service) {
  if (!detector) {
    return;
  }

  // Register the service with the detector before transferring ownership.
  detector->OnRegister(weak_from_this(), process_service);

  // Transfer ownership to the service.
  detectors_.push_back(std::move(detector));
}

bool DetectionService::Start() {
  // Register callback with TelemetryService
  callback_handle_ = telemetry_service_->AddCallback(
      [this](telemetry::TelemetryEvent* event) { HandleEvent(event); });

  // Start all detectors
  for (auto& detector : detectors_) {
    if (!detector->Start()) {
      return false;
    }
  }
  return true;
}

bool DetectionService::Stop() {
  // Remove callback from TelemetryService
  if (callback_handle_) {
    telemetry_service_->RemoveCallback(callback_handle_);
    callback_handle_ = 0;
  }

  // Stop all detectors
  bool all_stopped = true;
  for (auto& detector : detectors_) {
    if (!detector->Stop()) {
      all_stopped = false;
    }
  }
  return all_stopped;
}

void DetectionService::HandleEvent(telemetry::TelemetryEvent* event) {
  // Dispatch event to all registered detectors
  for (auto& detector : detectors_) {
    detector->HandleEvent(event);
  }
}

void DetectionService::Report(std::shared_ptr<process::ProcessState> process,
                              DetectionReason reason) {
  {
    std::lock_guard<std::mutex> lock(process->state_mu);

    // Mark the detection in the process state
    process->detections[static_cast<size_t>(reason)] = true;

    // TODO: Also mark as threat for the injected processes
    if (reason == DetectionReason::kEncryptedExecVm ||
        reason == DetectionReason::kNoExecVm) {
      process->is_threat = true;
      process_service_->GetGraph().SetTraceLevel(process->node_id,
                                                 process::TraceLevel::kThreat);
    }
  }

  // Get threat graph DOT content from ProcessService
  process::TraceGraph& graph = process_service_->GetGraph();
  auto threat_graph = graph.CreateThreatGraph();
  std::string dot_content = threat_graph->ToDot();

  // Create threats directory if it doesn't exist
  std::filesystem::path threats_dir = "threats";
  std::filesystem::create_directories(threats_dir);

  // Find the next available file number
  int max_number = 0;
  std::regex pattern(R"(graph(\d+)\.dot)");

  try {
    for (const auto& entry : std::filesystem::directory_iterator(threats_dir)) {
      if (entry.is_regular_file()) {
        std::string filename = entry.path().filename().string();
        std::smatch match;
        if (std::regex_match(filename, match, pattern)) {
          int num = std::stoi(match[1].str());
          if (num > max_number) {
            max_number = num;
          }
        }
      }
    }
  } catch (const std::filesystem::filesystem_error&) {
    // Directory might not exist yet or is empty
  }

  // Generate filename with next number
  int next_number = max_number + 1;
  std::filesystem::path output_path =
      threats_dir / ("graph" + std::to_string(next_number) + ".dot");

  // Write DOT content to file
  std::ofstream outfile(output_path);
  if (!outfile) {
    LOG_ERROR("Failed to open file for writing: {}", output_path.string());
    return;
  }

  outfile << dot_content;
  outfile.close();

  LOG_INFO("Threat graph saved to: {}", output_path.string());
}

}  // namespace detection
}  // namespace nobeacon
