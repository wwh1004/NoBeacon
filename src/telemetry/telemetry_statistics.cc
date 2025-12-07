#include "src/telemetry/telemetry_statistics.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <fcntl.h>
#include <io.h>
#include <ws2tcpip.h>

#include <functional>

#include "src/util/logger.h"
#include "src/util/string_utils.h"

namespace nobeacon {
namespace telemetry {

using util::WideToUtf8;

TelemetryStatistics::TelemetryStatistics(
    std::shared_ptr<TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service) {
  // Initialize statistics array
#define REGISTER_STAT(type, freq, func)                     \
  statistics_[static_cast<size_t>(TelemetryType::type)] = { \
    0,                                                      \
    freq,                                                   \
    [this](const TelemetryEvent* event) { func(event); }    \
  }

  REGISTER_STAT(kCreateProcess, 1, PrintCreateProcessEvent);
  REGISTER_STAT(kCreateThread, 100, PrintCreateThreadEvent);
  REGISTER_STAT(kLoadImage, 1, PrintLoadImageEvent);
  REGISTER_STAT(kCpuSampling, 100000, PrintCpuSamplingEvent);
  REGISTER_STAT(kAllocVm, 1, PrintAllocVmEvent);
  REGISTER_STAT(kAllocExecVm, 1, PrintAllocExecVmEvent);
  REGISTER_STAT(kProtectExecVm, 1, PrintProtectExecVmEvent);
  REGISTER_STAT(kMapExecView, 1, PrintMapExecViewEvent);
  REGISTER_STAT(kConnectTcp4, 10, PrintConnectTcp4Event);
  REGISTER_STAT(kQueryDns, 10, PrintQueryDnsEvent);

#undef REGISTER_STAT

  // Register event handler with telemetry service
  telemetry_service_->AddCallback(
      [this](TelemetryEvent* event) { HandleEvent(event); });
}

uint64_t TelemetryStatistics::GetEventCount(TelemetryType type) const {
  std::lock_guard<std::mutex> lock(stats_mu_);
  return statistics_[static_cast<size_t>(type)].count;
}

void TelemetryStatistics::ResetStatistics() {
  std::lock_guard<std::mutex> lock(stats_mu_);
  for (size_t i = 0; i < static_cast<size_t>(TelemetryType::kMax); ++i) {
    statistics_[i].count = 0;
  }
}

void TelemetryStatistics::HandleEvent(TelemetryEvent* event) {
  // Skip DC_START events (data collection start events at trace initialization)
  if (event->is_dc_start) {
    return;
  }

  std::lock_guard<std::mutex> lock(stats_mu_);

  size_t type_index = static_cast<size_t>(event->type);
  EventStatistics& stats = statistics_[type_index];

  stats.count++;

  // Check if we should output this event based on sample frequency
  if (stats.sample_frequency > 0 && stats.count % stats.sample_frequency == 0) {
    if (stats.output_function) {
      stats.output_function(event);
    }
  }
}

void TelemetryStatistics::PrintCreateProcessEvent(const TelemetryEvent* event) {
  const CreateProcessEvent* e = static_cast<const CreateProcessEvent*>(event);
  LOG_TELEMETRY(
      "[CreateProcess #{}] SourcePID: {}, TargetPID: {}, Name: {}, Path: {}, "
      "Cmd: {}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, WideToUtf8(e->process_name),
      WideToUtf8(e->file_path), WideToUtf8(e->command_line));
}

void TelemetryStatistics::PrintCreateThreadEvent(const TelemetryEvent* event) {
  const CreateThreadEvent* e = static_cast<const CreateThreadEvent*>(event);
  LOG_TELEMETRY(
      "[CreateThread #{}] SourcePID: {}, TargetPID: {}, TargetTID: {}, "
      "StartAddr: 0x{:X}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, e->target_thread_id, e->start_address);
}

void TelemetryStatistics::PrintLoadImageEvent(const TelemetryEvent* event) {
  const LoadImageEvent* e = static_cast<const LoadImageEvent*>(event);
  LOG_TELEMETRY(
      "[LoadImage #{}] PID: {}, Base: 0x{:X}, Size: 0x{:X}, Name: {}, Path: {}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->image_base, e->image_size, WideToUtf8(e->image_name),
      WideToUtf8(e->file_path));
}

void TelemetryStatistics::PrintCpuSamplingEvent(const TelemetryEvent* event) {
  const CpuSamplingEvent* e = static_cast<const CpuSamplingEvent*>(event);
  LOG_TELEMETRY("[CpuSampling #{}] TID: {}, IP: 0x{:X}, Count: {}",
                statistics_[static_cast<size_t>(event->type)].count,
                e->source_thread_id, e->ip, e->count);
}

void TelemetryStatistics::PrintAllocVmEvent(const TelemetryEvent* event) {
  const AllocVmEvent* e = static_cast<const AllocVmEvent*>(event);
  LOG_TELEMETRY(
      "[AllocVm #{}] SourcePID: {}, TargetPID: {}, Addr: 0x{:X}, Size: "
      "0x{:X}, IsExec: {}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, e->address, e->size, e->is_exec ? "true" : "false");
}

void TelemetryStatistics::PrintAllocExecVmEvent(const TelemetryEvent* event) {
  const AllocExecVmEvent* e = static_cast<const AllocExecVmEvent*>(event);
  LOG_TELEMETRY(
      "[AllocExecVm #{}] SourcePID: {}, TargetPID: {}, Addr: 0x{:X}, "
      "Size: 0x{:X}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, e->address, e->size);
}

void TelemetryStatistics::PrintProtectExecVmEvent(const TelemetryEvent* event) {
  const ProtectExecVmEvent* e = static_cast<const ProtectExecVmEvent*>(event);
  LOG_TELEMETRY(
      "[ProtectExecVm #{}] SourcePID: {}, TargetPID: {}, Addr: 0x{:X}, "
      "Size: 0x{:X}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, e->address, e->size);
}

void TelemetryStatistics::PrintMapExecViewEvent(const TelemetryEvent* event) {
  const MapExecViewEvent* e = static_cast<const MapExecViewEvent*>(event);
  LOG_TELEMETRY(
      "[MapExecView #{}] SourcePID: {}, TargetPID: {}, Addr: 0x{:X}, "
      "Size: 0x{:X}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->target_process_id, e->address, e->size);
}

void TelemetryStatistics::PrintConnectTcp4Event(const TelemetryEvent* event) {
  const ConnectTcp4Event* e = static_cast<const ConnectTcp4Event*>(event);
  // Convert IPv4 address to dotted notation
  char ip_str[INET_ADDRSTRLEN];
  ::InetNtopA(AF_INET, &e->destination_ip, ip_str, INET_ADDRSTRLEN);
  LOG_TELEMETRY(
      "[ConnectTcp4 #{}] PID: {}, SrcPort: {}, DstIP: {}, DstPort: {}",
      statistics_[static_cast<size_t>(event->type)].count, e->source_process_id,
      e->source_port, ip_str, e->destination_port);
}

void TelemetryStatistics::PrintQueryDnsEvent(const TelemetryEvent* event) {
  const QueryDnsEvent* e = static_cast<const QueryDnsEvent*>(event);

  // Build IPv4 results string
  std::string results;
  for (size_t i = 0; i < 8; ++i) {
    if (e->ipv4_results[i] != 0) {
      if (!results.empty()) {
        results += ", ";
      }
      char ip_str[INET_ADDRSTRLEN];
      if (::InetNtopA(AF_INET, &e->ipv4_results[i], ip_str, INET_ADDRSTRLEN)) {
        results += ip_str;
      }
    }
  }
  if (results.empty()) {
    results = "(none)";
  }

  LOG_TELEMETRY("[QueryDns #{}] PID: {}, TID: {}, Domain: {}, Results: {}",
                statistics_[static_cast<size_t>(event->type)].count,
                e->source_process_id, e->source_thread_id,
                WideToUtf8(e->domain_name), results);
}

}  // namespace telemetry
}  // namespace nobeacon
