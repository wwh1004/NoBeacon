#include "src/telemetry/telemetry_statistics.h"

#include <fcntl.h>
#include <io.h>
#include <ws2tcpip.h>

#include <functional>
#include <iostream>

namespace nobeacon {
namespace telemetry {

TelemetryStatistics::TelemetryStatistics(
    std::shared_ptr<TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service) {
  // Initialize statistics array
#define REGISTER_STAT(type, freq, func)                     \
  statistics_[static_cast<size_t>(TelemetryType::type)] = { \
      0, freq,                                              \
      std::bind(&TelemetryStatistics::func, this, std::placeholders::_1)}

  REGISTER_STAT(kCreateProcess, 10, PrintCreateProcessEvent);
  REGISTER_STAT(kCreateThread, 100, PrintCreateThreadEvent);
  REGISTER_STAT(kLoadImage, 100, PrintLoadImageEvent);
  REGISTER_STAT(kCpuSampling, 100000, PrintCpuSamplingEvent);
  REGISTER_STAT(kAllocExecVm, 1, PrintAllocExecVmEvent);
  REGISTER_STAT(kProtectExecVm, 1, PrintProtectExecVmEvent);
  REGISTER_STAT(kMapExecView, 1, PrintMapExecViewEvent);
  REGISTER_STAT(kConnectTcp4, 10, PrintConnectTcp4Event);
  REGISTER_STAT(kQueryDns, 10, PrintQueryDnsEvent);

#undef REGISTER_STAT

  // Register event handler with telemetry service
  telemetry_service_->AddCallback(std::bind(&TelemetryStatistics::HandleEvent,
                                            this, std::placeholders::_1));
}

TelemetryStatistics::~TelemetryStatistics() {}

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
  std::wcout << L"[CreateProcess #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] SourcePID: " << e->source_process_id << L", TargetPID: "
             << e->target_process_id;

  if (!e->process_name.empty()) {
    std::wcout << L", Name: " << e->process_name;
  }

  if (!e->file_path.empty()) {
    std::wcout << L", Path: " << e->file_path;
  }

  if (!e->command_line.empty()) {
    std::wcout << L", Cmd: " << e->command_line;
  }

  std::wcout << std::endl;
}

void TelemetryStatistics::PrintCreateThreadEvent(const TelemetryEvent* event) {
  const CreateThreadEvent* e = static_cast<const CreateThreadEvent*>(event);
  std::wcout << L"[CreateThread #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] SourceTID: " << e->source_thread_id << L", TargetPID: "
             << e->target_process_id << L", TargetTID: " << e->target_thread_id
             << L", StartAddr: 0x" << std::hex << e->start_address << std::dec
             << std::endl;
}

void TelemetryStatistics::PrintLoadImageEvent(const TelemetryEvent* event) {
  const LoadImageEvent* e = static_cast<const LoadImageEvent*>(event);
  std::wcout << L"[LoadImage #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] PID: " << e->source_process_id << L", Base: 0x" << std::hex
             << e->image_base << std::dec << L", Size: " << e->image_size
             << L", Name: " << e->image_name << L", Path: " << e->file_path
             << std::endl;
}

void TelemetryStatistics::PrintCpuSamplingEvent(const TelemetryEvent* event) {
  const CpuSamplingEvent* e = static_cast<const CpuSamplingEvent*>(event);
  std::wcout << L"[CpuSampling #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] TID: " << e->source_thread_id << L", IP: 0x" << std::hex
             << e->ip << std::dec << L", Count: " << e->count << std::endl;
}

void TelemetryStatistics::PrintAllocExecVmEvent(const TelemetryEvent* event) {
  const AllocExecVmEvent* e = static_cast<const AllocExecVmEvent*>(event);
  std::wcout << L"[AllocExecVm #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] SourcePID: " << e->source_process_id << L", TargetPID: "
             << e->target_process_id << L", Addr: 0x" << std::hex << e->address
             << std::dec << L", Size: " << e->size << std::endl;
}

void TelemetryStatistics::PrintProtectExecVmEvent(const TelemetryEvent* event) {
  const ProtectExecVmEvent* e = static_cast<const ProtectExecVmEvent*>(event);
  std::wcout << L"[ProtectExecVm #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] SourcePID: " << e->source_process_id << L", TargetPID: "
             << e->target_process_id << L", Addr: 0x" << std::hex << e->address
             << std::dec << L", Size: " << e->size << std::endl;
}

void TelemetryStatistics::PrintMapExecViewEvent(const TelemetryEvent* event) {
  const MapExecViewEvent* e = static_cast<const MapExecViewEvent*>(event);
  std::wcout << L"[MapExecView #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] SourcePID: " << e->source_process_id << L", TargetPID: "
             << e->target_process_id << L", Addr: 0x" << std::hex << e->address
             << std::dec << L", Size: " << e->size << std::endl;
}

void TelemetryStatistics::PrintConnectTcp4Event(const TelemetryEvent* event) {
  const ConnectTcp4Event* e = static_cast<const ConnectTcp4Event*>(event);
  std::wcout << L"[ConnectTcp4 #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] PID: " << e->source_process_id << L", SrcPort: "
             << e->source_port << L", DstIP: " << e->destination_ip
             << L", DstPort: " << e->destination_port << std::endl;
}

void TelemetryStatistics::PrintQueryDnsEvent(const TelemetryEvent* event) {
  const QueryDnsEvent* e = static_cast<const QueryDnsEvent*>(event);
  std::wcout << L"[QueryDns #"
             << statistics_[static_cast<size_t>(event->type)].count
             << L"] PID: " << e->source_process_id << L", TID: "
             << e->source_thread_id << L", Domain: " << e->domain_name;

  // Print IPv4 results
  bool has_results = false;
  std::wcout << L", Results: ";
  for (size_t i = 0; i < 8; ++i) {
    if (e->ipv4_results[i] != 0) {
      if (has_results) {
        std::wcout << L", ";
      }
      // Convert IPv4 address to dotted notation using InetNtopW
      wchar_t ip_str[INET_ADDRSTRLEN];
      if (::InetNtopW(AF_INET, &e->ipv4_results[i], ip_str, INET_ADDRSTRLEN)) {
        std::wcout << ip_str;
        has_results = true;
      }
    }
  }

  if (!has_results) {
    std::wcout << L"(none)";
  }

  std::wcout << std::endl;
}

}  // namespace telemetry
}  // namespace nobeacon
