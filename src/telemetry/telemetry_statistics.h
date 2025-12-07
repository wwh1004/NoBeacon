#ifndef NOBEACON_TELEMETRY_TELEMETRY_STATISTICS_H_
#define NOBEACON_TELEMETRY_TELEMETRY_STATISTICS_H_

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>

#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_service.h"

namespace nobeacon {
namespace telemetry {

struct EventStatistics {
  uint64_t count;
  uint64_t sample_frequency;
  std::function<void(const TelemetryEvent*)> output_function;
};

class TelemetryStatistics {
 public:
  explicit TelemetryStatistics(
      std::shared_ptr<TelemetryService> telemetry_service);

  uint64_t GetEventCount(TelemetryType type) const;
  void ResetStatistics();

 private:
  void HandleEvent(TelemetryEvent* event);
  void PrintCreateProcessEvent(const TelemetryEvent* event);
  void PrintCreateThreadEvent(const TelemetryEvent* event);
  void PrintLoadImageEvent(const TelemetryEvent* event);
  void PrintCpuSamplingEvent(const TelemetryEvent* event);
  void PrintAllocVmEvent(const TelemetryEvent* event);
  void PrintAllocExecVmEvent(const TelemetryEvent* event);
  void PrintProtectExecVmEvent(const TelemetryEvent* event);
  void PrintMapExecViewEvent(const TelemetryEvent* event);
  void PrintConnectTcp4Event(const TelemetryEvent* event);
  void PrintQueryDnsEvent(const TelemetryEvent* event);

  std::shared_ptr<TelemetryService> telemetry_service_;
  mutable std::mutex stats_mu_;
  EventStatistics statistics_[static_cast<size_t>(TelemetryType::kMax)];
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_TELEMETRY_STATISTICS_H_
