# NoBeacon - AI Coding Instructions

## Project Overview

NoBeacon is a behavioral beacon detection system that uses Windows ETW (Event Tracing for Windows) to detect in-memory evasion techniques used by C2 frameworks (Cobalt Strike, Brute Ratel C4, etc.). It correlates CPU-sampling data with memory-attribute-fluctuation telemetry to pinpoint suspicious memory blocks.

## Architecture

### Three-Layer Service Architecture

```
TelemetryService → ProcessService → DetectionService
     ↓                   ↓                ↓
 ETW Sources      Process Graph       Detectors
```

1. **TelemetryService** (`src/telemetry/`) - Collects raw ETW events via kernel and user sessions
2. **ProcessService** (`src/process/`) - Builds enriched process-relationship graph from telemetry
3. **DetectionService** (`src/detection/`) - Runs detection algorithms using correlated data

### Key Data Flow

- ETW sources emit `TelemetryEvent*` through `TelemetryService::DispatchEvent()`
- Services subscribe via `AddCallback()` returning handles for cleanup
- `ProcessState` tracks per-process memory, injection targets, and detection state
- `ThreatGraph` visualizes suspicious execution flows in DOT format

### Startup Order (Critical)

Services must start in this order (see `main.cc`):
1. Create ETW sessions (kernel + user)
2. Register telemetry sources
3. Start ProcessService (builds initial process graph)
4. Start DetectionService (registers telemetry callbacks)
5. Start TelemetryService (enables ETW providers)

## Code Patterns

### Adding New Telemetry Sources

Inherit from `KernelSource` or `UserSource` (CRTP pattern):

```cpp
class MySource : public etw::KernelSource<MySource, krabs::kernel::some_provider, MyEvent> {
  void OnRawEvent(const EVENT_RECORD& record, const krabs::trace_context& ctx);
  friend class etw::EtwSource<...>;  // Required for CRTP
};
```

### Adding New Detectors

1. Inherit from `Detector` in `src/detection/`
2. Implement `HandleEvent(TelemetryEvent*)` to process events
3. Call `Report(process_state, address, DetectionReason::kYourReason)` on detection (address can be 0 if unknown)
4. Register in `main.cc` via `detection_service->Register()`

### Namespace Convention

All code uses nested namespaces: `nobeacon::{telemetry|process|detection|util}`

### Include Paths

Use project-root-relative paths: `#include "src/telemetry/telemetry_event.h"`

## Build & Development

### Build Requirements

- CMake 3.15+, MSVC with C++20
- Must run as Administrator (manifest enforced)
- PPL (Protected Process Light) optional for `Microsoft-Windows-Threat-Intelligence` events

### Build Commands

```cmd
cmake -B build -S . -G "Visual Studio 17 2022"
cmake --build build --config Release
```

### Runtime Behavior

- Debug builds include `TelemetryStatistics` for monitoring
- Logs to `NoBeacon.log` (main) and `telemetry.log` (events)
- Use `LOG_INFO`, `LOG_DEBUG`, etc. macros from `src/util/logger.h`

## External Dependencies

- **krabsetw**: Microsoft's ETW wrapper (vendored in `krabsetw/`)
- **spdlog**: Logging library (vendored in `spdlog/`)

Do not modify vendored libraries; they are used as-is via `add_subdirectory()`.

## Key Types Reference

| Type | Purpose |
|------|---------|
| `TelemetryEvent` | Base event struct with type, timestamp, process/thread IDs |
| `ProcessState` | Per-process tracking: images, injections, detections |
| `ThreatGraph` | Suspicious execution flow visualization |
| `DetectionReason` | Enum of detection types (encrypted VM, injection, etc.) |
