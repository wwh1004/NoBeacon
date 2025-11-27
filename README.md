
# Background
C2 frameworks (such as Cobalt Strike, Brute Ratel C4, etc.) exploit in-memory evasion techniques, e.g., process injection, reflective loading, module stomping, sleep obfuscation, and call-stack spoofing, to bypass file and memory based scanning defenses effectually. 

In recent years, in-memory evasion techniques have proliferated, while detection methodologies remain scarce. This situation leaves defenders with constant headaches, making it urgent to develop an innovative approach that can detect such in-memory evasion techniques at the principle level.


# Methodology
We use Windows ETW providers: `Windows Kernel Trace` and `Microsoft-Windows-Threat-Intelligence` as our telemetry source.

First, we use `ProcessService` to build an **Enriched Process-relationship Graph** from process-creation and local/remote memory allocation events:
![enriched process-relationship graph](./docs/enriched_process-relationship_graph.png)

Next, we use `DetectionService` to pinpoint suspicious memory blocks by correlating CPU-sampling data with memory-attribute-fluctuation telemetry：
![suspicious memory block detect](./docs/suspicious_memory_block_detect.png)

Finally, we use `TraceService` to apply a back-tracing algorithm on the Enriched Process-relationship Graph: 

> NODE (VM)  --ALLOCVM_REMOTE (high-priority) / ALLOCVM_LOCAL (low-priority)--> NODE (Process)  --ProcessCreate-->  NODE (Process)

to extract the Suspicious Execution-flow Subgraph :
![suspicious execution-flow subgraph](./docs/suspicious_execution-flow_subgraph.png)


# Usage
Todo
