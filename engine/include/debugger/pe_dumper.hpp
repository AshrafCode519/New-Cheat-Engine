#pragma once

#include "../hal/process.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace nce::debugger {

struct PEDumpResult {
    bool ok{false};
    std::string module_name;
    uintptr_t image_base{0};
    size_t dumped_bytes{0};
    size_t sections_unmapped{0};
    size_t iat_thunks_scanned{0};
    std::vector<uint8_t> image_bytes;
    std::string error;
};

// Reconstructs a clean disk-aligned PE32/PE32+ binary from a mapped live module in RAM
// (fixing section FileOffsets/VirtualSizes & scanning active IAT thunks).
class PEDumper {
public:
    [[nodiscard]] static PEDumpResult dump_module_to_bytes(
        const hal::IProcess& process,
        uintptr_t module_base,
        bool unmap_sections = true);

    static bool dump_module_to_file(
        const hal::IProcess& process,
        uintptr_t module_base,
        const std::string& output_path,
        PEDumpResult* out_report = nullptr);
};

} // namespace nce::debugger
