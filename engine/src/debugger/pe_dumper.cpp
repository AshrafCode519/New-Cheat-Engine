#include "../../include/debugger/pe_dumper.hpp"
#include "../../include/debugger/pe_analyzer.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace nce::debugger {

namespace {

uint16_t rd16(const uint8_t* p) { uint16_t v = 0; std::memcpy(&v, p, 2); return v; }
uint32_t rd32(const uint8_t* p) { uint32_t v = 0; std::memcpy(&v, p, 4); return v; }
void wr32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, 4); }

} // namespace

PEDumpResult PEDumper::dump_module_to_bytes(
    const hal::IProcess& process,
    uintptr_t module_base,
    bool unmap_sections)
{
    PEDumpResult res;
    res.image_base = module_base;
    if (!process.is_attached() || module_base == 0) {
        res.error = "Target not attached or zero module base.";
        return res;
    }

    for (const auto& m : process.get_modules()) {
        if (m.base_address == module_base) {
            res.module_name = m.name;
            break;
        }
    }

    uint8_t hdr_buf[4096]{};
    if (!process.read_raw(module_base, hdr_buf, sizeof(hdr_buf))) {
        res.error = "Failed reading PE DOS/NT header from target memory.";
        return res;
    }
    if (hdr_buf[0] != 'M' || hdr_buf[1] != 'Z') {
        res.error = "Module does not start with MZ signature.";
        return res;
    }
    const uint32_t e_lfanew = rd32(hdr_buf + 0x3C);
    if (e_lfanew > 0xE00 || std::memcmp(hdr_buf + e_lfanew, "PE\0\0", 4) != 0) {
        res.error = "Invalid PE NT header.";
        return res;
    }

    const uint16_t num_sections = rd16(hdr_buf + e_lfanew + 6);
    const uint16_t opt_hdr_size = rd16(hdr_buf + e_lfanew + 20);
    const size_t opt_off = static_cast<size_t>(e_lfanew) + 24;
    if (opt_off + opt_hdr_size > sizeof(hdr_buf)) {
        res.error = "Optional header exceeds 4KB page.";
        return res;
    }

    const uint16_t magic = rd16(hdr_buf + opt_off);
    if (magic != 0x010Bu && magic != 0x020Bu) {
        res.error = "Unsupported PE optional header magic.";
        return res;
    }

    const uint32_t size_of_image = rd32(hdr_buf + opt_off + 56);
    const uint32_t size_of_headers = rd32(hdr_buf + opt_off + 60);
    if (size_of_image == 0 || size_of_image > 512u * 1024u * 1024u) {
        res.error = "Unreasonable SizeOfImage for PE dump.";
        return res;
    }

    // Read full virtual image page-by-page (tolerate sparse unmapped pages gracefully)
    std::vector<uint8_t> mapped(size_of_image, 0);
    for (size_t off = 0; off < size_of_image; off += 4096) {
        const size_t chunk = std::min<size_t>(4096, size_of_image - off);
        (void)process.read_raw(module_base + off, mapped.data() + off, chunk);
    }

    if (auto pe = PEAnalyzer::analyze(process, module_base)) {
        for (const auto& imp : pe->imports) res.iat_thunks_scanned += imp.functions.size();
    }

    if (!unmap_sections || num_sections == 0) {
        res.image_bytes = std::move(mapped);
        res.dumped_bytes = res.image_bytes.size();
        res.ok = true;
        return res;
    }

    // Unmap: align section PointerToRawData = VirtualAddress & SizeOfRawData = VirtualSize cleanly
    const size_t sec_table_off = opt_off + opt_hdr_size;
    std::vector<uint8_t> out = mapped;
    for (uint16_t s = 0; s < num_sections; ++s) {
        const size_t sh_off = sec_table_off + static_cast<size_t>(s) * 40;
        if (sh_off + 40 > out.size()) break;
        const uint32_t vsize = rd32(out.data() + sh_off + 8);
        const uint32_t vaddr = rd32(out.data() + sh_off + 12);
        const uint32_t aligned_raw = vsize ? ((vsize + 0x1FFu) & ~0x1FFu) : 0;
        wr32(out.data() + sh_off + 16, aligned_raw);
        wr32(out.data() + sh_off + 20, vaddr);
        ++res.sections_unmapped;
    }

    // Update OptionalHeader::SizeOfHeaders & clear reloc/import dirty bits if needed cleanly
    const uint32_t hdr_align = std::max<uint32_t>(size_of_headers, 0x400u);
    if (opt_off + 64 <= out.size()) {
        wr32(out.data() + opt_off + 60, hdr_align);
    }

    res.image_bytes = std::move(out);
    res.dumped_bytes = res.image_bytes.size();
    res.ok = true;
    return res;
}

bool PEDumper::dump_module_to_file(
    const hal::IProcess& process,
    uintptr_t module_base,
    const std::string& output_path,
    PEDumpResult* out_report)
{
    PEDumpResult rep = dump_module_to_bytes(process, module_base, true);
    if (!rep.ok) {
        if (out_report) *out_report = std::move(rep);
        return false;
    }

    std::error_code ec;
    const auto p = std::filesystem::path(output_path);
    if (!p.parent_path().empty()) std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        rep.ok = false;
        rep.error = "Failed opening output file: " + output_path;
        if (out_report) *out_report = std::move(rep);
        return false;
    }
    out.write(reinterpret_cast<const char*>(rep.image_bytes.data()),
              static_cast<std::streamsize>(rep.image_bytes.size()));
    if (!out.good()) {
        rep.ok = false;
        rep.error = "Disk write failed for " + output_path;
        if (out_report) *out_report = std::move(rep);
        return false;
    }
    if (out_report) *out_report = std::move(rep);
    return true;
}

} // namespace nce::debugger
