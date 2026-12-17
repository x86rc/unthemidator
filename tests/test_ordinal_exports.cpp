#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "helpers/common.hpp"
#include "emulator/c_emulator_ctx.hpp"
#include "pe/pe_structs.hpp"

// c_imports only calls these emulator methods while loading a module from modules/.
// Stubbing them keeps this test independent of unicorn and the rest of the emulator.
namespace {
    uint64_t g_next_dummy_base = 0x180000000;
}

e_architecture c_emulator_ctx::get_arch() const {
    return e_architecture::k_amd64;
}

uc_engine* c_emulator_ctx::get_uc() const {
    return nullptr;
}

uint64_t c_emulator_ctx::map_dummy_module(const std::vector<uint8_t>&, const std::string&) const {
    const auto base = g_next_dummy_base;
    g_next_dummy_base += 0x100000;
    return base;
}

c_emulator_ctx::c_emulator_ctx(c_emulator*, uc_engine* uc, const std::shared_ptr<c_memory_manager>&) : m_uc(uc) {
}

c_emulator_ctx::~c_emulator_ctx() = default;

extern "C" uc_err uc_mem_write(uc_engine*, uint64_t, const void*, uint64_t) {
    return UC_ERR_OK;
}

namespace {
    using namespace unthemidator::pe;

    template <typename T>
    void put(std::vector<uint8_t> &buffer, const size_t offset, const T &value) {
        std::memcpy(buffer.data() + offset, &value, sizeof(T));
    }

    // Builds a PE32+ DLL with ordinals 1..10, where 1 and 8 are ordinal-only,
    // 2 ("NamedExport") and 9 ("Another") are named, and the rest are unused EAT slots.
    std::vector<uint8_t> make_dll_with_ordinal_exports() {
        constexpr uint32_t nt_offset = 0x80;
        constexpr uint32_t text_rva = 0x1000;
        constexpr uint32_t edata_rva = 0x2000;
        constexpr uint32_t raw_size = 0x200;
        constexpr uint32_t text_raw = 0x200;
        constexpr uint32_t edata_raw = 0x400;
        constexpr uint32_t image_size = 0x3000;

        std::vector<uint8_t> edata(raw_size, 0);
        uint64_t cursor = sizeof(s_export_directory);

        const auto functions_offset = cursor;
        cursor += 10 * sizeof(uint32_t);
        const auto names_offset = cursor;
        cursor += 2 * sizeof(uint32_t);
        const auto ordinals_offset = cursor;
        cursor += 2 * sizeof(uint16_t);

        const auto module_name_offset = cursor;
        const std::string module_name = "ordinal_test.dll";
        std::memcpy(edata.data() + cursor, module_name.c_str(), module_name.size() + 1);
        cursor += module_name.size() + 1;

        const auto named_offset = cursor;
        const std::string named = "NamedExport";
        std::memcpy(edata.data() + cursor, named.c_str(), named.size() + 1);
        cursor += named.size() + 1;

        const auto another_offset = cursor;
        const std::string another = "Another";
        std::memcpy(edata.data() + cursor, another.c_str(), another.size() + 1);
        cursor += another.size() + 1;

        const uint32_t eat[10] = {
            text_rva + 0x00, // ordinal 1, no name
            text_rva + 0x10, // ordinal 2, NamedExport
            0, 0, 0, 0, 0,   // ordinals 3..7, unused
            text_rva + 0x20, // ordinal 8, no name
            text_rva + 0x30, // ordinal 9, Another
            0,               // ordinal 10, unused
        };

        for (size_t i = 0; i < 10; ++i) {
            put(edata, functions_offset + i * sizeof(uint32_t), eat[i]);
        }

        put(edata, names_offset + 0 * sizeof(uint32_t), static_cast<uint32_t>(edata_rva + named_offset));
        put(edata, names_offset + 1 * sizeof(uint32_t), static_cast<uint32_t>(edata_rva + another_offset));
        put(edata, ordinals_offset + 0 * sizeof(uint16_t), static_cast<uint16_t>(1));
        put(edata, ordinals_offset + 1 * sizeof(uint16_t), static_cast<uint16_t>(8));

        s_export_directory directory{};
        directory.name = edata_rva + static_cast<uint32_t>(module_name_offset);
        directory.base = 1;
        directory.number_of_functions = 10;
        directory.number_of_names = 2;
        directory.address_of_functions = edata_rva + static_cast<uint32_t>(functions_offset);
        directory.address_of_names = edata_rva + static_cast<uint32_t>(names_offset);
        directory.address_of_name_ordinals = edata_rva + static_cast<uint32_t>(ordinals_offset);
        put(edata, 0, directory);

        std::vector<uint8_t> file(0x600, 0);
        std::fill(file.begin() + text_raw, file.begin() + text_raw + raw_size, static_cast<uint8_t>(0xCC));
        std::copy(edata.begin(), edata.end(), file.begin() + edata_raw);

        s_dos_header dos{};
        dos.e_magic = k_dos_magic;
        dos.e_lfanew = nt_offset;
        put(file, 0, dos);

        s_nt_headers_64 nt{};
        nt.signature = k_nt_signature;
        nt.file_header.machine = k_machine_amd64;
        nt.file_header.number_of_sections = 2;
        nt.file_header.size_of_optional_header = sizeof(s_optional_header_64);
        nt.file_header.characteristics = 0x0002 | 0x0020 | 0x2000;
        nt.optional_header.magic = k_optional_magic_pe32_plus;
        nt.optional_header.image_base = 0x180000000;
        nt.optional_header.section_alignment = 0x1000;
        nt.optional_header.file_alignment = 0x200;
        nt.optional_header.size_of_image = image_size;
        nt.optional_header.size_of_headers = 0x200;
        nt.optional_header.number_of_rva_and_sizes = k_num_data_directories;
        nt.optional_header.data_directory[k_directory_entry_export] = {
            .virtual_address = edata_rva,
            .size = static_cast<uint32_t>(cursor),
        };
        put(file, nt_offset, nt);

        s_section_header text_section{};
        std::memcpy(text_section.name, ".text", 5);
        text_section.virtual_size = raw_size;
        text_section.virtual_address = text_rva;
        text_section.size_of_raw_data = raw_size;
        text_section.pointer_to_raw_data = text_raw;
        text_section.characteristics = 0x60000020;

        s_section_header edata_section{};
        std::memcpy(edata_section.name, ".edata", 6);
        edata_section.virtual_size = static_cast<uint32_t>(cursor);
        edata_section.virtual_address = edata_rva;
        edata_section.size_of_raw_data = raw_size;
        edata_section.pointer_to_raw_data = edata_raw;
        edata_section.characteristics = 0x40000040;

        const auto sections_offset = nt_offset + sizeof(s_nt_headers_64);
        put(file, sections_offset, text_section);
        put(file, sections_offset + sizeof(s_section_header), edata_section);

        return file;
    }
}

int main() {
    std::filesystem::create_directories("modules");

    const auto image = make_dll_with_ordinal_exports();
    {
        std::ofstream file("modules/ordinal_test.dll", std::ios::binary);
        file.write(reinterpret_cast<const char*>(image.data()), static_cast<std::streamsize>(image.size()));
    }

    c_emulator_ctx ctx(nullptr, nullptr, nullptr);
    c_imports imports(&ctx);

    const auto module_base = imports.load_module("ordinal_test.dll");

    int failures = 0;
    const auto check = [&](const bool ok, const char *what) {
        std::cout << (ok ? "PASS: " : "FAIL: ") << what << '\n';
        if (!ok) {
            ++failures;
        }
    };

    check(module_base != 0, "custom module loaded");

    const auto ordinal_1 = imports.resolve_import(module_base, static_cast<uint16_t>(1));
    const auto ordinal_2 = imports.resolve_import(module_base, static_cast<uint16_t>(2));
    const auto ordinal_8 = imports.resolve_import(module_base, static_cast<uint16_t>(8));
    const auto ordinal_9 = imports.resolve_import(module_base, static_cast<uint16_t>(9));
    const auto named = imports.resolve_import(module_base, "NamedExport");
    const auto another = imports.resolve_import(module_base, "Another");

    check(ordinal_1 != 0, "ordinal-only export #1 resolves");
    check(ordinal_8 != 0, "ordinal-only export #8 resolves");
    check(ordinal_1 != ordinal_8, "ordinal-only exports resolve to distinct addresses");
    check(imports.resolve_import(module_base, "8") == ordinal_8, "ordinal import by decimal name matches ordinal lookup");
    check(named != 0 && ordinal_2 == named, "named export resolves by name and ordinal");
    check(another != 0 && ordinal_9 == another, "second named export resolves by name and ordinal");
    check(ordinal_8 != named && ordinal_8 != another, "ordinal-only exports do not collide with named ones");
    check(imports.resolve_import(module_base, static_cast<uint16_t>(5)) == 0, "unused EAT slot does not resolve");

    const auto *info = imports.find_import_by_address(ordinal_8);
    check(info && info->m_ordinal == 8 && info->m_name.empty() && info->m_module == "ordinal_test.dll",
        "find_import_by_address reports ordinal 8 as unnamed");

    if (failures) {
        std::cerr << failures << " check(s) failed\n";
        return 1;
    }

    std::cout << "all checks passed\n";
    return 0;
}
