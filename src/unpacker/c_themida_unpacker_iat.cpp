// IAT recovery by table content (the method Magicmida uses).
//
// The old recovery path trusted the pointers Themida writes while it unpacks. That names
// only the imports the shell happens to bind: when the original table is virtualised, its
// slots keep the value the packer gave them - a pointer to a wrapper inside the protected
// image - and no write ever marks them. Looking at the table itself instead finds every
// entry, wherever the table is:
//
//   * an entry points either to the entry point of an export of a module loaded in the
//     emulator, or to such an address through an import stub in the unpacked image;
//   * the table is found from a slot reached from code (an indirect call through it) or
//     from a slot known to be bound, and grown over neighbouring valid entries;
//   * a slot whose value has to be run to be named is resolved by recover_import.
#include "c_themida_unpacker.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <ranges>
#include <unordered_set>

#include "../emulator/c_emulator_ctx.hpp"
#include "../emulator/c_imports.hpp"
#include "../memory/c_memory_manager.hpp"
#include "../pe/c_pe_image.hpp"
#include "../pe/pe_structs.hpp"

#undef min
#undef max

namespace {
    constexpr uint64_t k_page_size = 0x1000;

    // linkers leave one empty entry between the per-module runs of a table; a longer gap of
    // zeros means the table ended
    constexpr uint64_t k_max_iat_zeros = 8;

    // how far from the startup entry indirect calls through the table are searched for
    constexpr size_t k_entry_scan_size = 0x2000;

    // without any reference to the table, a bare content scan only trusts runs of this length
    constexpr size_t k_min_api_run = 8;
}

std::vector<uint8_t> c_themida_unpacker::read_memory_range(const uint64_t address, const size_t size) const {
    std::vector<uint8_t> bytes(size);

    if (uc_mem_read(m_emulator_ctx->get_uc(), address, bytes.data(), size) == UC_ERR_OK) {
        return bytes;
    }

    // the range crosses unreserved memory: read page by page, keeping absent pages zeroed
    for (size_t offset = 0; offset < size; offset += k_page_size) {
        const auto chunk = std::min(k_page_size, size - offset);
        uc_mem_read(m_emulator_ctx->get_uc(), address + offset, bytes.data() + offset, chunk);
    }

    return bytes;
}

uint64_t c_themida_unpacker::read_iat_slot(const uint64_t address) const {
    const auto value = m_pe_image->get_ptr_size() == 4 ?
        std::optional<uint64_t>(m_emulator_ctx->read<uint32_t>(address)) :
        m_emulator_ctx->read<uint64_t>(address);

    return value ? *value : 0;
}

bool c_themida_unpacker::is_api_entry_address(const uint64_t address) const {
    return address != 0 && m_emulator_ctx->get_imports()->find_import_by_address(address) != nullptr;
}

bool c_themida_unpacker::is_import_stub_address(const uint64_t address) const {
    const auto image_base = m_memory_manager->get_image_base();

    if (address < image_base || address >= image_base + m_memory_manager->get_image_size() ||
        !m_pe_image->is_rva_in_executable_section(address - image_base)) {
        //
        return false;
    }

    // Themida puts a stub that reaches the real API when executed in front of most of them;
    // such a value is an import too, it just has to be run to be named. Only the beginning of
    // a jump or a push counts, because that is all a stub ever is: without this, the pointers
    // of an import lookup table (which are RVAs of this very image in a packed file) would be
    // taken for stubs sitting in the code section their RVA lands in
    const auto first = m_emulator_ctx->read<uint8_t>(address);

    if (!first) {
        return false;
    }

    const size_t opcode_offset = m_pe_image->is_x64() && (*first & 0xF0) == 0x40 ? 1 : 0;
    const auto opcode = m_emulator_ctx->read<uint8_t>(address + opcode_offset);

    if (!opcode) {
        return false;
    }

    if (*opcode == 0xE9 || *opcode == 0xEB || *opcode == 0x68 || *opcode == 0x6A ||
        (*opcode >= 0x50 && *opcode <= 0x57)) {
        //
        return true;
    }

    // jmp [address], the other way a stub can hand over to an import: the /4 opcode extension
    // with a modrm that does not select a register operand (mod != 3)
    const auto modrm = m_emulator_ctx->read<uint8_t>(address + opcode_offset + 1);
    return *opcode == 0xFF && modrm && (*modrm & 0xC7) == 0x25;
}

bool c_themida_unpacker::is_iat_slot(const uint64_t address) const {
    const auto ptr_size = m_pe_image->get_ptr_size();
    const auto image_base = m_memory_manager->get_image_base();

    // the table itself is never code, and its entries are always pointer-aligned
    if (address < image_base + m_pe_image->get_size_of_headers() || (address - image_base) % ptr_size != 0 ||
        address + ptr_size > image_base + m_memory_manager->get_image_size() ||
        m_pe_image->is_rva_in_executable_section(address - image_base)) {
        //
        return false;
    }

    const auto value = read_iat_slot(address);
    return is_api_entry_address(value) || is_import_stub_address(value);
}

std::vector<uint64_t> c_themida_unpacker::find_iat_reference_slots() const {
    const auto ptr_size = m_pe_image->get_ptr_size();
    const auto image_base = m_memory_manager->get_image_base();
    const auto image_end = image_base + m_memory_manager->get_image_size();

    std::vector<uint64_t> slots;

    // calls and jumps through memory (FF /2 and FF /4 with a disp32) are how a program uses
    // its import table, so the one near the startup entry is the one the program imports in
    const auto code = read_memory_range(m_real_entry_address, k_entry_scan_size);

    for (size_t i = 0; i + 6 <= code.size(); ++i) {
        // mod=00, r/m=101 selects a disp32 operand; the reg field separates call from jmp
        if (code[i] != 0xFF || (code[i + 1] & 0xC7) != 0x15) {
            continue;
        }

        uint32_t displacement = 0;
        std::memcpy(&displacement, code.data() + i + 2, sizeof(displacement));

        const auto site = m_real_entry_address + i;
        const auto slot = m_pe_image->is_x64() ?
            site + 6 + static_cast<uint64_t>(static_cast<int32_t>(displacement)) :
            static_cast<uint64_t>(displacement);

        if (slot < image_base + m_pe_image->get_size_of_headers() || slot + ptr_size > image_end ||
            (slot - image_base) % ptr_size != 0 || !is_api_entry_address(read_iat_slot(slot))) {
            //
            continue;
        }

        slots.push_back(slot);
    }

    return slots;
}

std::vector<uint64_t> c_themida_unpacker::find_bound_iat_slots() const {
    std::vector<uint64_t> slots;

    const auto add = [this, &slots](const uint64_t address) {
        if (is_iat_slot(address) && is_api_entry_address(read_iat_slot(address))) {
            slots.push_back(address);
        }
    };

    // pointers the Themida runtime wrote while it unpacked the image
    for (const auto address: m_updated_pointers | std::views::keys) {
        add(address);
    }

    // slots bound before the shell started running, given they still hold what was written
    // there; they are not necessarily next to the entries the shell uses (it moves the table)
    const auto image_base = m_memory_manager->get_image_base();

    for (const auto &slot: m_pe_image->get_import_slots()) {
        add(slot.m_slot_va - m_pe_image->get_image_base() + image_base);
    }

    return slots;
}

std::vector<uint64_t> c_themida_unpacker::scan_api_address_runs() const {
    const auto ptr_size = m_pe_image->get_ptr_size();
    const auto image_base = m_memory_manager->get_image_base();

    std::vector<uint64_t> slots;

    // nothing but an import table holds that many pointers into the loaded modules, and it
    // always sits in writable data; used only when nothing points at the table
    for (const auto &section: m_pe_image->get_sections()) {
        if (!(section.characteristics & unthemidator::pe::k_scn_mem_write) ||
            section.characteristics & unthemidator::pe::k_scn_mem_execute ||
            section.virtual_size < k_min_api_run * ptr_size) {
            //
            continue;
        }

        const auto bytes = read_memory_range(image_base + section.virtual_address, section.virtual_size);

        std::vector<uint64_t> found;

        for (size_t offset = 0; offset + ptr_size <= bytes.size(); offset += ptr_size) {
            uint64_t value = 0;
            std::memcpy(&value, bytes.data() + offset, sizeof(value));

            if (is_api_entry_address(value)) {
                found.push_back(image_base + section.virtual_address + offset);
            }
        }

        // keep the entries of runs long enough to be a table; runs break on gaps the size of
        // the whole table, the same way the expansion of a table does
        for (size_t i = 0; i < found.size(); ) {
            size_t end = i;

            while (end + 1 < found.size() &&
                found[end + 1] - found[end] <= k_max_iat_zeros * ptr_size) {
                //
                ++end;
            }

            if (end + 1 - i >= k_min_api_run) {
                slots.insert(slots.end(), found.begin() + i, found.begin() + end + 1);
            }

            i = end + 1;
        }
    }

    return slots;
}

std::pair<uint64_t, uint64_t> c_themida_unpacker::expand_iat_run(const uint64_t seed) const {
    const auto ptr_size = m_pe_image->get_ptr_size();

    uint64_t start = seed;
    uint64_t end = seed + ptr_size;

    for (uint64_t zeros = 0, address = seed; address >= ptr_size; ) {
        address -= ptr_size;

        if (is_iat_slot(address)) {
            start = address;
            zeros = 0;
            continue;
        }

        if (read_iat_slot(address) != 0 || ++zeros >= k_max_iat_zeros) {
            break;
        }
    }

    for (uint64_t zeros = 0, address = seed; ; ) {
        address += ptr_size;

        if (is_iat_slot(address)) {
            end = address + ptr_size;
            zeros = 0;
            continue;
        }

        if (read_iat_slot(address) != 0 || ++zeros >= k_max_iat_zeros) {
            break;
        }
    }

    return { start, end };
}

std::vector<uint64_t> c_themida_unpacker::find_iat_slots() const {
    auto seeds = find_iat_reference_slots();

    if (const auto bound = find_bound_iat_slots(); !bound.empty()) {
        seeds.insert(seeds.end(), bound.begin(), bound.end());
    } else if (seeds.empty()) {
        seeds = scan_api_address_runs();
    }

    // every seed grows into the whole table it is part of: the tables of one binary overlap
    // (the shell rewrites entries in place), so they are merged before being read out
    std::vector<std::pair<uint64_t, uint64_t>> tables;

    for (const auto seed: seeds) {
        tables.push_back(expand_iat_run(seed));
    }

    std::ranges::sort(tables);

    std::vector<std::pair<uint64_t, uint64_t>> merged;

    for (const auto &[start, end]: tables) {
        if (!merged.empty() && start <= merged.back().second) {
            merged.back().second = std::max(merged.back().second, end);
            continue;
        }

        merged.emplace_back(start, end);
    }

    std::vector<std::vector<uint64_t>> entries{};

    for (const auto &[start, end]: merged) {
        std::vector<uint64_t> table;

        for (auto address = start; address + m_pe_image->get_ptr_size() <= end; address += m_pe_image->get_ptr_size()) {
            if (is_iat_slot(address)) {
                table.push_back(address);
            }
        }

        entries.push_back(std::move(table));
    }

    if (std::getenv("UNTHEMIDATOR_TRACE_IMPORTS")) {
        const auto image_base = m_memory_manager->get_image_base();

        for (const auto &table: entries) {
            if (table.empty()) {
                continue;
            }

            std::cout << "[trace-import] table rva 0x" << std::hex << (table.front() - image_base) << " - 0x" <<
                (table.back() - image_base) << std::dec << " (" << table.size() << " entries)" << std::endl;
        }
    }

    // The import table of the packed file holds one function for each module the shell needs
    // loaded, which is not what the program imports: those entries sit in the section the shell
    // added and are not part of the original table. Tables made only of those slots go, unless
    // nothing else was found, in which case they are all the file has
    std::unordered_set<uint64_t> shell_slots;

    for (const auto &slot: m_pe_image->get_import_slots()) {
        shell_slots.insert(slot.m_slot_va - m_pe_image->get_image_base() + m_memory_manager->get_image_base());
    }

    const auto is_shell_table = [&shell_slots](const std::vector<uint64_t> &table) {
        return !table.empty() && std::ranges::all_of(table, [&shell_slots](const uint64_t address) {
            return shell_slots.contains(address);
        });
    };

    if (std::ranges::any_of(entries, [&is_shell_table](const std::vector<uint64_t> &table) {
        return !table.empty() && !is_shell_table(table);
    })) {
        std::erase_if(entries, is_shell_table);
    }

    std::vector<uint64_t> slots;

    for (const auto &table: entries) {
        // a table of a single entry is a pointer that only looks like an import, and the shell
        // leaves those all over the image; one of them being all there is stays a table
        if (table.size() == 1 && entries.size() > 1) {
            continue;
        }

        slots.insert(slots.end(), table.begin(), table.end());
    }

    std::ranges::sort(slots);
    slots.erase(std::unique(slots.begin(), slots.end()), slots.end());

    std::cout << "[unthemidator][imports] found " << slots.size() << " import table entries in " <<
        entries.size() << " tables" << std::endl;

    return slots;
}
