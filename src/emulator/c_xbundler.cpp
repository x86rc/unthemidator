#include "c_xbundler.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <tuple>

#include "c_emulator_ctx.hpp"
#include "c_imports.hpp"
#include "xbundler_utils.hpp"
#include "../helpers/utils.hpp"
#include "../memory/c_memory_manager.hpp"
#include "../pe/c_pe_image.hpp"

namespace {
    constexpr uint64_t k_max_bundled_file_size = 512ULL * 1024 * 1024;

    bool write_file(const std::filesystem::path &path, const std::vector<uint8_t> &data) {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);

        if (!file) {
            return false;
        }

        file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        return file.good();
    }

    // A runtime that hooks the file APIs answers for ordinary files as well, so a harvest run
    // against it also hands back the files sitting next to the protected one. Only a file the
    // operating system cannot find is payload of the container: a byte-identical copy has to
    // keep the filesystem as its origin, otherwise a module the shell merely loaded would
    // look like part of the container and end up in the import table
    bool is_copy_of_a_disk_file(const std::string &file_name, const std::vector<uint8_t> &data,
        const c_emulator_ctx *emulator_ctx) {
        const auto &input_directory = emulator_ctx->get_input_directory();

        const std::array directories = emulator_ctx->get_arch() == e_architecture::k_x86 ?
            std::array{input_directory, std::filesystem::path("C:\\Windows\\SysWOW64"),
                std::filesystem::path("C:\\Windows\\System32")} :
            std::array{input_directory, std::filesystem::path("C:\\Windows\\System32"),
                std::filesystem::path("C:\\Windows\\SysWOW64")};

        for (const auto &directory: directories) {
            const std::filesystem::path path = directory / file_name;

            std::error_code error;
            const auto size = std::filesystem::file_size(path, error);

            if (error || size != data.size()) {
                //
                continue;
            }

            const auto disk_data = utils::read_file(path.string());

            if (disk_data == data) {
                //
                return true;
            }
        }

        return false;
    }

    class c_image_execution_guard {
    public:
        c_image_execution_guard(uc_engine *uc, const uint64_t image_base, const uint64_t image_size) : m_uc(uc) {
            uc_mem_region *regions = nullptr;
            uint32_t count = 0;

            if (uc_mem_regions(uc, &regions, &count) != UC_ERR_OK) {
                throw std::runtime_error("xbundler: failed to query memory regions");
            }

            m_regions = regions;

            try {
                const auto image_end = image_base + image_size;

                for (uint32_t i = 0; i < count; ++i) {
                    const auto &region = regions[i];
                    const auto region_size = region.end - region.begin + 1;

                    if (region.end < image_base || region.begin >= image_end) {
                        continue;
                    }

                    m_saved_regions.push_back({region.begin, region_size, region.perms});

                    if (!(region.perms & UC_PROT_EXEC) &&
                        uc_mem_protect(uc, region.begin, region_size, UC_PROT_ALL) != UC_ERR_OK) {
                        //
                        throw std::runtime_error("xbundler: failed to make shell code executable");
                    }
                }
            } catch (...) {
                restore();
                throw;
            }
        }

        ~c_image_execution_guard() {
            restore();
        }

        c_image_execution_guard(const c_image_execution_guard &) = delete;
        c_image_execution_guard &operator=(const c_image_execution_guard &) = delete;

    private:
        void restore() {
            for (const auto &[base, size, perms] : m_saved_regions) {
                uc_mem_protect(m_uc, base, size, perms);
            }

            m_saved_regions.clear();

            if (m_regions) {
                uc_free(m_regions);
                m_regions = nullptr;
            }
        }

        uc_engine *m_uc;
        uc_mem_region *m_regions = nullptr;
        std::vector<std::tuple<uint64_t, uint64_t, uint32_t>> m_saved_regions{};
    };
}

c_xbundler::c_xbundler(c_emulator_ctx *emulator_ctx, const std::shared_ptr<c_memory_manager> &memory_manager,
    const bool enabled) :
    m_emulator_ctx(emulator_ctx), m_memory_manager(memory_manager), m_enabled(enabled) {
    //
}

bool c_xbundler::detect() {
    if (m_detected) {
        return true;
    }

    const auto imports = m_emulator_ctx->get_imports();
    const auto uc = m_emulator_ctx->get_uc();

    m_hooked_implementations.clear();

    // Every export lives at its own stub address. Inspect each one for an
    // inline E9 hook installed by the protected program; the hooked export
    // name is the same name the host hook table uses.
    for (const auto &[address, module_function] : imports->get_exports_by_va()) {
        std::array<uint8_t, xbundler::k_inline_hook_size> bytes{};
        if (uc_mem_read(uc, address, bytes.data(), bytes.size()) != UC_ERR_OK) {
            continue;
        }

        const auto target = xbundler::decode_relative_jump(address, bytes.data(), bytes.size());

        if (!target || imports->is_module_address(*target)) {
            continue;
        }

        m_hooked_implementations[module_function.second] = *target;
    }

    const auto count = m_hooked_implementations.size();

    m_detected = count >= 4 &&
        m_hooked_implementations.contains("CreateFileA") &&
        m_hooked_implementations.contains("ReadFile") &&
        m_hooked_implementations.contains("GetFileSize");

    if (m_detected) {
        std::cout << "[unthemidator][xbundler] detected XBundler: " << count <<
            " system exports are inline-hooked" << std::endl;

        for (const auto *name : {"CreateFileA", "ReadFile", "GetFileSize"}) {
            std::cout << "[unthemidator][xbundler]   " << name << " -> 0x" << std::hex <<
                m_hooked_implementations.at(name) << std::dec << std::endl;
        }
    } else if (!m_detection_logged_failure) {
        m_detection_logged_failure = true;

        std::cout << "[unthemidator][xbundler] no usable XBundler file hooks found (" <<
            count << " inline hooks)" << std::endl;
    }

    return m_detected;
}

std::vector<uint8_t> c_xbundler::harvest(const std::string &module_name) {
    const auto create_file = m_hooked_implementations.find("CreateFileA");
    const auto get_file_size = m_hooked_implementations.find("GetFileSize");
    const auto read_file = m_hooked_implementations.find("ReadFile");

    if (create_file == m_hooked_implementations.end() || get_file_size == m_hooked_implementations.end() ||
        read_file == m_hooked_implementations.end()) {
        //
        return {};
    }

    const auto uc = m_emulator_ctx->get_uc();
    const auto scratch = m_emulator_ctx->allocate_storage(0x1000, "xbundler_scratch");
    uint64_t read_buffer = 0;

    try {
        if (uc_mem_write(uc, scratch, module_name.c_str(), module_name.size() + 1) != UC_ERR_OK) {
            throw std::runtime_error("xbundler: failed to write file name");
        }

        constexpr uint64_t k_name_offset = 0x000;
        constexpr uint64_t k_high_size_offset = 0x400;
        constexpr uint64_t k_bytes_read_offset = 0x404;

        const auto handle = m_emulator_ctx->call_guest(create_file->second, {
            scratch + k_name_offset,
            0x80000000, // GENERIC_READ
            1,          // FILE_SHARE_READ
            0,
            3,          // OPEN_EXISTING
            0x80,       // FILE_ATTRIBUTE_NORMAL
            0,
        });

        if (!handle || handle == UINT64_MAX || handle == 0xFFFFFFFF) {
            std::cout << "[unthemidator][xbundler] service did not provide " << module_name << std::endl;

            m_emulator_ctx->free_storage(scratch);
            return {};
        }

        const auto high_size_ptr = scratch + k_high_size_offset;
        if (!m_emulator_ctx->write<uint32_t>(high_size_ptr, 0)) {
            throw std::runtime_error("xbundler: failed to initialize size buffer");
        }

        const auto size_low = static_cast<uint32_t>(m_emulator_ctx->call_guest(get_file_size->second, {
            handle,
            high_size_ptr,
        }));
        const auto size_high = m_emulator_ctx->read<uint32_t>(high_size_ptr);

        if (!size_high) {
            throw std::runtime_error("xbundler: failed to read file size");
        }

        const auto file_size = (static_cast<uint64_t>(*size_high) << 32) | size_low;

        if (!file_size || file_size > k_max_bundled_file_size) {
            throw std::runtime_error("xbundler: invalid bundled file size");
        }

        read_buffer = m_emulator_ctx->allocate_storage(static_cast<uint32_t>(page_up(file_size, 0x1000)),
            "xbundler_file");
        const auto bytes_read_ptr = scratch + k_bytes_read_offset;

        if (!m_emulator_ctx->write<uint32_t>(bytes_read_ptr, 0)) {
            throw std::runtime_error("xbundler: failed to initialize read buffer");
        }

        const auto read_result = m_emulator_ctx->call_guest(read_file->second, {
            handle,
            read_buffer,
            file_size,
            bytes_read_ptr,
            0,
        });
        const auto bytes_read = m_emulator_ctx->read<uint32_t>(bytes_read_ptr);

        if (!static_cast<uint32_t>(read_result) || !bytes_read || *bytes_read != file_size) {
            throw std::runtime_error("xbundler: hooked ReadFile failed");
        }

        std::vector<uint8_t> data(file_size);
        if (uc_mem_read(uc, read_buffer, data.data(), data.size()) != UC_ERR_OK) {
            throw std::runtime_error("xbundler: failed to read extracted data");
        }

        m_emulator_ctx->free_storage(read_buffer);
        m_emulator_ctx->free_storage(scratch);

        return data;
    } catch (...) {
        if (read_buffer) {
            m_emulator_ctx->free_storage(read_buffer);
        }

        m_emulator_ctx->free_storage(scratch);
        throw;
    }
}

void c_xbundler::save_module(const std::string &module_name, const std::vector<uint8_t> &data) const {
    const auto module_path = std::filesystem::path("modules") / xbundler::to_lower_ascii(module_name);

    if (!write_file(module_path, data)) {
        throw std::runtime_error("xbundler: failed to write " + module_path.string());
    }

    std::cout << "[unthemidator][xbundler] extracted " << module_name << " to " << module_path << std::endl;
}

uint64_t c_xbundler::try_load_module(const std::string &module_name) {
    if (!m_enabled || m_harvesting) {
        return 0;
    }

    const auto file_name = xbundler::base_name(module_name);
    const auto key = xbundler::to_lower_ascii(file_name);

    if (file_name.empty() || m_failed_modules.contains(key)) {
        return 0;
    }

    if (!detect()) {
        return 0;
    }

    m_harvesting = true;

    try {
        const c_image_execution_guard guard(m_emulator_ctx->get_uc(),
            m_memory_manager->get_image_base(), m_memory_manager->get_image_size());

        auto data = harvest(file_name);

        if (data.empty()) {
            m_failed_modules.insert(key);
            m_harvesting = false;
            return 0;
        }

        // the service answered, but with a file the operating system has anyway: leave it to
        // the module paths that read it from disk so it is not mistaken for bundled payload
        if (is_copy_of_a_disk_file(file_name, data, m_emulator_ctx)) {
            std::cout << "[unthemidator][xbundler] " << file_name <<
                " is a file from the disk and not a bundled one" << std::endl;

            m_harvesting = false;
            return 0;
        }

        save_module(file_name, data);

        const auto module_base = m_emulator_ctx->get_imports()->load_module(key);

        if (!module_base) {
            throw std::runtime_error("xbundler: extracted module could not be loaded");
        }

        m_extracted_modules.insert(key);

        std::cout << "[unthemidator][xbundler] extracted " << file_name << " (" << data.size() <<
            " bytes) and loaded it at 0x" << std::hex << module_base << std::dec << std::endl;

        try {
            const c_pe_image bundled_image(data);
            const auto imports = m_emulator_ctx->get_imports();
            const auto uc = m_emulator_ctx->get_uc();
            const auto main_base = m_memory_manager->get_image_base();
            const auto main_end = main_base + m_memory_manager->get_image_size();

            std::unordered_set<uint64_t> export_pages;

            for (const auto &entry : bundled_image.get_exports()) {
                if (!entry.m_address || !entry.m_forwarder.empty()) {
                    continue;
                }

                const auto page = entry.m_address & ~0xFFFULL;

                if (page >= main_base && page < main_end) {
                    continue;
                }

                imports->register_external_export(s_dummy_export{
                    .m_name = entry.m_name,
                    .m_module = key,
                    .m_ordinal = entry.m_ordinal,
                    .m_entry_address = entry.m_address,
                });

                export_pages.insert(page);
            }

            for (const auto page : export_pages) {
                if (uc_mem_map(uc, page, 0x1000, UC_PROT_READ | UC_PROT_WRITE) != UC_ERR_OK) {
                    uc_mem_protect(uc, page, 0x1000, UC_PROT_READ | UC_PROT_WRITE);
                }
            }
        } catch (const std::exception &e) {
            std::cerr << "[unthemidator][xbundler] failed to register bundled exports: " <<
                e.what() << std::endl;
        }

        m_harvesting = false;
        return module_base;
    } catch (const std::exception &e) {
        std::cerr << "[unthemidator][xbundler] failed to extract " << file_name << ": " << e.what() <<
            std::endl;

        m_failed_modules.insert(key);
        m_harvesting = false;
        return 0;
    }
}

