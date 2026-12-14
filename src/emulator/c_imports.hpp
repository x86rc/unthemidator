#ifndef UNTHEMIDATOR_C_IMPORTS_HPP
#define UNTHEMIDATOR_C_IMPORTS_HPP

#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "../helpers/common.hpp"

struct s_dummy_export;
class c_emulator_ctx;
class c_pe_image;

class c_imports {
public:
    explicit c_imports(c_emulator_ctx *emulator_ctx);

    // with allow_modules_cache = false only the catalog is consulted; used while
    // xbundler is active so the bundled-data flow is never preempted by a stale
    // modules/ file (the runtime binds extra imports along that flow)
    uint64_t load_module(std::string module_name, bool allow_modules_cache = true);

    // loads a real image for a module the catalog lacks: the executable's directory
    // first, then the host system directories
    uint64_t load_module_from_disk(std::string module_name);

    [[nodiscard]] uint64_t resolve_import(const std::string &module_name, const std::string &function_name) const;
    [[nodiscard]] uint64_t resolve_import(uint64_t module_base, const std::string &function_name) const;
    [[nodiscard]] uint64_t resolve_import(uint64_t module_base, uint16_t ordinal) const;

    const s_dummy_export * find_import_by_address(uint64_t address);

    void register_external_export(const s_dummy_export &entry);

    [[nodiscard]] const std::unordered_map<uint64_t, std::pair<std::string, std::string>> &get_exports_by_va() const {
        return m_exports_by_va;
    }

    [[nodiscard]] bool is_module_address(uint64_t address) const;

    // base/end of every mapped dummy module; used by the IAT content scanner
    [[nodiscard]] std::vector<std::pair<uint64_t, uint64_t>> get_module_ranges() const;

    // whether an entry of the rebuilt import table may name this module
    [[nodiscard]] bool is_importable_module(const std::string &module_name) const;
private:
    c_emulator_ctx *m_emulator_ctx;

    std::unordered_map<std::string, uint64_t> m_module_addresses{};
    std::unordered_map<uint64_t, std::string> m_modules{};

    // modules taken out of the directory of the protected file, kept out of the import table
    std::unordered_set<std::string> m_own_directory_modules{};

    std::unordered_map<std::string, std::unordered_map<std::string, s_dummy_export>> m_exports_by_name{};
    std::unordered_map<uint64_t, std::pair<std::string, std::string>> m_exports_by_va{};
    std::unordered_map<uint64_t, s_dummy_export> m_external_exports{};

    // maps a dummy module with the given exports and registers them; shared by load_module
    // and load_module_from_disk
    uint64_t map_module(const std::string &module_name, const std::shared_ptr<c_pe_image> &pe_image,
        std::vector<s_dummy_export> &exports);
};

#endif //UNTHEMIDATOR_C_IMPORTS_HPP
