#ifndef UNTHEMIDATOR_C_XBUNDLER_HPP
#define UNTHEMIDATOR_C_XBUNDLER_HPP

#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

class c_emulator_ctx;
class c_memory_manager;

class c_xbundler {
public:
    c_xbundler(c_emulator_ctx *emulator_ctx, const std::shared_ptr<c_memory_manager> &memory_manager, bool enabled);

    // Attempts to satisfy a missing import from XBundler's virtual file system.
    // Returns 0 when XBundler is absent or extraction fails; callers keep their
    // previous failure behavior in that case.
    [[nodiscard]] uint64_t try_load_module(const std::string &module_name);

    [[nodiscard]] bool has_extracted_modules() const { return !m_extracted_modules.empty(); }

private:
    [[nodiscard]] bool detect();
    [[nodiscard]] std::vector<uint8_t> harvest(const std::string &module_name);
    void save_module(const std::string &module_name, const std::vector<uint8_t> &data) const;

    c_emulator_ctx *m_emulator_ctx;
    std::shared_ptr<c_memory_manager> m_memory_manager;

    bool m_enabled = true;
    bool m_detected = false;
    bool m_detection_logged_failure = false;
    bool m_harvesting = false;

    std::unordered_map<std::string, uint64_t> m_hooked_implementations{};
    std::unordered_set<std::string> m_failed_modules{};
    std::unordered_set<std::string> m_extracted_modules{};
};

#endif //UNTHEMIDATOR_C_XBUNDLER_HPP
