#ifndef UNTHEMIDATOR_XBUNDLER_UTILS_HPP
#define UNTHEMIDATOR_XBUNDLER_UTILS_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

namespace xbundler {

    constexpr size_t k_inline_hook_size = 5;

    [[nodiscard]] inline std::optional<uint64_t> decode_relative_jump(const uint64_t instruction_address,
        const uint8_t *bytes, const size_t size) {
        //
        if (!bytes || size < k_inline_hook_size || bytes[0] != 0xE9) {
            return std::nullopt;
        }

        int32_t displacement = 0;
        std::memcpy(&displacement, bytes + 1, sizeof(displacement));

        return instruction_address + k_inline_hook_size + static_cast<int64_t>(displacement);
    }

    [[nodiscard]] inline std::string to_lower_ascii(std::string value) {
        for (auto &c : value) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }

        return value;
    }

    [[nodiscard]] inline std::string base_name(const std::string_view path) {
        const auto separator = path.find_last_of("\\/");
        return std::string(separator == std::string_view::npos ? path : path.substr(separator + 1));
    }

}

#endif //UNTHEMIDATOR_XBUNDLER_UTILS_HPP
