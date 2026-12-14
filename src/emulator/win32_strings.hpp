#ifndef UNTHEMIDATOR_WIN32_STRINGS_HPP
#define UNTHEMIDATOR_WIN32_STRINGS_HPP

#include <codecvt>
#include <cstdint>
#include <locale>
#include <string>
#include <string_view>

namespace win32_strings {

    // Convert an ANSI/UTF-8 byte string to UTF-16. CP_ACP is treated as Latin-1,
    // which matches the ASCII file names used by protected targets.
    [[nodiscard]] inline std::u16string multi_byte_to_wide(const std::string_view input,
        const uint32_t code_page) {
        //
        if (code_page == 65001) { // CP_UTF8
            try {
                std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> converter;
                return converter.from_bytes(input.data(), input.data() + input.size());
            } catch (const std::range_error &) {
                return {};
            }
        }

        std::u16string output;
        output.reserve(input.size());

        for (const unsigned char c : input) {
            output.push_back(static_cast<char16_t>(c));
        }

        return output;
    }

    [[nodiscard]] inline std::string wide_to_multi_byte(const std::u16string_view input,
        const uint32_t code_page) {
        //
        if (code_page == 65001) { // CP_UTF8
            try {
                std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> converter;
                return converter.to_bytes(input.data(), input.data() + input.size());
            } catch (const std::range_error &) {
                return {};
            }
        }

        std::string output;
        output.reserve(input.size());

        for (const char16_t c : input) {
            output.push_back(c <= 0xFF ? static_cast<char>(c) : '?');
        }

        return output;
    }

    [[nodiscard]] inline char16_t lower_char(const char16_t c) {
        if (c >= u'A' && c <= u'Z') {
            return static_cast<char16_t>(c - u'A' + u'a');
        }

        if (c >= 0xC0 && c <= 0xDE && c != 0xD7) {
            return static_cast<char16_t>(c + 0x20);
        }

        return c;
    }

    inline void lower_string(std::u16string &value) {
        for (auto &c : value) {
            c = lower_char(c);
        }
    }

}

#endif //UNTHEMIDATOR_WIN32_STRINGS_HPP
