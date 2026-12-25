#include "c_emulator_backend.hpp"

#include <utility>

e_emulator_error c_emulator_backend::run(const uint64_t begin, const uint64_t end, const size_t count) {
    auto previous = std::exchange(m_callback_error, nullptr);
    e_emulator_error result;

    try {
        result = execute(begin, end, count);
    } catch (...) {
        m_callback_error = std::move(previous);
        throw;
    }

    const auto error = std::exchange(m_callback_error, std::move(previous));

    if (error) {
        std::rethrow_exception(error);
    }

    return result;
}
