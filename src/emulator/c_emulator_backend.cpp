#include "c_emulator_backend.hpp"

#include <stdexcept>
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

e_emulator_backend get_default_emulator_backend() {
#if UNTHEMIDATOR_WITH_UNICORN
    return e_emulator_backend::k_unicorn;
#else
    return e_emulator_backend::k_x86rc;
#endif
}

std::unique_ptr<c_emulator_backend> make_emulator_backend(const e_emulator_backend backend, const e_architecture architecture) {
    switch (backend) {
        case e_emulator_backend::k_unicorn: {
#if UNTHEMIDATOR_WITH_UNICORN
            return make_unicorn_backend(architecture);
#else
            throw std::runtime_error("unicorn backend was not built (UNTHEMIDATOR_WITH_UNICORN=OFF)");
#endif
        }

        case e_emulator_backend::k_x86rc: {
#if UNTHEMIDATOR_WITH_X86RC
            return make_x86rc_backend(architecture);
#else
            throw std::runtime_error("x86rc-emu backend was not built (UNTHEMIDATOR_WITH_X86RC=OFF)");
#endif
        }
    }

    throw std::runtime_error("unknown emulator backend");
}
