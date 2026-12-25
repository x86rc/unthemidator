#ifndef UNTHEMIDATOR_EMULATOR_HPP
#define UNTHEMIDATOR_EMULATOR_HPP

#include <memory>
#include <Zydis/Zydis.h>
#include <mutex>

#include "c_emulator_ctx.hpp"

class c_memory_manager;

class c_emulator {
public:
    explicit c_emulator(e_architecture architecture, e_platform platform,
        const std::shared_ptr<c_memory_manager> &memory_manager, e_emulator_backend backend = get_default_emulator_backend());

    [[nodiscard]] std::shared_ptr<c_emulator_ctx> create_context();
    [[nodiscard]] e_architecture get_arch() const;
    [[nodiscard]] e_emulator_backend get_backend() const { return m_backend; }

    uint32_t get_instr_length(uint64_t address);
private:
    void setup_windows_env(c_emulator_backend* backend) const;
    void setup_windows_kernel_env(c_emulator_backend* backend) const;

    const e_platform m_platform;
    const e_architecture m_architecture;
    const e_emulator_backend m_backend;

    const std::shared_ptr<c_memory_manager> m_memory_manager;

    ZydisDecoder m_decoder{};
    std::mutex m_decoder_mtx{};
};

#endif //UNTHEMIDATOR_EMULATOR_HPP
