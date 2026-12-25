#ifndef UNTHEMIDATOR_EMULATOR_BACKEND_HPP
#define UNTHEMIDATOR_EMULATOR_BACKEND_HPP

#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>

#include "../helpers/common.hpp"

enum class e_emulator_backend {
    k_unicorn,
    k_x86rc,
};

enum class e_emulator_error {
    k_ok,
    k_fetch_protected,
    k_data_protected,
    k_error,
};

enum class e_x86_register {
    k_rax,
    k_rcx,
    k_rdx,
    k_rbx,
    k_rsp,
    k_rbp,
    k_rsi,
    k_rdi,
    k_r8,
    k_r9,
    k_r10,
    k_r11,
    k_r12,
    k_r13,
    k_r14,
    k_r15,
    k_eax,
    k_ecx,
    k_edx,
    k_ebx,
    k_esp,
    k_ebp,
    k_esi,
    k_edi,
    k_rip,
    k_eip,
    k_eflags,
    k_es,
    k_cs,
    k_ss,
    k_ds,
    k_fs,
    k_gs,
    k_fs_base,
    k_gs_base,
    k_xmm0,
    k_xmm1,
    k_xmm2,
    k_xmm3,
    k_xmm4,
    k_xmm5,
    k_xmm6,
    k_xmm7,
    k_xmm8,
    k_xmm9,
    k_xmm10,
    k_xmm11,
    k_xmm12,
    k_xmm13,
    k_xmm14,
    k_xmm15,
    k_count,
};

enum e_memory_permission : uint32_t {
    k_permission_none = 0,
    k_permission_read = 1,
    k_permission_write = 2,
    k_permission_execute = 4,
    k_permission_all = 7,
};

enum class e_memory_access {
    k_read,
    k_write,
    k_read_unmapped,
    k_write_unmapped,
    k_fetch_unmapped,
    k_write_protected,
    k_read_protected,
    k_fetch_protected,
};

enum class e_memory_hook {
    k_read,
    k_write,
    k_invalid,
};

enum class e_instruction_hook {
    k_cpuid,
    k_syscall,
};

class c_emulator_state {
public:
    virtual ~c_emulator_state() = default;
};

class c_emulator_backend {
public:
    using code_hook_t = std::function<void(uint64_t, uint32_t)>;
    using memory_hook_t = std::function<bool(e_memory_access, uint64_t, size_t, int64_t)>;
    using event_hook_t = std::function<bool(uint32_t)>;

    virtual ~c_emulator_backend() = default;

    virtual e_emulator_error map_memory(uint64_t address, uint64_t size, uint32_t permissions) = 0;
    virtual e_emulator_error unmap_memory(uint64_t address, uint64_t size) = 0;
    virtual e_emulator_error protect_memory(uint64_t address, uint64_t size, uint32_t permissions) = 0;
    virtual e_emulator_error read_memory(uint64_t address, void *data, size_t size) = 0;
    virtual e_emulator_error write_memory(uint64_t address, const void *data, size_t size) = 0;

    virtual uint32_t get_permissions(uint64_t address) = 0;
    virtual uint64_t read_register(e_x86_register reg) = 0;

    virtual void write_register(e_x86_register reg, uint64_t value) = 0;
    virtual void write_gdt(uint64_t base, uint16_t limit) = 0;

    virtual std::unique_ptr<c_emulator_state> save_state() = 0;
    virtual void restore_state(const c_emulator_state &state) = 0;

    virtual size_t add_code_hook(code_hook_t callback, uint64_t begin, uint64_t end) = 0;
    virtual size_t add_memory_hook(e_memory_hook kind, memory_hook_t callback, uint64_t begin, uint64_t end) = 0;
    virtual size_t add_interrupt_hook(event_hook_t callback) = 0;
    virtual size_t add_instruction_hook(e_instruction_hook kind, event_hook_t callback) = 0;

    virtual void remove_hook(size_t id) = 0;

    e_emulator_error run(uint64_t begin, uint64_t end, size_t count);

    virtual void stop() = 0;
    [[nodiscard]] virtual std::string error_message() const = 0;

protected:
    // keep callbacks alive if they remove their own hook
    struct s_hook : std::enable_shared_from_this<s_hook> {
        c_emulator_backend *m_owner = nullptr;
        code_hook_t m_code;
        memory_hook_t m_memory;
        event_hook_t m_event;
    };

    std::unordered_map<size_t, std::shared_ptr<s_hook>> m_hooks;

    virtual e_emulator_error execute(uint64_t begin, uint64_t end, size_t count) = 0;

    template <typename F>
    bool guarded(F &&callback) {
        try {
            return callback();
        } catch (...) {
            if (!m_callback_error) {
                m_callback_error = std::current_exception();
            }

            stop();
            return false;
        }
    }

private:
    std::exception_ptr m_callback_error;
};

e_emulator_backend get_default_emulator_backend();
std::unique_ptr<c_emulator_backend> make_emulator_backend(e_emulator_backend backend, e_architecture architecture);

std::unique_ptr<c_emulator_backend> make_unicorn_backend(e_architecture architecture);
std::unique_ptr<c_emulator_backend> make_x86rc_backend(e_architecture architecture);

#endif // unthemidator_emulator_backend_hpp
