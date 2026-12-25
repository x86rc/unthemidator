#include "c_emulator_backend.hpp"

#include <array>
#include <stdexcept>
#include <utility>
#include <vector>
#include <x86rc_emu.h>

namespace {

uint32_t native_permissions(const uint32_t permissions) {
    return (permissions & k_permission_read ? X86RC_PERMISSION_READ : X86RC_PERMISSION_NONE) |
        (permissions & k_permission_write ? X86RC_PERMISSION_WRITE : X86RC_PERMISSION_NONE) |
        (permissions & k_permission_execute ? X86RC_PERMISSION_EXEC : X86RC_PERMISSION_NONE);
}

uint32_t guest_permissions(const uint32_t permissions) {
    return (permissions & X86RC_PERMISSION_READ ? k_permission_read : k_permission_none) |
        (permissions & X86RC_PERMISSION_WRITE ? k_permission_write : k_permission_none) |
        (permissions & X86RC_PERMISSION_EXEC ? k_permission_execute : k_permission_none);
}

constexpr std::array registers = {
    X86RC_REG_RAX,
    X86RC_REG_RCX,
    X86RC_REG_RDX,
    X86RC_REG_RBX,
    X86RC_REG_RSP,
    X86RC_REG_RBP,
    X86RC_REG_RSI,
    X86RC_REG_RDI,
    X86RC_REG_R8,
    X86RC_REG_R9,
    X86RC_REG_R10,
    X86RC_REG_R11,
    X86RC_REG_R12,
    X86RC_REG_R13,
    X86RC_REG_R14,
    X86RC_REG_R15,
    X86RC_REG_EAX,
    X86RC_REG_ECX,
    X86RC_REG_EDX,
    X86RC_REG_EBX,
    X86RC_REG_ESP,
    X86RC_REG_EBP,
    X86RC_REG_ESI,
    X86RC_REG_EDI,
    X86RC_REG_RIP,
    X86RC_REG_EIP,
    X86RC_REG_EFLAGS,
    X86RC_REG_ES,
    X86RC_REG_CS,
    X86RC_REG_SS,
    X86RC_REG_DS,
    X86RC_REG_FS,
    X86RC_REG_GS,
    X86RC_REG_FS_BASE,
    X86RC_REG_GS_BASE,
    X86RC_REG_XMM0,
    X86RC_REG_XMM1,
    X86RC_REG_XMM2,
    X86RC_REG_XMM3,
    X86RC_REG_XMM4,
    X86RC_REG_XMM5,
    X86RC_REG_XMM6,
    X86RC_REG_XMM7,
    X86RC_REG_XMM8,
    X86RC_REG_XMM9,
    X86RC_REG_XMM10,
    X86RC_REG_XMM11,
    X86RC_REG_XMM12,
    X86RC_REG_XMM13,
    X86RC_REG_XMM14,
    X86RC_REG_XMM15,
};

static_assert(registers.size() == static_cast<size_t>(e_x86_register::k_count));

class c_x86rc_state final : public c_emulator_state {
public:
    x86rc_context *m_context = nullptr;

    ~c_x86rc_state() override {
        x86rc_context_free(m_context);
    }
};

class c_x86rc_backend final : public c_emulator_backend {
public:
    explicit c_x86rc_backend(const e_architecture architecture) {
        m_engine = x86rc_open(architecture == e_architecture::k_x86 ? X86RC_MODE_32 : X86RC_MODE_64);

        if (!m_engine) {
            throw std::runtime_error("x86rc: failed to create engine");
        }
    }

    ~c_x86rc_backend() override {
        x86rc_close(m_engine);
    }

    e_emulator_error map_memory(uint64_t address, uint64_t size, uint32_t permissions) override {
        return result(x86rc_mem_map(m_engine, address, size, native_permissions(permissions)));
    }

    e_emulator_error unmap_memory(uint64_t address, uint64_t size) override {
        return result(x86rc_mem_unmap(m_engine, address, size));
    }

    e_emulator_error protect_memory(uint64_t address, uint64_t size, uint32_t permissions) override {
        return result(x86rc_mem_protect(m_engine, address, size, native_permissions(permissions)));
    }

    e_emulator_error read_memory(uint64_t address, void *data, size_t size) override {
        return result(x86rc_mem_read(m_engine, address, data, size));
    }

    e_emulator_error write_memory(uint64_t address, const void *data, size_t size) override {
        return result(x86rc_mem_write(m_engine, address, data, size));
    }

    uint32_t get_permissions(uint64_t address) override {
        std::vector<x86rc_region> regions(x86rc_mem_regions(m_engine, nullptr, 0));
        x86rc_mem_regions(m_engine, regions.data(), regions.size());

        for (const auto &region : regions) {
            if (address >= region.begin && address <= region.end) {
                return guest_permissions(region.permission);
            }
        }

        return k_permission_none;
    }

    uint64_t read_register(e_x86_register reg) override {
        uint64_t value = 0;
        const auto number = registers.at(static_cast<size_t>(reg));

        if (reg >= e_x86_register::k_xmm0) {
            std::array<uint64_t, 2> wide{};
            check(x86rc_reg_read_long(m_engine, number, wide.data(), sizeof(wide)));
            return wide[0];
        }

        check(x86rc_reg_read(m_engine, number, &value));
        return value;
    }

    void write_register(e_x86_register reg, uint64_t value) override {
        const auto number = registers.at(static_cast<size_t>(reg));

        if (reg >= e_x86_register::k_xmm0) {
            const std::array<uint64_t, 2> wide = { value, 0 };
            check(x86rc_reg_write_long(m_engine, number, wide.data(), sizeof(wide)));
            return;
        }

        check(x86rc_reg_write(m_engine, number, value));
    }

    void write_gdt(uint64_t base, uint16_t limit) override {
        std::array<uint8_t, 24> gdtr{};
        memcpy(gdtr.data() + 8, &base, sizeof(base));
        memcpy(gdtr.data() + 16, &limit, sizeof(limit));
        check(x86rc_reg_write_long(m_engine, X86RC_REG_GDTR, gdtr.data(), gdtr.size()));
    }

    std::unique_ptr<c_emulator_state> save_state() override {
        auto state = std::make_unique<c_x86rc_state>();
        state->m_context = x86rc_context_save(m_engine);

        if (!state->m_context) {
            throw std::runtime_error("x86rc: failed to save cpu state");
        }

        return state;
    }

    void restore_state(const c_emulator_state &state) override {
        x86rc_context_restore(m_engine, dynamic_cast<const c_x86rc_state&>(state).m_context);
    }

    size_t add_code_hook(code_hook_t callback, uint64_t begin, uint64_t end) override {
        auto hook = make_hook();
        hook->m_code = std::move(callback);
        const auto id = x86rc_hook_code(m_engine, begin, end, code_callback, hook.get());
        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_memory_hook(e_memory_hook kind, memory_hook_t callback, uint64_t begin, uint64_t end) override {
        auto hook = make_hook();
        hook->m_memory = std::move(callback);
        size_t id = 0;

        const auto type = kind == e_memory_hook::k_read ? X86RC_MEM_READ :
            kind == e_memory_hook::k_write ? X86RC_MEM_WRITE : X86RC_MEM_INVALID;

        check(x86rc_hook_mem(m_engine, type, begin, end, memory_callback, hook.get(), &id));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_interrupt_hook(event_hook_t callback) override {
        auto hook = make_hook();
        hook->m_event = std::move(callback);
        const auto id = x86rc_hook_interrupt(m_engine, interrupt_callback, hook.get());
        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_instruction_hook(e_instruction_hook kind, event_hook_t callback) override {
        auto hook = make_hook();
        hook->m_event = std::move(callback);
        size_t id = 0;
        const auto instruction = kind == e_instruction_hook::k_cpuid ? X86RC_INSTRUCTION_CPUID : X86RC_INSTRUCTION_SYSCALL;

        check(x86rc_hook_instruction(m_engine, instruction, instruction_callback, hook.get(), &id));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    void remove_hook(size_t id) override {
        check(x86rc_hook_remove(m_engine, id));
        m_hooks.erase(id);
    }

    void stop() override {
        x86rc_emu_stop(m_engine);
    }

    [[nodiscard]] std::string error_message() const override {
        std::array<char, 512> message{};
        x86rc_error_message(m_engine, message.data(), message.size());
        return message.data();
    }

private:
    x86rc_engine *m_engine = nullptr;

    e_emulator_error execute(const uint64_t begin, const uint64_t end, const size_t count) override {
        uint32_t reason = 0;
        return result(x86rc_emu_start(m_engine, begin, end ? &end : nullptr, 0, count, &reason));
    }

    static e_emulator_error result(const uint32_t error) {
        return error == X86RC_OK ? e_emulator_error::k_ok :
            error == X86RC_ERROR_FETCH_PROTECTED ? e_emulator_error::k_fetch_protected :
            error == X86RC_ERROR_READ_PROTECTED || error == X86RC_ERROR_WRITE_PROTECTED ?
            e_emulator_error::k_data_protected : e_emulator_error::k_error;
    }

    void check(const uint32_t error) {
        if (result(error) != e_emulator_error::k_ok) {
            throw std::runtime_error("x86rc: " + error_message());
        }
    }

    std::shared_ptr<s_hook> make_hook() {
        auto hook = std::make_shared<s_hook>();
        hook->m_owner = this;
        return hook;
    }

    static e_memory_access access(int32_t type) {
        switch (type) {
            case X86RC_ACCESS_READ: return e_memory_access::k_read;
            case X86RC_ACCESS_WRITE: return e_memory_access::k_write;
            case X86RC_ACCESS_READ_UNMAPPED: return e_memory_access::k_read_unmapped;
            case X86RC_ACCESS_WRITE_UNMAPPED: return e_memory_access::k_write_unmapped;
            case X86RC_ACCESS_FETCH_UNMAPPED: return e_memory_access::k_fetch_unmapped;
            case X86RC_ACCESS_WRITE_PROTECTED: return e_memory_access::k_write_protected;
            case X86RC_ACCESS_READ_PROTECTED: return e_memory_access::k_read_protected;
            case X86RC_ACCESS_FETCH_PROTECTED: return e_memory_access::k_fetch_protected;
            default: throw std::runtime_error("x86rc: unexpected memory event");
        }
    }

    static void code_callback(x86rc_engine*, uint64_t address, uint32_t size, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        dynamic_cast<c_x86rc_backend*>(hook->m_owner)->guarded([&] {
            hook->m_code(address, size);
            return true;
        });
    }

    static bool memory_callback(x86rc_engine*, int32_t type, uint64_t address, size_t size, int64_t value, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        return dynamic_cast<c_x86rc_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_memory(access(type), address, size, value);
        });
    }

    static bool interrupt_callback(x86rc_engine*, uint32_t vector, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        return dynamic_cast<c_x86rc_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_event(vector);
        });
    }

    static bool instruction_callback(x86rc_engine*, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        return dynamic_cast<c_x86rc_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_event(0);
        });
    }
};

}

std::unique_ptr<c_emulator_backend> make_x86rc_backend(const e_architecture architecture) {
    return std::make_unique<c_x86rc_backend>(architecture);
}
