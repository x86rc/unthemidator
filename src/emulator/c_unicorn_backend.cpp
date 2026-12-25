#include "c_emulator_backend.hpp"

#include <array>
#include <stdexcept>
#include <utility>
#include <unicorn/unicorn.h>

namespace {

uint32_t native_permissions(const uint32_t permissions) {
    return (permissions & k_permission_read ? UC_PROT_READ : UC_PROT_NONE) |
        (permissions & k_permission_write ? UC_PROT_WRITE : UC_PROT_NONE) |
        (permissions & k_permission_execute ? UC_PROT_EXEC : UC_PROT_NONE);
}

uint32_t guest_permissions(const uint32_t permissions) {
    return (permissions & UC_PROT_READ ? k_permission_read : k_permission_none) |
        (permissions & UC_PROT_WRITE ? k_permission_write : k_permission_none) |
        (permissions & UC_PROT_EXEC ? k_permission_execute : k_permission_none);
}

constexpr std::array registers = {
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RBX,
    UC_X86_REG_RSP,
    UC_X86_REG_RBP,
    UC_X86_REG_RSI,
    UC_X86_REG_RDI,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_EAX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_EBX,
    UC_X86_REG_ESP,
    UC_X86_REG_EBP,
    UC_X86_REG_ESI,
    UC_X86_REG_EDI,
    UC_X86_REG_RIP,
    UC_X86_REG_EIP,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_ES,
    UC_X86_REG_CS,
    UC_X86_REG_SS,
    UC_X86_REG_DS,
    UC_X86_REG_FS,
    UC_X86_REG_GS,
    UC_X86_REG_FS_BASE,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_XMM0,
    UC_X86_REG_XMM1,
    UC_X86_REG_XMM2,
    UC_X86_REG_XMM3,
    UC_X86_REG_XMM4,
    UC_X86_REG_XMM5,
    UC_X86_REG_XMM6,
    UC_X86_REG_XMM7,
    UC_X86_REG_XMM8,
    UC_X86_REG_XMM9,
    UC_X86_REG_XMM10,
    UC_X86_REG_XMM11,
    UC_X86_REG_XMM12,
    UC_X86_REG_XMM13,
    UC_X86_REG_XMM14,
    UC_X86_REG_XMM15,
};

static_assert(registers.size() == static_cast<size_t>(e_x86_register::k_count));

class c_unicorn_state final : public c_emulator_state {
public:
    uc_context *m_context = nullptr;

    ~c_unicorn_state() override {
        uc_context_free(m_context);
    }
};

class c_unicorn_backend final : public c_emulator_backend {
public:
    explicit c_unicorn_backend(const e_architecture architecture) {
        check(uc_open(UC_ARCH_X86, architecture == e_architecture::k_x86 ? UC_MODE_32 : UC_MODE_64, &m_engine));
    }

    ~c_unicorn_backend() override {
        uc_close(m_engine);
    }

    e_emulator_error map_memory(uint64_t address, uint64_t size, uint32_t permissions) override {
        return result(uc_mem_map(m_engine, address, size, native_permissions(permissions)));
    }

    e_emulator_error unmap_memory(uint64_t address, uint64_t size) override {
        return result(uc_mem_unmap(m_engine, address, size));
    }

    e_emulator_error protect_memory(uint64_t address, uint64_t size, uint32_t permissions) override {
        return result(uc_mem_protect(m_engine, address, size, native_permissions(permissions)));
    }

    e_emulator_error read_memory(uint64_t address, void *data, size_t size) override {
        return result(uc_mem_read(m_engine, address, data, size));
    }

    e_emulator_error write_memory(uint64_t address, const void *data, size_t size) override {
        const auto error = uc_mem_write(m_engine, address, data, size);

        if (error == UC_ERR_OK && size) {
            uc_ctl_remove_cache(m_engine, address, address + size - 1);
        }

        return result(error);
    }

    uint32_t get_permissions(uint64_t address) override {
        uc_mem_region *regions = nullptr;
        uint32_t count = 0, permissions = 0;
        check(uc_mem_regions(m_engine, &regions, &count));

        for (uint32_t i = 0; i < count; ++i) {
            if (address >= regions[i].begin && address <= regions[i].end) {
                permissions = guest_permissions(regions[i].perms);
                break;
            }
        }

        uc_free(regions);
        return permissions;
    }

    uint64_t read_register(e_x86_register reg) override {
        std::array<uint64_t, 2> value{};
        check(uc_reg_read(m_engine, registers.at(static_cast<size_t>(reg)), value.data()));
        return value[0];
    }

    void write_register(e_x86_register reg, uint64_t value) override {
        const std::array<uint64_t, 2> wide = { value, 0 };
        check(uc_reg_write(m_engine, registers.at(static_cast<size_t>(reg)), wide.data()));
    }

    void write_gdt(uint64_t base, uint16_t limit) override {
        uc_x86_mmr gdtr{};
        gdtr.base = base;
        gdtr.limit = limit;
        check(uc_reg_write(m_engine, UC_X86_REG_GDTR, &gdtr));
    }

    std::unique_ptr<c_emulator_state> save_state() override {
        auto state = std::make_unique<c_unicorn_state>();
        check(uc_context_alloc(m_engine, &state->m_context));
        check(uc_context_save(m_engine, state->m_context));
        return state;
    }

    void restore_state(const c_emulator_state &state) override {
        check(uc_context_restore(m_engine, static_cast<const c_unicorn_state&>(state).m_context));
    }

    size_t add_code_hook(code_hook_t callback, uint64_t begin, uint64_t end) override {
        auto hook = make_hook();
        hook->m_code = std::move(callback);
        uc_hook id = 0;

        check(uc_hook_add(m_engine, &id, UC_HOOK_CODE, reinterpret_cast<void*>(code_callback), hook.get(), begin, end));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_memory_hook(e_memory_hook kind, memory_hook_t callback, uint64_t begin, uint64_t end) override {
        auto hook = make_hook();
        hook->m_memory = std::move(callback);
        uc_hook id = 0;

        const auto type = kind == e_memory_hook::k_read ? UC_HOOK_MEM_READ :
            kind == e_memory_hook::k_write ? UC_HOOK_MEM_WRITE : UC_HOOK_MEM_INVALID;

        const auto function = kind == e_memory_hook::k_invalid ?
            reinterpret_cast<void*>(invalid_callback) : reinterpret_cast<void*>(memory_callback);

        check(uc_hook_add(m_engine, &id, type, function, hook.get(), begin, end));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_interrupt_hook(event_hook_t callback) override {
        auto hook = make_hook();
        hook->m_event = std::move(callback);
        uc_hook id = 0;

        check(uc_hook_add(m_engine, &id, UC_HOOK_INTR, reinterpret_cast<void*>(interrupt_callback), hook.get(), 1, 0));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    size_t add_instruction_hook(e_instruction_hook kind, event_hook_t callback) override {
        auto hook = make_hook();
        hook->m_event = std::move(callback);
        uc_hook id = 0;
        const auto instruction = kind == e_instruction_hook::k_cpuid ? UC_X86_INS_CPUID : UC_X86_INS_SYSCALL;

        const auto function = kind == e_instruction_hook::k_cpuid ?
            reinterpret_cast<void*>(instruction_callback) : reinterpret_cast<void*>(syscall_callback);

        check(uc_hook_add(m_engine, &id, UC_HOOK_INSN, function, hook.get(), 1, 0, instruction));

        m_hooks.emplace(id, std::move(hook));
        return id;
    }

    void remove_hook(size_t id) override {
        check(uc_hook_del(m_engine, id));
        m_hooks.erase(id);
    }

    void stop() override {
        uc_emu_stop(m_engine);
    }

    [[nodiscard]] std::string error_message() const override {
        return uc_strerror(m_error);
    }

private:
    uc_engine *m_engine = nullptr;
    uc_err m_error = UC_ERR_OK;

    e_emulator_error execute(const uint64_t begin, const uint64_t end, const size_t count) override {
        return result(uc_emu_start(m_engine, begin, end, 0, count));
    }

    e_emulator_error result(const uc_err error) {
        m_error = error;

        return error == UC_ERR_OK ? e_emulator_error::k_ok :
            error == UC_ERR_FETCH_PROT ? e_emulator_error::k_fetch_protected :
            error == UC_ERR_READ_PROT || error == UC_ERR_WRITE_PROT ? e_emulator_error::k_data_protected : e_emulator_error::k_error;
    }

    void check(const uc_err error) {
        if (result(error) != e_emulator_error::k_ok) {
            throw std::runtime_error("unicorn: " + error_message());
        }
    }

    std::shared_ptr<s_hook> make_hook() {
        auto hook = std::make_shared<s_hook>();
        hook->m_owner = this;
        return hook;
    }

    static e_memory_access access(uc_mem_type type) {
        switch (type) {
            case UC_MEM_READ: return e_memory_access::k_read;
            case UC_MEM_WRITE: return e_memory_access::k_write;
            case UC_MEM_READ_UNMAPPED: return e_memory_access::k_read_unmapped;
            case UC_MEM_WRITE_UNMAPPED: return e_memory_access::k_write_unmapped;
            case UC_MEM_FETCH_UNMAPPED: return e_memory_access::k_fetch_unmapped;
            case UC_MEM_WRITE_PROT: return e_memory_access::k_write_protected;
            case UC_MEM_READ_PROT: return e_memory_access::k_read_protected;
            case UC_MEM_FETCH_PROT: return e_memory_access::k_fetch_protected;
            default: throw std::runtime_error("unicorn: unexpected memory event");
        }
    }

    static void code_callback(uc_engine*, uint64_t address, uint32_t size, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        dynamic_cast<c_unicorn_backend*>(hook->m_owner)->guarded([&] {
            hook->m_code(address, size);
            return true;
        });
    }

    static bool invalid_callback(uc_engine*, uc_mem_type type, uint64_t address, int size, int64_t value, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        return dynamic_cast<c_unicorn_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_memory(access(type), address, size, value);
        });
    }

    static void memory_callback(uc_engine *engine, uc_mem_type type, uint64_t address, int size, int64_t value, void *user) {
        invalid_callback(engine, type, address, size, value, user);
    }

    static void interrupt_callback(uc_engine*, uint32_t vector, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        dynamic_cast<c_unicorn_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_event(vector);
        });
    }

    static bool instruction_callback(uc_engine*, void *user) {
        const auto hook = static_cast<s_hook*>(user)->shared_from_this();

        return dynamic_cast<c_unicorn_backend*>(hook->m_owner)->guarded([&] {
            return hook->m_event(0);
        });
    }

    static void syscall_callback(uc_engine *engine, void *user) {
        instruction_callback(engine, user);
    }
};

}

std::unique_ptr<c_emulator_backend> make_unicorn_backend(const e_architecture architecture) {
    return std::make_unique<c_unicorn_backend>(architecture);
}
