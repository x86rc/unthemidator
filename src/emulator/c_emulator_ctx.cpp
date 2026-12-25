#include <array>
#include <exception>
#include <fstream>
#include <sstream>
#include <utility>

#include "c_emulator.hpp"
#include "windows.hpp"

#include "../memory/c_memory_manager.hpp"
#include "../unpacker/c_themida_unpacker.hpp"

#undef min
#undef max

static bool cpuid_callback(c_emulator_ctx *ctx) {
    uint64_t eax_in = 0, ecx_in = 0;
    eax_in = ctx->get_x86_reg_value(e_x86_register::k_eax);
    ecx_in = ctx->get_x86_reg_value(e_x86_register::k_ecx);

    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;

    switch (eax_in) {
        case 0x0: {
            // max basic leaf + vendor string "AuthenticAMD"
            eax = 0x00000010; // max supported basic leaf (leaf 0x10 on Zen 3)
            ebx = 0x68747541; // "Auth"
            edx = 0x69746E65; // "enti"
            ecx = 0x444D4163; // "cAMD"
            break;
        }

        case 0x1: {
            eax = (0x0A << 20) | (0x2 << 16) | (0xF << 8) | (0x1 << 4) | 0x0;
            ebx = (0x00 << 24) | (32 << 16) | (8 << 8) | 0x00;
            ecx = (1u <<  0) | (1u <<  1) | (1u <<  3) |
                  (1u <<  9) | (1u << 12) | (1u << 13) |
                  (1u << 19) | (1u << 20) | (1u << 22) |
                  (1u << 23) | (1u << 25) | (1u << 26) |
                  (1u << 27) | (1u << 28) | (1u << 29) |
                  (1u << 30);
            edx = (1u <<  0) | (1u <<  1) | (1u <<  2) | (1u <<  3) |
                  (1u <<  4) | (1u <<  5) | (1u <<  6) | (1u <<  7) |
                  (1u <<  8) | (1u <<  9) | (1u << 11) | (1u << 12) |
                  (1u << 13) | (1u << 14) | (1u << 15) | (1u << 16) |
                  (1u << 17) | (1u << 19) | (1u << 23) | (1u << 24) |
                  (1u << 25) | (1u << 26) | (1u << 28);

            break;
        }

        case 0xD: {
            // Ryzen 9 5950X, with x87/SSE/AVX enabled (XCR0 = 7, IA32_XSS = 0)
            switch (ecx_in) {
                case 0:
                    eax = 0x00000207;
                    ebx = 0x00000340;
                    ecx = 0x00000988;
                    break;

                case 1:
                    eax = 0x0000000F; // XSAVEOPT, XSAVEC, XGETBV1, XSAVES
                    ebx = 0x00000340;
                    ecx = 0x00001800;
                    break;

                case 2:
                    eax = 0x00000100; // YMM upper halves size
                    ebx = 0x00000240; // offset in the standard XSAVE area
                    break;

                default:
                    break;
            }

            break;
        }

        default:
            // leaf not implemented РІР‚ return zeros
            break;
    }

    ctx->set_x86_reg_value(e_x86_register::k_eax, eax);
    ctx->set_x86_reg_value(e_x86_register::k_ebx, ebx);
    ctx->set_x86_reg_value(e_x86_register::k_ecx, ecx);
    ctx->set_x86_reg_value(e_x86_register::k_edx, edx);

    return true;
}

static bool dispatch_hook(const uint64_t address, c_emulator_ctx* ctx) {
    if (ctx->stops_on_import() && ctx->get_imports()->find_import_by_address(address)) {
        ctx->stop(address);
        return false;
    }

    const auto hook = ctx->get_hook(address);

    const auto is_x86 = ctx->get_arch() == e_architecture::k_x86;
    const auto sp_reg = is_x86 ? e_x86_register::k_esp : e_x86_register::k_rsp;

    auto sp = ctx->get_x86_reg_value(sp_reg);
    const auto ret_addr = is_x86 ? ctx->read<uint32_t>(sp).value() : ctx->read<uint64_t>(sp).value();

    if (!hook) {
        printf("exception thrown - 0x%llX (ret addy 0x%llX)\n", address, ret_addr);

        throw std::runtime_error("unexpected bp!");
    }

    /*
    if (hook->m_name != "GetProcessHeap" && hook->m_name != "RtlFreeHeap" && hook->m_name != "RtlAllocateHeap" &&
        hook->m_name != "RtlReAllocateHeap") {
        printf("[+] calling %s from 0x%llX, ret addr 0x%llX...\n", hook->m_name.c_str(), address, ret_addr);
    }*/

    const auto arg_count = hook->m_arg_count;

    // both INT3 and protected-fetch hooks see the actual hooked address.
    ctx->set_pc(address);
    hook->m_function(ctx);

    if (ctx->is_stopped()) {
        ctx->pause();
        return false;
    }

    // adjust SP as if a RET has been made
    sp += is_x86 ? sizeof(uint32_t) * (1ULL + arg_count) : sizeof(uint64_t);

    ctx->set_x86_reg_value(sp_reg, sp);
    ctx->set_pc(ret_addr);

    return true;
}

bool c_emulator_ctx::on_invalid_memory(const e_memory_access type, const uint64_t address, const size_t size) {
    if (type == e_memory_access::k_read_protected || type == e_memory_access::k_write_protected) {
        if (c_memory::overlaps_shared_data(address, size)) {
            return false;
        }

        const auto end = address + size;

        for (auto page = address & ~0xFFFULL; page < end; page += 0x1000) {
            const auto permissions = m_backend->get_permissions(page) | k_permission_read | k_permission_write;

            if (m_backend->protect_memory(page, 0x1000, permissions) != e_emulator_error::k_ok) {
                return false;
            }
        }

        m_hook_resume = get_pc();
        pause();
        return false;
    }

    if (type != e_memory_access::k_fetch_protected) {
        return false;
    }

    if (m_stop_on_import && m_imports->find_import_by_address(address)) {
        stop(address);
        return false;
    }

    if (!get_hook(address)) {
        return false;
    }

    if (dispatch_hook(address, this)) {
        m_hook_resume = get_pc();
    }

    pause();
    return false;
}

c_emulator_ctx::c_emulator_ctx(c_emulator* emulator, std::unique_ptr<c_emulator_backend> backend,
    const std::shared_ptr<c_memory_manager>& memory_manager) : m_backend(std::move(backend)),
    m_emulator(emulator), m_memory_manager(memory_manager) {
    //
    m_int_trace = m_backend->add_interrupt_hook([this](const uint32_t vector) {
        if (vector != 3) {
            throw std::runtime_error("emulator ctx: unexpected interruption/exception");
        }

        dispatch_hook(get_pc() - 1, this);
        return true;
    });

    m_cpuid_trace = m_backend->add_instruction_hook(e_instruction_hook::k_cpuid,
        [this](uint32_t) {
            return cpuid_callback(this);
        });

    m_syscall_trace = m_backend->add_instruction_hook(e_instruction_hook::k_syscall, [](uint32_t) -> bool {
        throw std::runtime_error("unexpected syscall");
    });

    m_invalid_trace = m_backend->add_memory_hook(e_memory_hook::k_invalid,
        [this](e_memory_access type, uint64_t address, size_t size, int64_t) {
            return on_invalid_memory(type, address, size);
        }, 1, 0);

    m_imports = std::make_shared<c_imports>(this);

    m_shared_data_trace = m_backend->add_memory_hook(e_memory_hook::k_read,
        [this](e_memory_access, uint64_t, size_t, int64_t) {
            const auto &data = m_memory_manager->get_shared_data();

            if (m_backend->write_memory(c_memory::k_shared_data_base, &data, sizeof(data)) != e_emulator_error::k_ok) {
                throw std::runtime_error("emulator ctx: failed to update shared data");
            }

            return false;
        }, c_memory::k_shared_data_base, c_memory::k_shared_data_base + c_memory::k_shared_data_size - 1);
}

c_emulator_ctx::~c_emulator_ctx() = default;

e_architecture c_emulator_ctx::get_arch() const {
    return m_emulator->get_arch();
}

e_emulator_error c_emulator_ctx::read_memory(const uint64_t address, void *data, const size_t size) const {
    if (c_memory::overlaps_shared_data(address, size)) {
        const auto &shared = m_memory_manager->get_shared_data();

        if (m_backend->write_memory(c_memory::k_shared_data_base, &shared, sizeof(shared)) != e_emulator_error::k_ok) {
            return e_emulator_error::k_error;
        }
    }

    return m_backend->read_memory(address, data, size);
}

e_emulator_error c_emulator_ctx::write_memory(const uint64_t address, const void *data, const size_t size) const {
    if (c_memory::overlaps_shared_data(address, size)) {
        return e_emulator_error::k_error;
    }

    return m_backend->write_memory(address, data, size);
}

e_emulator_error c_emulator_ctx::map_memory(const uint64_t address, const uint64_t size, const uint32_t permissions) const {
    return m_backend->map_memory(address, size, permissions);
}

e_emulator_error c_emulator_ctx::unmap_memory(const uint64_t address, const uint64_t size) const {
    return m_backend->unmap_memory(address, size);
}

e_emulator_error c_emulator_ctx::protect_memory(const uint64_t address, const uint64_t size, const uint32_t permissions) const {
    return m_backend->protect_memory(address, size, permissions);
}

std::shared_ptr<c_memory> c_emulator_ctx::get_memory() const {
    return m_memory_manager;
}

std::shared_ptr<c_imports> c_emulator_ctx::get_imports() const {
    return m_imports;
}

c_themida_unpacker * c_emulator_ctx::get_themida_unpacker() const {
    return m_themida_unpacker;
}

const std::vector<uint8_t>& c_emulator_ctx::get_original_file_mapping() const {
    return m_memory_manager->get_pe_image()->get_original_mapping();
}

namespace {
    std::string file_name(std::string path) {
        if (const auto separator = path.find_last_of("/\\"); separator != std::string::npos) {
            path.erase(0, separator + 1);
        }

        for (auto &character : path) {
            if (character >= 'A' && character <= 'Z') {
                character += 'a' - 'A';
            }
        }

        return path;
    }
}

void c_emulator_ctx::set_file_sources(const std::string &input_name, const std::string &license_name,
    std::vector<uint8_t> license) {
    //
    if (!m_file_handles.empty()) {
        throw std::runtime_error("emulator ctx: file sources are already in use");
    }

    const auto input = file_name(input_name);
    const auto license_file = file_name(license_name);

    if (input.empty() || (!license_name.empty() && (license_file.empty() || license_file == input))) {
        throw std::runtime_error("emulator ctx: input and license filenames must be distinct");
    }

    m_file_sources.clear();
    m_license_file = std::move(license);
    m_file_sources.emplace(input, &get_original_file_mapping());

    if (!license_name.empty()) {
        m_file_sources.emplace(license_file, &m_license_file);
    }
}

uint64_t c_emulator_ctx::open_file(const std::string &path) {
    const auto file = m_file_sources.find(file_name(path));
    const auto data = file == m_file_sources.end() ? &get_original_file_mapping() : file->second;

    const auto handle = m_next_handle++;
    m_file_handles.emplace(handle, s_file_handle{data, data->size(), 0, false});

    return handle;
}

const c_emulator_ctx::s_file_handle* c_emulator_ctx::get_file_handle(const uint64_t handle, const bool mapping) {
    const auto file = m_file_handles.find(handle);
    return file == m_file_handles.end() || file->second.m_is_mapping != mapping ? nullptr : &file->second;
}

uint64_t c_emulator_ctx::create_file_mapping(const uint64_t handle, const uint64_t size, const uint32_t protection) {
    const auto file = get_file_handle(handle, false);

    const auto data = file ? file->m_data : &get_original_file_mapping();
    const auto file_size = file ? file->m_size : data->size();

    if (!handle || !file_size || size > file_size) {
        return 0;
    }

    const s_file_handle mapping{data, size ? size : file_size, protection, true};
    const auto mapping_handle = m_next_handle++;

    m_file_handles.emplace(mapping_handle, mapping);

    return mapping_handle;
}

bool c_emulator_ctx::close_file_handle(const uint64_t handle) {
    return m_file_handles.erase(handle) != 0;
}

void c_emulator_ctx::set_themida_unpacker(c_themida_unpacker *unpacker) {
    m_themida_unpacker = unpacker;
}

uint64_t c_emulator_ctx::get_x86_reg_value(const e_x86_register reg) const {
    return m_backend->read_register(reg);
}

void c_emulator_ctx::set_x86_reg_value(const e_x86_register reg, const uint64_t value) const {
    m_backend->write_register(reg, value);
}

uint64_t c_emulator_ctx::get_arg(const uint32_t index) const {
    if (get_arch() == e_architecture::k_x86) {
        return read<uint32_t>(get_x86_reg_value(e_x86_register::k_esp) + 4ULL * (index + 1ULL)).value();
    }

    if (constexpr std::array regs = { e_x86_register::k_rcx, e_x86_register::k_rdx, e_x86_register::k_r8, e_x86_register::k_r9 };
        index < regs.size()) {
        //
        return get_x86_reg_value(regs[index]);
    }

    return read<uint64_t>(get_x86_reg_value(e_x86_register::k_rsp) + 8ULL * (index + 1ULL)).value();
}

void c_emulator_ctx::set_arg(const uint32_t index, const uint64_t value) {
    if (get_arch() == e_architecture::k_x86) {
        if (!write<uint32_t>(get_x86_reg_value(e_x86_register::k_esp) + 4ULL * (index + 1ULL),
            static_cast<uint32_t>(value))) {
            //
            throw std::runtime_error("emulator ctx: failed to write argument");
        }

        return;
    }

    if (constexpr std::array regs = { e_x86_register::k_rcx, e_x86_register::k_rdx, e_x86_register::k_r8, e_x86_register::k_r9 };
        index < regs.size()) {
        //
        set_x86_reg_value(regs[index], value);
        return;
    }

    if (!write<uint64_t>(get_x86_reg_value(e_x86_register::k_rsp) + 8ULL * (index + 1ULL), value)) {
        throw std::runtime_error("emulator ctx: failed to write argument");
    }
}

void c_emulator_ctx::set_result(const uint64_t value) const {
    set_x86_reg_value(get_arch() == e_architecture::k_x86 ? e_x86_register::k_eax : e_x86_register::k_rax, value);
}

void c_emulator_ctx::add_hook(const uint64_t address, const std::string& name,
    const std::function<void(c_emulator_ctx *)> &hook, const uint32_t arg_count) {
    //
    m_hooks.emplace(address, s_hooked_function{
        .m_address = address,
        .m_name = name,
        .m_function = hook,
        .m_arg_count = arg_count
    });
}

void c_emulator_ctx::remove_hook(const uint64_t address) {
    m_hooks.erase(address);
}

void c_emulator_ctx::add_mem_hook(const e_memory_hook kind, std::function<mem_callback_t> callback,
    const uint64_t start_address, const uint64_t end_address) {
    //
    remove_mem_hook(start_address);

    const auto id = m_backend->add_memory_hook(kind,
        [this, callback = std::move(callback)](e_memory_access type, uint64_t address, size_t size, int64_t value) {
            callback(this, type, address, static_cast<int>(size), value);
            return false;
        }, start_address, end_address);

    m_mem_hooks.emplace(start_address, id);
}

void c_emulator_ctx::remove_mem_hook(const uint64_t address) {
    const auto it = m_mem_hooks.find(address);

    if (it == m_mem_hooks.end()) {
        return;
    }

    m_backend->remove_hook(it->second);
    m_mem_hooks.erase(it);
}

void c_emulator_ctx::add_exception_handler(const uint64_t address) {
    m_exception_handlers.insert(address);
}

void c_emulator_ctx::remove_exception_handler(const uint64_t address) {
    m_exception_handlers.erase(address);
}

void c_emulator_ctx::raise_exception(const uint32_t exception_code) {
    if (m_exception_handlers.empty()) {
        return;
    }

    if (!m_exception_return_address) {
        m_exception_return_address = allocate_storage(0x1000);
    }

    const auto is_x86 = get_arch() == e_architecture::k_x86;

    constexpr uint64_t k_stack_size = 0x1000;
    constexpr uint64_t k_record_offset = 0x00;
    constexpr uint64_t k_pointers_offset = 0xA0;
    constexpr uint64_t k_context_offset = 0x100;
    constexpr size_t k_context_size = 0x4D0;

    const auto context_size = is_x86 ? 0x2CC : k_context_size;

    const auto saved = m_backend->save_state();
    const auto hook_resume = m_hook_resume;
    const auto exception_stack = allocate_storage(k_stack_size);

    const auto record_address = exception_stack + k_record_offset;
    const auto pointers_address = exception_stack + k_pointers_offset;
    const auto context_address = exception_stack + k_context_offset;
    const auto return_address = m_exception_return_address;
    const auto stack_pointer = exception_stack + k_stack_size - 0x28;

    unthemidator::windows::s_exception_record record{};
    record.exception_code = exception_code;
    record.exception_address = get_pc();

    unthemidator::windows::s_exception_pointers pointers{};
    pointers.exception_record = record_address;
    pointers.context_record = context_address;

    std::array<uint8_t, k_context_size> context{};

    const auto write_field = [&](const size_t offset, const auto value) {
        memcpy(context.data() + offset, &value, sizeof(value));
    };

    if (is_x86) {
        write_field(0, uint32_t{0x00010007});
    } else {
        write_field(0x30, uint32_t{0x00100003});
    }

    constexpr std::array x86_regs = {
        e_x86_register::k_gs, e_x86_register::k_fs, e_x86_register::k_es, e_x86_register::k_ds,
        e_x86_register::k_edi, e_x86_register::k_esi, e_x86_register::k_ebx, e_x86_register::k_edx, e_x86_register::k_ecx, e_x86_register::k_eax,
        e_x86_register::k_ebp, e_x86_register::k_eip, e_x86_register::k_cs, e_x86_register::k_eflags, e_x86_register::k_esp, e_x86_register::k_ss
    };

    const auto capture = [&](const size_t offset, const e_x86_register reg) {
        write_field(offset, get_x86_reg_value(reg));
    };

    if (is_x86) {
        for (size_t i = 0; i < x86_regs.size(); ++i) {
            write_field(0x8C + i * 4, static_cast<uint32_t>(get_x86_reg_value(x86_regs[i])));
        }
    } else {
        capture(0x78, e_x86_register::k_rax);
        capture(0x80, e_x86_register::k_rcx);
        capture(0x88, e_x86_register::k_rdx);
        capture(0x90, e_x86_register::k_rbx);
        capture(0x98, e_x86_register::k_rsp);
        capture(0xA0, e_x86_register::k_rbp);
        capture(0xA8, e_x86_register::k_rsi);
        capture(0xB0, e_x86_register::k_rdi);
        capture(0xB8, e_x86_register::k_r8);
        capture(0xC0, e_x86_register::k_r9);
        capture(0xC8, e_x86_register::k_r10);
        capture(0xD0, e_x86_register::k_r11);
        capture(0xD8, e_x86_register::k_r12);
        capture(0xE0, e_x86_register::k_r13);
        capture(0xE8, e_x86_register::k_r14);
        capture(0xF0, e_x86_register::k_r15);
        capture(0xF8, e_x86_register::k_rip);

        write_field(0x44, static_cast<uint32_t>(get_x86_reg_value(e_x86_register::k_eflags)));
    }

    const auto check_write = [&](const uint64_t address, const void *data, const size_t size) {
        if (m_backend->write_memory(address, data, size) != e_emulator_error::k_ok) {
            throw std::runtime_error("failed to write exception data");
        }
    };

    try {
        if (is_x86) {
            std::array<uint32_t, 20> record32{};
            record32[0] = exception_code;
            record32[3] = static_cast<uint32_t>(get_pc());
            const std::array pointers32 = { static_cast<uint32_t>(record_address), static_cast<uint32_t>(context_address) };
            check_write(record_address, record32.data(), sizeof(record32));
            check_write(pointers_address, pointers32.data(), sizeof(pointers32));
        } else {
            check_write(record_address, &record, sizeof(record));
            check_write(pointers_address, &pointers, sizeof(pointers));
        }
        check_write(context_address, context.data(), context_size);

        for (const auto address : m_exception_handlers) {
            m_backend->restore_state(*saved);

            check_write(stack_pointer, &return_address, is_x86 ? 4 : 8);

            set_x86_reg_value(is_x86 ? e_x86_register::k_esp : e_x86_register::k_rsp, stack_pointer);
            set_arg(0, pointers_address);
            set_pc(address);

            if (const auto err = emulate(address, return_address, 0);
                err != e_emulator_error::k_ok) {
                throw std::runtime_error("exception handler failed to return: " + m_backend->error_message());
            }

            if (m_stop_requested) {
                const auto stopped_pc = get_pc();

                m_backend->restore_state(*saved);

                free_storage(exception_stack);
                stop(stopped_pc);
                return;
            }

            if (static_cast<int32_t>(get_x86_reg_value(e_x86_register::k_eax)) != -1) {
                continue;
            }

            if (m_backend->read_memory(context_address, context.data(), context_size) != e_emulator_error::k_ok) {
                throw std::runtime_error("failed to read exception context");
            }

            m_backend->restore_state(*saved);

            const auto apply = [&](const size_t offset, const e_x86_register reg) {
                uint64_t value = 0;
                memcpy(&value, context.data() + offset, sizeof(value));
                set_x86_reg_value(reg, value);
            };

            if (is_x86) {
                for (size_t i = 0; i < x86_regs.size(); ++i) {
                    uint32_t value = 0;
                    memcpy(&value, context.data() + 0x8C + i * 4, sizeof(value));
                    set_x86_reg_value(x86_regs[i], value);
                }
            } else {
                apply(0x78, e_x86_register::k_rax);
                apply(0x80, e_x86_register::k_rcx);
                apply(0x88, e_x86_register::k_rdx);
                apply(0x90, e_x86_register::k_rbx);
                apply(0x98, e_x86_register::k_rsp);
                apply(0xA0, e_x86_register::k_rbp);
                apply(0xA8, e_x86_register::k_rsi);
                apply(0xB0, e_x86_register::k_rdi);
                apply(0xB8, e_x86_register::k_r8);
                apply(0xC0, e_x86_register::k_r9);
                apply(0xC8, e_x86_register::k_r10);
                apply(0xD0, e_x86_register::k_r11);
                apply(0xD8, e_x86_register::k_r12);
                apply(0xE0, e_x86_register::k_r13);
                apply(0xE8, e_x86_register::k_r14);
                apply(0xF0, e_x86_register::k_r15);
                apply(0xF8, e_x86_register::k_rip);

                uint32_t eflags = 0;
                memcpy(&eflags, context.data() + 0x44, sizeof(eflags));
                set_x86_reg_value(e_x86_register::k_eflags, eflags);
            }

            m_hook_resume = hook_resume;
            free_storage(exception_stack);
            return;
        }
    } catch (...) {
        m_hook_resume = hook_resume;
        m_backend->restore_state(*saved);
        free_storage(exception_stack);
        throw;
    }

    m_hook_resume = hook_resume;
    m_backend->restore_state(*saved);
    free_storage(exception_stack);
}

void c_emulator_ctx::run_thread(const uint64_t address, const uint64_t end, const uint64_t param) {
    const auto saved = m_backend->save_state();

    constexpr uint32_t k_stack_size = 0x10000;

    const auto stack = allocate_storage(k_stack_size);
    const auto hook_resume = m_hook_resume;
    const auto is_x86 = get_arch() == e_architecture::k_x86;
    const auto sp = stack + k_stack_size - (is_x86 ? 8 : 0x28);

    try {
        if (!(is_x86 ? write<uint32_t>(sp, static_cast<uint32_t>(end)) : write<uint64_t>(sp, end))) {
            throw std::runtime_error("failed to write thread return address");
        }

        set_x86_reg_value(is_x86 ? e_x86_register::k_esp : e_x86_register::k_rsp, sp);
        set_arg(0, param);
        set_pc(address);

        if (const auto err = emulate(address, end, 0); err != e_emulator_error::k_ok) {
            throw std::runtime_error("thread emulation failed: " + m_backend->error_message());
        }
    } catch (...) {
        m_hook_resume = hook_resume;

        m_backend->restore_state(*saved);
        free_storage(stack);

        throw;
    }

    const auto stopped_pc = get_pc();

    m_hook_resume = m_stop_requested ? std::nullopt : hook_resume;

    m_backend->restore_state(*saved);
    free_storage(stack);

    if (m_stop_requested) {
        stop(stopped_pc);
    }
}

uint64_t c_emulator_ctx::create_process_snapshot(const uint32_t flags, const uint32_t process_id) {
    const auto handle = m_next_handle++;

    m_process_snapshots.emplace(handle, s_process_snapshot{
        .m_flags = flags,
        .m_process_id = process_id,
    });

    return handle;
}

c_emulator_ctx::s_process_snapshot* c_emulator_ctx::get_process_snapshot(const uint64_t handle) {
    const auto it = m_process_snapshots.find(handle);
    return it == m_process_snapshots.end() ? nullptr : &it->second;
}

bool c_emulator_ctx::close_process_snapshot(const uint64_t handle) {
    return m_process_snapshots.erase(handle) != 0;
}

const s_hooked_function* c_emulator_ctx::get_hook(const uint64_t address) {
    const auto hook = m_hooks.find(address);

    if (hook == m_hooks.end()) {
        return nullptr;
    }

    return &hook->second;
}

uint64_t c_emulator_ctx::map_dummy_module(const std::vector<uint8_t> &image, const std::string &name) const {
    const auto image_base = m_memory_manager->allocate_helper_stub(static_cast<uint32_t>(image.size()));

    auto err = m_backend->map_memory(image_base, page_up(image.size(), 0x1000), k_permission_read);

    if (err != e_emulator_error::k_ok) {
        throw std::runtime_error("emulator ctx: failed to map dummy module: " + std::to_string(static_cast<int>(err)));
    }

    err = m_backend->write_memory(image_base, image.data(), image.size());

    if (err != e_emulator_error::k_ok) {
        throw std::runtime_error("emulator ctx: failed to write dummy module: " + std::to_string(static_cast<int>(err)));
    }

    m_memory_manager->tag_region(image_base, name);
    return image_base;
}

void c_emulator_ctx::require_clr_support() {
    if (m_emulator->get_backend() != e_emulator_backend::k_unicorn) {
        stop(get_pc());
        throw std::runtime_error(".NET unpacking is only supported with the unicorn emulator backend");
    }
}

void c_emulator_ctx::stop(const uint64_t address) {
    m_stop_requested = true;
    m_hook_resume.reset();

    set_pc(address);
    pause();
}

void c_emulator_ctx::pause() const {
    m_backend->stop();
}

void c_emulator_ctx::return_from_call(const uint32_t arg_count) {
    const auto is_x86 = get_arch() == e_architecture::k_x86;
    const auto sp_reg = is_x86 ? e_x86_register::k_esp : e_x86_register::k_rsp;
    const auto sp = get_x86_reg_value(sp_reg);
    const auto address = is_x86 ? read<uint32_t>(sp).value() : read<uint64_t>(sp).value();

    set_x86_reg_value(sp_reg, sp + (is_x86 ? 4ULL * (arg_count + 1ULL) : 8ULL));
    set_pc(address);

    m_hook_resume = address;

    pause();
}

e_emulator_error c_emulator_ctx::emulate(uint64_t start, const uint64_t end, const size_t count) {
    if (!m_emulation_depth) {
        m_stop_requested = false;
    }

    ++m_emulation_depth;
    auto result = e_emulator_error::k_ok;

    try {
        while (!m_stop_requested) {
            m_hook_resume.reset();
            result = m_backend->run(start, end, count);

            if (m_stop_requested) {
                m_hook_resume.reset();

                if (result == e_emulator_error::k_fetch_protected || result == e_emulator_error::k_data_protected) {
                    result = e_emulator_error::k_ok;
                }

                break;
            }

            if (!m_hook_resume || (result != e_emulator_error::k_ok && result != e_emulator_error::k_fetch_protected &&
                result != e_emulator_error::k_data_protected)) {
                //
                break;
            }

            const auto retry = result == e_emulator_error::k_data_protected;
            start = *m_hook_resume;
            set_pc(start);
            result = e_emulator_error::k_ok;

            if ((count == 1 && !retry) || (end && start == end)) {
                break;
            }
        }
    } catch (...) {
        --m_emulation_depth;
        throw;
    }

    --m_emulation_depth;
    return result;
}

void c_emulator_ctx::single_step(std::function<mem_callback_t> on_mem) {
    std::vector<size_t> traces;

    try {
        if (on_mem) {
            for (const auto kind : { e_memory_hook::k_read, e_memory_hook::k_write, e_memory_hook::k_invalid }) {
                traces.push_back(m_backend->add_memory_hook(kind,
                    [this, &on_mem](e_memory_access type, uint64_t address, size_t size, int64_t value) {
                        if (type != e_memory_access::k_fetch_unmapped && type != e_memory_access::k_fetch_protected) {
                            on_mem(this, type, address, static_cast<int>(size), value);
                        }

                        return false;
                    }, 1, 0));
            }
        }

        if (emulate(get_pc(), 0, 1) != e_emulator_error::k_ok) {
            throw std::runtime_error("emulator ctx: single step failed: " + m_backend->error_message());
        }
    } catch (...) {
        for (const auto id : traces) {
            m_backend->remove_hook(id);
        }

        throw;
    }

    for (const auto id : traces) {
        m_backend->remove_hook(id);
    }
}

void c_emulator_ctx::run(const uint64_t start, const uint64_t end, std::function<code_callback_t> on_code,
    std::function<mem_callback_t> on_mem) {
    //
    std::vector<size_t> traces;

    try {
        if (on_code) {
            traces.push_back(m_backend->add_code_hook([this, &on_code](uint64_t address, uint32_t size) {
                on_code(this, address, size);
            }, 1, 0));
        }

        if (on_mem) {
            for (const auto kind : { e_memory_hook::k_read, e_memory_hook::k_write }) {
                traces.push_back(m_backend->add_memory_hook(kind,
                    [this, &on_mem](e_memory_access type, uint64_t address, size_t size, int64_t value) {
                        on_mem(this, type, address, static_cast<int>(size), value);
                        return false;
                    }, 1, 0));
            }
        }

        if (emulate(start, end, 0) != e_emulator_error::k_ok) {
            throw std::runtime_error("emulator ctx: emulation failed: " + m_backend->error_message());
        }
    } catch (...) {
        for (const auto id : traces) {
            m_backend->remove_hook(id);
        }

        throw;
    }

    for (const auto id : traces) {
        m_backend->remove_hook(id);
    }
}

uint64_t c_emulator_ctx::get_pc() const {
    switch (m_emulator->get_arch()) {
        case e_architecture::k_x86: {
            return get_x86_reg_value(e_x86_register::k_eip);
        }

        case e_architecture::k_amd64: {
            return get_x86_reg_value(e_x86_register::k_rip);
        }

        default:
            throw std::runtime_error("emulator ctx: unsupported architecture " +
                std::to_string(static_cast<int>(m_emulator->get_arch())));
    }
}

void c_emulator_ctx::set_pc(const uint64_t new_pc) const {
    switch (m_emulator->get_arch()) {
        case e_architecture::k_amd64: {
            m_backend->write_register(e_x86_register::k_rip, new_pc);
            break;
        }

        case e_architecture::k_x86: {
            const auto eip = static_cast<uint32_t>(new_pc);
            m_backend->write_register(e_x86_register::k_eip, eip);
            break;
        }

        default:
            throw std::runtime_error("emulator ctx: unsupported architecture");
    }
}

uint64_t c_emulator_ctx::allocate_heap(const uint64_t size) {
    if (size > 0xFFFFF000ULL) {
        return 0;
    }

    const auto capacity = static_cast<uint32_t>(page_up(size ? size : 1, 0x1000));
    const auto address = allocate_storage(capacity, "heap");

    m_heap_allocations.emplace(address, s_heap_allocation{
        .m_size = static_cast<uint32_t>(size),
        .m_capacity = capacity,
    });

    return address;
}

bool c_emulator_ctx::free_heap(const uint64_t address) {
    if (!address) {
        return true;
    }

    if (!m_heap_allocations.contains(address) || !free_storage(address)) {
        return false;
    }

    m_heap_allocations.erase(address);
    return true;
}

uint64_t c_emulator_ctx::reallocate_heap(const uint64_t address, const uint64_t size, const uint32_t flags) {
    const auto entry = m_heap_allocations.find(address);

    if (entry == m_heap_allocations.end() || size > 0xFFFFF000ULL) {
        return 0;
    }

    const auto [entry_size, entry_capacity] = entry->second;

    if (size <= entry_capacity) {
        if (flags & 0x8 && size > entry_size) {
            const std::vector<uint8_t> zeros(size - entry_size, 0);

            if (m_backend->write_memory(address + entry_size, zeros.data(), zeros.size()) != e_emulator_error::k_ok) {
                return 0;
            }
        }

        entry->second.m_size = static_cast<uint32_t>(size);
        return address;
    }

    if (flags & 0x10) {
        return 0;
    }

    std::vector<uint8_t> contents(entry_size);
    if (!contents.empty() && m_backend->read_memory(address, contents.data(), contents.size()) != e_emulator_error::k_ok) {
        return 0;
    }

    const auto replacement = allocate_heap(size);
    if (!replacement) {
        return 0;
    }

    if ((!contents.empty() && m_backend->write_memory(replacement, contents.data(), contents.size()) != e_emulator_error::k_ok) ||
        !free_heap(address)) {
        //
        free_heap(replacement);
        return 0;
    }

    return replacement;
}

uint64_t c_emulator_ctx::allocate_storage(const uint32_t size, const std::string &tag) {
    const auto region_base = m_memory_manager->allocate_helper_stub(size);
    const auto aligned_size = m_memory_manager->get_region_size(region_base);

    if (const auto err = m_backend->map_memory(region_base, aligned_size, k_permission_all);
        err != e_emulator_error::k_ok) {
        //
        m_memory_manager->free_region(region_base);
        throw std::runtime_error("emulator ctx: failed to allocate region: " + std::to_string(static_cast<int>(err)));
    }

    m_storage_allocations.insert(region_base);

    if (!tag.empty()) {
        std::stringstream tag_with_addr_stream;
        tag_with_addr_stream << tag;
        tag_with_addr_stream << "_0x" << std::hex << region_base;

        m_memory_manager->tag_region(region_base, tag_with_addr_stream.str());
    }

    return region_base;
}

bool c_emulator_ctx::free_storage(const uint64_t address) {
    if (!m_storage_allocations.contains(address)) {
        return false;
    }

    if (const auto size = m_memory_manager->get_region_size(address);
        !size || m_backend->unmap_memory(address, size) != e_emulator_error::k_ok) {
        //
        return false;
    }

    m_storage_allocations.erase(address);

    return m_memory_manager->free_region(address);
}

uint64_t c_emulator_ctx::allocate_virtual(const uint64_t address, const uint64_t size) {
    if (!size || size > 0xFFFFF000ULL) {
        return 0;
    }

    if (!address) {
        const auto base = allocate_storage(static_cast<uint32_t>(size), "vm");
        const auto capacity = m_memory_manager->get_region_size(base);

        m_storage_allocations.erase(base);
        m_virtual_allocations.emplace(base, s_virtual_allocation{std::vector<bool>(capacity / 0x1000, true)});

        return base;
    }

    auto entry = m_virtual_allocations.upper_bound(address);

    if (entry == m_virtual_allocations.begin()) {
        return 0;
    }

    --entry;

    const auto capacity = entry->second.m_committed_pages.size() * 0x1000;
    const auto offset = address - entry->first;

    if (offset >= capacity || size > capacity - offset) {
        return 0;
    }

    const auto first_page = offset / 0x1000;
    const auto last_page = page_up(offset + size, 0x1000) / 0x1000;

    std::vector<size_t> mapped_pages{};

    for (auto page = first_page; page < last_page; ++page) {
        if (entry->second.m_committed_pages[page]) {
            continue;
        }

        if (m_backend->map_memory(entry->first + page * 0x1000, 0x1000, k_permission_all) != e_emulator_error::k_ok) {
            for (const auto mapped_page : mapped_pages) {
                m_backend->unmap_memory(entry->first + mapped_page * 0x1000, 0x1000);
                entry->second.m_committed_pages[mapped_page] = false;
            }

            return 0;
        }

        entry->second.m_committed_pages[page] = true;
        mapped_pages.push_back(page);
    }

    return entry->first + first_page * 0x1000;
}

bool c_emulator_ctx::free_virtual(const uint64_t address, const uint64_t size, const uint32_t type) {
    auto entry = m_virtual_allocations.upper_bound(address);

    if (entry == m_virtual_allocations.begin() || (type != 0x8000 && type != 0x4000)) {
        return false;
    }

    --entry;

    const auto capacity = entry->second.m_committed_pages.size() * 0x1000;
    const auto offset = address - entry->first;

    if (offset >= capacity || size > capacity - offset || (type == 0x8000 && (offset || size)) || (!size && offset)) {
        return false;
    }

    const auto first_page = offset / 0x1000;
    const auto last_page = size ? page_up(offset + size, 0x1000) / 0x1000 : capacity / 0x1000;

    for (auto page = first_page; page < last_page; ++page) {
        if (!entry->second.m_committed_pages[page]) {
            continue;
        }

        const auto page_address = entry->first + page * 0x1000;

        if (m_backend->unmap_memory(page_address, 0x1000) != e_emulator_error::k_ok) {
            return false;
        }

        entry->second.m_committed_pages[page] = false;
        m_memory_manager->write_memory(page_address, std::vector<uint8_t>(0x1000, 0));
    }

    if (type == 0x8000) {
        m_memory_manager->free_region(entry->first);
        m_virtual_allocations.erase(entry);
    }

    return true;
}

void c_emulator_ctx::initialize_windows_ldr() const {
    const auto is_x86 = get_arch() == e_architecture::k_x86;
    const uint32_t ptr_size = is_x86 ? 4 : 8;

    if (get_arch() != e_architecture::k_amd64 && get_arch() != e_architecture::k_x86) {
        throw std::runtime_error("unsupported architecture");
    }

    const auto read_ptr = [&](uint64_t address) -> uint64_t {
        uint64_t value = 0;

        if (m_backend->read_memory(address, &value, ptr_size) != e_emulator_error::k_ok) {
            throw std::runtime_error("failed to read Windows loader memory");
        }

        return value;
    };

    const auto write = [&](uint64_t address, const void *data, size_t size) {
        if (m_backend->write_memory(address, data, size) != e_emulator_error::k_ok) {
            throw std::runtime_error("failed to write Windows loader memory");
        }
    };

    const auto write32 = [&](uint64_t address, uint32_t value) {
        write(address, &value, sizeof(value));
    };

    const auto write_ptr = [&](uint64_t address, uint64_t value) {
        write(address, &value, ptr_size);
    };

    uint64_t gs_base = 0;

    if (!is_x86) {
        gs_base = get_x86_reg_value(e_x86_register::k_gs_base);
    }

    const uint64_t teb_base = is_x86 ? m_memory_manager->get_address_by_tag("TEB").value() : gs_base;
    const uint64_t peb_base = read_ptr(teb_base + (is_x86 ? 0x30 : 0x60));
    const uint64_t ldr_base = read_ptr(peb_base + (is_x86 ? 0x0C : 0x18));

    if (!teb_base || !peb_base || !ldr_base) {
        throw std::runtime_error("Windows loader environment is not initialized");
    }

    const uint64_t ntdll_base = m_imports->load_module("ntdll.dll");

    if (!ntdll_base) {
        throw std::runtime_error("failed to load ntdll.dll");
    }

    // Extract image metadata from the mapped ntdll.dll.
    uint16_t dos_magic = 0;
    uint32_t nt_offset = 0;
    uint32_t nt_signature = 0;
    uint16_t optional_magic = 0;
    uint32_t entry_rva = 0;
    uint32_t image_size = 0;

    const auto read = [&](uint64_t address, void *data, size_t size) {
        if (m_backend->read_memory(address, data, size) != e_emulator_error::k_ok) {
            throw std::runtime_error("failed to read ntdll.dll headers");
        }
    };

    read(ntdll_base, &dos_magic, sizeof(dos_magic));
    read(ntdll_base + 0x3C, &nt_offset, sizeof(nt_offset));

    if (dos_magic != 0x5A4D || nt_offset > 0x1000 - 0x60) {
        throw std::runtime_error("invalid ntdll.dll DOS header");
    }

    const uint64_t nt_header = ntdll_base + nt_offset;
    const uint64_t optional_header = nt_header + 4 + 20;

    read(nt_header, &nt_signature, sizeof(nt_signature));
    read(optional_header, &optional_magic, sizeof(optional_magic));

    if (nt_signature != 0x00004550 || optional_magic != (is_x86 ? 0x10B : 0x20B)) {
        throw std::runtime_error("invalid ntdll.dll PE32+ headers");
    }

    read(optional_header + 0x10, &entry_rva, sizeof(entry_rva));
    read(optional_header + 0x38, &image_size, sizeof(image_size));

    if (!image_size || entry_rva >= image_size ||
        ntdll_base > std::numeric_limits<uint64_t>::max() - image_size) {
        throw std::runtime_error("invalid ntdll.dll image metadata");
    }

    constexpr uint64_t k_page_size = 0x1000;
    constexpr uint64_t k_full_name_offset = 0x100;
    constexpr uint64_t k_base_name_offset = 0x180;

    constexpr char16_t k_full_name[] = u"C:\\Windows\\System32\\ntdll.dll";
    constexpr char16_t k_base_name[] = u"ntdll.dll";

    const uint64_t entry_base = m_memory_manager->allocate_helper_stub(k_page_size);

    if (!entry_base || entry_base > std::numeric_limits<uint64_t>::max() - k_page_size) {
        throw std::runtime_error("invalid LDR entry address");
    }

    std::array<uint8_t, k_page_size> entry{};

    const auto set16 = [&](size_t offset, uint16_t value) {
        std::memcpy(entry.data() + offset, &value, sizeof(value));
    };

    const auto set32 = [&](size_t offset, uint32_t value) {
        std::memcpy(entry.data() + offset, &value, sizeof(value));
    };

    const auto set_ptr = [&](size_t offset, uint64_t value) {
        std::memcpy(entry.data() + offset, &value, ptr_size);
    };

    const auto set_unicode_string = [&](size_t offset, uint64_t string_offset,
        const char16_t *value, size_t byte_size) {
        //
        const auto length = static_cast<uint16_t>(byte_size - sizeof(char16_t));
        const auto maximum_length = static_cast<uint16_t>(byte_size);

        set16(offset, length);
        set16(offset + 2, maximum_length);
        set_ptr(offset + ptr_size, entry_base + string_offset);

        std::memcpy(entry.data() + string_offset, value, byte_size);
    };

    // LDR_DATA_TABLE_ENTRY: list links
    const std::array<uint64_t, 3> k_entry_list_offsets = { 0, 2ULL * ptr_size, 4ULL * ptr_size };
    const std::array k_ldr_list_offsets = { 8ULL + ptr_size, 8ULL + 3 * ptr_size, 8ULL + 5 * ptr_size };

    for (size_t i = 0; i < k_entry_list_offsets.size(); ++i) {
        const uint64_t head = ldr_base + k_ldr_list_offsets[i];
        const uint64_t node = entry_base + k_entry_list_offsets[i];

        // LIST_ENTRY.Flink / LIST_ENTRY.Blink
        set_ptr(k_entry_list_offsets[i], head);
        set_ptr(k_entry_list_offsets[i] + ptr_size, head);
    }

    set_ptr(is_x86 ? 0x18 : 0x30, ntdll_base);
    set_ptr(is_x86 ? 0x1C : 0x38, entry_rva ? ntdll_base + entry_rva : 0);
    set32(is_x86 ? 0x20 : 0x40, image_size);

    set_unicode_string(is_x86 ? 0x24 : 0x48, k_full_name_offset,
        k_full_name, sizeof(k_full_name));

    set_unicode_string(is_x86 ? 0x2C : 0x58, k_base_name_offset,
        k_base_name, sizeof(k_base_name));

    // Map and populate LDR_DATA_TABLE_ENTRY and both Unicode strings
    if (m_backend->map_memory(entry_base, k_page_size, k_permission_read | k_permission_write) != e_emulator_error::k_ok) {
        throw std::runtime_error("failed to map LDR entry");
    }

    write(entry_base, entry.data(), entry.size());

    // Initialize PEB_LDR_DATA fields
    write32(ldr_base + 0x00, is_x86 ? 0x30 : 0x58);

    constexpr uint8_t initialized = 1;
    write(ldr_base + 0x04, &initialized, sizeof(initialized));

    // Link all three lists to the single entry
    for (size_t i = 0; i < k_ldr_list_offsets.size(); ++i) {
        const uint64_t head = ldr_base + k_ldr_list_offsets[i];
        const uint64_t node = entry_base + k_entry_list_offsets[i];

        write_ptr(head, node);
        write_ptr(head + ptr_size, node);
    }
}
