#ifndef DEVIRTUALIZER_UTILS_HPP
#define DEVIRTUALIZER_UTILS_HPP

#include <filesystem>
#include "../emulator/c_emulator_backend.hpp"
#include <Zydis/Register.h>
#include <fstream>
#include <vector>
#include <iostream>

namespace utils {
    inline e_x86_register get_emulator_reg(const ZydisRegister reg) {
        switch (reg) {
            case ZYDIS_REGISTER_RAX:
                return e_x86_register::k_rax;
            case ZYDIS_REGISTER_RCX:
                return e_x86_register::k_rcx;
            case ZYDIS_REGISTER_RBX:
                return e_x86_register::k_rbx;
            case ZYDIS_REGISTER_RDX:
                return e_x86_register::k_rdx;
            case ZYDIS_REGISTER_RBP:
                return e_x86_register::k_rbp;
            case ZYDIS_REGISTER_RSP:
                return e_x86_register::k_rsp;
            case ZYDIS_REGISTER_RDI:
                return e_x86_register::k_rdi;
            case ZYDIS_REGISTER_RSI:
                return e_x86_register::k_rsi;
            case ZYDIS_REGISTER_R8:
                return e_x86_register::k_r8;
            case ZYDIS_REGISTER_R9:
                return e_x86_register::k_r9;
            case ZYDIS_REGISTER_R10:
                return e_x86_register::k_r10;
            case ZYDIS_REGISTER_R11:
                return e_x86_register::k_r11;
            case ZYDIS_REGISTER_R12:
                return e_x86_register::k_r12;
            case ZYDIS_REGISTER_R13:
                return e_x86_register::k_r13;
            case ZYDIS_REGISTER_R14:
                return e_x86_register::k_r14;
            case ZYDIS_REGISTER_R15:
                return e_x86_register::k_r15;
            case ZYDIS_REGISTER_RIP:
                return e_x86_register::k_rip;

            case ZYDIS_REGISTER_EAX:
                return e_x86_register::k_eax;
            case ZYDIS_REGISTER_EIP:
                return e_x86_register::k_eip;
            case ZYDIS_REGISTER_EBP:
                return e_x86_register::k_ebp;
            case ZYDIS_REGISTER_EDI:
                return e_x86_register::k_edi;
            case ZYDIS_REGISTER_ESP:
                return e_x86_register::k_esp;
            case ZYDIS_REGISTER_EDX:
                return e_x86_register::k_edx;
            case ZYDIS_REGISTER_EBX:
                return e_x86_register::k_ebx;

            default:
                break;
        }

        if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM15) {
            return static_cast<e_x86_register>(static_cast<uint32_t>(e_x86_register::k_xmm0) +
                static_cast<uint32_t>(reg - ZYDIS_REGISTER_YMM0));
        }

        throw std::runtime_error("unknown register: "+std::to_string(reg));
    }

    inline std::vector<uint8_t> read_file(const std::string &path) {
        std::ifstream f(path, std::ios::binary);

        if (!f) {
            std::cerr << "failed to open " << path << " for reading\n";
            return {};
        }

        f.seekg(0, std::ios::end);
        std::vector<uint8_t> buf((f.tellg()));
        f.seekg(0, std::ios::beg);
        f.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));

        return buf;
    }

}

#endif //DEVIRTUALIZER_UTILS_HPP
