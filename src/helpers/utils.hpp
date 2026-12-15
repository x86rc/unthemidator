#ifndef DEVIRTUALIZER_UTILS_HPP
#define DEVIRTUALIZER_UTILS_HPP

#include <filesystem>
#include <Zydis/Register.h>
#include <fstream>
#include <vector>
#include <iostream>

namespace utils {
    inline uint32_t get_emulator_reg(const ZydisRegister reg) {
        switch (reg) {
            case ZYDIS_REGISTER_RAX:
                return X86RC_REG_RAX;
            case ZYDIS_REGISTER_RCX:
                return X86RC_REG_RCX;
            case ZYDIS_REGISTER_RBX:
                return X86RC_REG_RBX;
            case ZYDIS_REGISTER_RDX:
                return X86RC_REG_RDX;
            case ZYDIS_REGISTER_RBP:
                return X86RC_REG_RBP;
            case ZYDIS_REGISTER_RSP:
                return X86RC_REG_RSP;
            case ZYDIS_REGISTER_RDI:
                return X86RC_REG_RDI;
            case ZYDIS_REGISTER_RSI:
                return X86RC_REG_RSI;
            case ZYDIS_REGISTER_R8:
                return X86RC_REG_R8;
            case ZYDIS_REGISTER_R9:
                return X86RC_REG_R9;
            case ZYDIS_REGISTER_R10:
                return X86RC_REG_R10;
            case ZYDIS_REGISTER_R11:
                return X86RC_REG_R11;
            case ZYDIS_REGISTER_R12:
                return X86RC_REG_R12;
            case ZYDIS_REGISTER_R13:
                return X86RC_REG_R13;
            case ZYDIS_REGISTER_R14:
                return X86RC_REG_R14;
            case ZYDIS_REGISTER_R15:
                return X86RC_REG_R15;
            case ZYDIS_REGISTER_RIP:
                return X86RC_REG_RIP;

            case ZYDIS_REGISTER_EAX:
                return X86RC_REG_EAX;
            case ZYDIS_REGISTER_EIP:
                return X86RC_REG_EIP;
            case ZYDIS_REGISTER_EBP:
                return X86RC_REG_EBP;
            case ZYDIS_REGISTER_EDI:
                return X86RC_REG_EDI;
            case ZYDIS_REGISTER_ESP:
                return X86RC_REG_ESP;
            case ZYDIS_REGISTER_EDX:
                return X86RC_REG_EDX;
            case ZYDIS_REGISTER_EBX:
                return X86RC_REG_EBX;

            default:
                break;
        }

        if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM15) {
            return X86RC_REG_XMM0 + static_cast<uint32_t>(reg - ZYDIS_REGISTER_YMM0);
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
