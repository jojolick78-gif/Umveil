#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>

namespace
{
    using GetProtectedMessage = std::uint32_t (WINAPI*)(
        char* output,
        std::uint32_t outputCapacity);

    constexpr char kExpected[] =
        "UMVEIL NATIVE SAMPLE: encrypted payload decrypted successfully.";
}

int main()
{
    HMODULE module = LoadLibraryW(L"UmveilProtectedSample.dll");
    if (module == nullptr)
    {
        std::cerr << "FAIL: LoadLibraryW error " << GetLastError() << "\n";
        return 1;
    }

    FARPROC address = GetProcAddress(module, "UmveilGetProtectedMessage");
    if (address == nullptr)
    {
        std::cerr << "FAIL: exported function not found.\n";
        FreeLibrary(module);
        return 1;
    }

    GetProtectedMessage getMessage = nullptr;
    static_assert(sizeof(getMessage) == sizeof(address));
    std::memcpy(&getMessage, &address, sizeof(getMessage));
    std::array<char, 256> output{};
    const std::uint32_t bytesWritten = getMessage(
        output.data(), static_cast<std::uint32_t>(output.size()));

    const bool valid = bytesWritten == sizeof(kExpected) &&
        std::memcmp(output.data(), kExpected, sizeof(kExpected)) == 0;

    FreeLibrary(module);

    if (!valid)
    {
        std::cerr << "FAIL: AES-GCM payload authentication/decryption failed.\n";
        return 1;
    }

    std::cout << "PASS: native DLL loaded; authenticated payload decrypted.\n";
    std::cout << output.data() << "\n";
    return 0;
}
