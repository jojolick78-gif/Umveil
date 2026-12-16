#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <cstring>

namespace
{
    // Demo-only key: it is deliberately embedded to make this a self-contained
    // reverse-engineering sample. A real application must not keep its only
    // decryption secret in the same binary as its ciphertext.
    constexpr std::array<UCHAR, 32> kEmbeddedKey{
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
    };

    constexpr std::array<UCHAR, 12> kNonce{
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
        0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB
    };

    constexpr std::array<UCHAR, 64> kCiphertext{
        0xFC, 0x82, 0x69, 0xB3, 0x37, 0x63, 0x3C, 0x5D,
        0x9D, 0x59, 0x42, 0x81, 0xCF, 0x25, 0xD0, 0xFA,
        0x21, 0x77, 0xAF, 0x39, 0x5A, 0xF0, 0x60, 0xEE,
        0x15, 0x2E, 0xE1, 0x07, 0x79, 0x09, 0x63, 0x8F,
        0x5D, 0x96, 0x47, 0x44, 0x07, 0x75, 0x29, 0x57,
        0xB0, 0xB8, 0xFA, 0xCD, 0xE3, 0x0E, 0x93, 0xA8,
        0x8B, 0xAC, 0x33, 0x71, 0xC5, 0x4A, 0xAD, 0x13,
        0x33, 0x36, 0xE6, 0x2C, 0x41, 0x87, 0x87, 0x77
    };

    constexpr std::array<UCHAR, 16> kAuthenticationTag{
        0xE0, 0x6C, 0x90, 0x5F, 0xE5, 0x7A, 0x8C, 0xDB,
        0xF1, 0xAF, 0xA1, 0x8A, 0x1D, 0x8F, 0x2D, 0xF7
    };

    constexpr char kAssociatedData[] = "Umveil.NativeProtectedSample.v1";
}

// Decrypts a fixed demonstration payload into a caller-owned buffer.
// Returns the number of bytes written (including the terminating NUL), or 0
// on error. It does not load, inject into, or modify any other process.
extern "C" __declspec(dllexport)
std::uint32_t WINAPI UmveilGetProtectedMessage(
    char* output,
    std::uint32_t outputCapacity)
{
    constexpr std::uint32_t kRequiredCapacity =
        static_cast<std::uint32_t>(kCiphertext.size());

    if (output == nullptr || outputCapacity < kRequiredCapacity)
        return 0;

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE keyHandle = nullptr;
    std::array<UCHAR, 1024> keyObject{};
    std::array<UCHAR, kEmbeddedKey.size()> workingKey = kEmbeddedKey;
    std::array<UCHAR, kCiphertext.size()> plaintext{};
    ULONG keyObjectLength = 0;
    ULONG propertyBytes = 0;
    ULONG bytesWritten = 0;
    bool succeeded = false;

    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_AES_ALGORITHM, nullptr, 0);

    if (BCRYPT_SUCCESS(status))
    {
        status = BCryptSetProperty(
            algorithm,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(
                const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)),
            0);
    }

    if (BCRYPT_SUCCESS(status))
    {
        status = BCryptGetProperty(
            algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&keyObjectLength),
            static_cast<ULONG>(sizeof(keyObjectLength)),
            &propertyBytes,
            0);
    }

    if (BCRYPT_SUCCESS(status) &&
        propertyBytes == sizeof(keyObjectLength) &&
        keyObjectLength > 0 &&
        keyObjectLength <= keyObject.size())
    {
        status = BCryptGenerateSymmetricKey(
            algorithm,
            &keyHandle,
            keyObject.data(),
            keyObjectLength,
            workingKey.data(),
            static_cast<ULONG>(workingKey.size()),
            0);
    }
    else if (BCRYPT_SUCCESS(status))
    {
        status = STATUS_INVALID_BUFFER_SIZE;
    }

    if (BCRYPT_SUCCESS(status))
    {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo{};
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = const_cast<PUCHAR>(kNonce.data());
        authInfo.cbNonce = static_cast<ULONG>(kNonce.size());
        authInfo.pbAuthData = reinterpret_cast<PUCHAR>(
            const_cast<char*>(kAssociatedData));
        authInfo.cbAuthData = static_cast<ULONG>(sizeof(kAssociatedData) - 1);
        authInfo.pbTag = const_cast<PUCHAR>(kAuthenticationTag.data());
        authInfo.cbTag = static_cast<ULONG>(kAuthenticationTag.size());

        status = BCryptDecrypt(
            keyHandle,
            const_cast<PUCHAR>(kCiphertext.data()),
            static_cast<ULONG>(kCiphertext.size()),
            &authInfo,
            nullptr,
            0,
            plaintext.data(),
            static_cast<ULONG>(plaintext.size()),
            &bytesWritten,
            0);

        succeeded = BCRYPT_SUCCESS(status) &&
            bytesWritten == kRequiredCapacity &&
            plaintext.back() == 0;
    }

    if (keyHandle != nullptr)
        BCryptDestroyKey(keyHandle);
    if (algorithm != nullptr)
        BCryptCloseAlgorithmProvider(algorithm, 0);

    if (succeeded)
        std::memcpy(output, plaintext.data(), bytesWritten);

    SecureZeroMemory(workingKey.data(), workingKey.size());
    SecureZeroMemory(keyObject.data(), keyObject.size());
    SecureZeroMemory(plaintext.data(), plaintext.size());

    return succeeded ? static_cast<std::uint32_t>(bytesWritten) : 0;
}

// Keep DLL initialization intentionally inert. No work is done under the
// loader lock; all demo behavior is explicit through the exported function.
BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)
{
    return TRUE;
}
