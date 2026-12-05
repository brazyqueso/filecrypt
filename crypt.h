#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

struct Sha256 {
    uint32_t s[8];
    uint64_t n;
    uint8_t b[64];
    int bl;
};

void sha256_init(Sha256* st);
void sha256_upd(Sha256* st, const uint8_t* p, size_t n);
void sha256_fin(Sha256* st, uint8_t out[32]);
void sha256(const uint8_t* p, size_t n, uint8_t out[32]);
void pbkdf2_sha256(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t out[32]);
int fill_rand(uint8_t* p, size_t n);
int ct_eq(const uint8_t* a, const uint8_t* b, size_t n);
void aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t* pt, size_t n, std::vector<uint8_t>& ct, uint8_t tag[16]);
int aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t* ct, size_t n, const uint8_t tag[16], std::vector<uint8_t>& pt);
