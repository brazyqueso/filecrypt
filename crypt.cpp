#include "crypt.h"
#include <cstring>
#include <fstream>

static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha_block(uint32_t s[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

static void sha_raw(Sha256* st, const uint8_t* p, size_t n) {
    while (n) {
        int take = 64 - st->bl;
        if ((size_t)take > n) take = (int)n;
        memcpy(st->b + st->bl, p, take);
        st->bl += take; p += take; n -= take;
        if (st->bl == 64) { sha_block(st->s, st->b); st->bl = 0; }
    }
}

void sha256_init(Sha256* st) {
    st->s[0]=0x6a09e667; st->s[1]=0xbb67ae85; st->s[2]=0x3c6ef372; st->s[3]=0xa54ff53a;
    st->s[4]=0x510e527f; st->s[5]=0x9b05688c; st->s[6]=0x1f83d9ab; st->s[7]=0x5be0cd19;
    st->n = 0; st->bl = 0;
}
void sha256_upd(Sha256* st, const uint8_t* p, size_t n) {
    st->n += n;
    sha_raw(st, p, n);
}
void sha256_fin(Sha256* st, uint8_t out[32]) {
    uint64_t bits = st->n * 8;
    uint8_t one = 0x80, z = 0;
    sha_raw(st, &one, 1);
    while (st->bl != 56) sha_raw(st, &z, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - 8*i));
    sha_raw(st, lenb, 8);
    for (int i = 0; i < 8; i++) {
        out[i*4] = (uint8_t)(st->s[i] >> 24);
        out[i*4+1] = (uint8_t)(st->s[i] >> 16);
        out[i*4+2] = (uint8_t)(st->s[i] >> 8);
        out[i*4+3] = (uint8_t)st->s[i];
    }
}
void sha256(const uint8_t* p, size_t n, uint8_t out[32]) {
    Sha256 st; sha256_init(&st); sha256_upd(&st, p, n); sha256_fin(&st, out);
}

static void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64];
    memset(k, 0, 64);
    if (klen > 64) sha256(key, klen, k);
    else memcpy(k, key, klen);
    uint8_t ip[64], op[64];
    for (int i = 0; i < 64; i++) { ip[i] = (uint8_t)(k[i] ^ 0x36); op[i] = (uint8_t)(k[i] ^ 0x5c); }
    Sha256 st; uint8_t inner[32];
    sha256_init(&st); sha256_upd(&st, ip, 64); sha256_upd(&st, msg, mlen); sha256_fin(&st, inner);
    sha256_init(&st); sha256_upd(&st, op, 64); sha256_upd(&st, inner, 32); sha256_fin(&st, out);
    memset(k, 0, 64); memset(inner, 0, 32);
}

void pbkdf2_sha256(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t out[32]) {
    std::vector<uint8_t> msg(slen + 4);
    memcpy(msg.data(), salt, slen);
    msg[slen]=0; msg[slen+1]=0; msg[slen+2]=0; msg[slen+3]=1;
    uint8_t u[32], t[32];
    hmac_sha256(pw, pwlen, msg.data(), msg.size(), u);
    memcpy(t, u, 32);
    for (uint32_t i = 1; i < iters; i++) {
        hmac_sha256(pw, pwlen, u, 32, u);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
    memset(u, 0, 32); memset(t, 0, 32);
}

static void qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl(d, 16);
    c += d; b ^= c; b = rotl(b, 12);
    a += b; d ^= a; d = rotl(d, 8);
    c += d; b ^= c; b = rotl(b, 7);
}

static void chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]) {
    uint32_t s[16], w[16];
    s[0]=0x61707865; s[1]=0x3320646e; s[2]=0x79622d32; s[3]=0x6b206574;
    for (int i = 0; i < 8; i++) s[4+i] = rd32(key + i*4);
    s[12] = counter;
    s[13] = rd32(nonce); s[14] = rd32(nonce+4); s[15] = rd32(nonce+8);
    memcpy(w, s, sizeof s);
    for (int i = 0; i < 10; i++) {
        qr(w[0],w[4],w[8],w[12]); qr(w[1],w[5],w[9],w[13]);
        qr(w[2],w[6],w[10],w[14]); qr(w[3],w[7],w[11],w[15]);
        qr(w[0],w[5],w[10],w[15]); qr(w[1],w[6],w[11],w[12]);
        qr(w[2],w[7],w[8],w[13]); qr(w[3],w[4],w[9],w[14]);
    }
    for (int i = 0; i < 16; i++) wr32(out + i*4, w[i] + s[i]);
}

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                       const uint8_t* in, uint8_t* out, size_t n) {
    uint8_t block[64];
    size_t off = 0;
    while (off < n) {
        chacha_block(key, nonce, counter++, block);
        size_t take = n - off; if (take > 64) take = 64;
        for (size_t i = 0; i < take; i++) out[off+i] = in[off+i] ^ block[i];
        off += take;
    }
    memset(block, 0, 64);
}

static void poly_mac(const uint8_t otk[32], const uint8_t* msg, size_t n, uint8_t tag[16]) {
    uint8_t rc[16];
    memcpy(rc, otk, 16);
    rc[3]&=15; rc[7]&=15; rc[11]&=15; rc[15]&=15;
    rc[4]&=252; rc[8]&=252; rc[12]&=252;
    uint32_t t0=rd32(rc), t1=rd32(rc+4), t2=rd32(rc+8), t3=rd32(rc+12);
    uint32_t r0 = t0 & 0x3ffffff;
    uint32_t r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
    uint32_t r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
    uint32_t r3 = ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
    uint32_t r4 = (t3 >> 8);
    uint32_t s1=r1*5, s2=r2*5, s3=r3*5, s4=r4*5;
    uint32_t h0=0,h1=0,h2=0,h3=0,h4=0;
    size_t off = 0;
    while (off < n) {
        int take = (int)((n-off) > 16 ? 16 : (n-off));
        uint8_t blk[16]; memset(blk, 0, 16); memcpy(blk, msg+off, take);
        if (take < 16) blk[take] = 1;
        uint32_t b0=rd32(blk), b1=rd32(blk+4), b2=rd32(blk+8), b3=rd32(blk+12);
        h0 += b0 & 0x3ffffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x3ffffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x3ffffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x3ffffff;
        h4 += (b3 >> 8);
        if (take == 16) h4 += (1u << 24);
        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;
        h0 = (uint32_t)d0 & 0x3ffffff; d1 += d0 >> 26;
        h1 = (uint32_t)d1 & 0x3ffffff; d2 += d1 >> 26;
        h2 = (uint32_t)d2 & 0x3ffffff; d3 += d2 >> 26;
        h3 = (uint32_t)d3 & 0x3ffffff; d4 += d3 >> 26;
        h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += (uint32_t)(d4 >> 26) * 5;
        h1 += h0 >> 26; h0 &= 0x3ffffff;
        off += take;
    }
    h1 += h0 >> 26; h0 &= 0x3ffffff;
    h2 += h1 >> 26; h1 &= 0x3ffffff;
    h3 += h2 >> 26; h2 &= 0x3ffffff;
    h4 += h3 >> 26; h3 &= 0x3ffffff;
    h0 += (h4 >> 26) * 5; h4 &= 0x3ffffff;
    h1 += h0 >> 26; h0 &= 0x3ffffff;
    uint32_t g0 = h0 + 5;
    uint32_t g1 = h1 + (g0 >> 26); g0 &= 0x3ffffff;
    uint32_t g2 = h2 + (g1 >> 26); g1 &= 0x3ffffff;
    uint32_t g3 = h3 + (g2 >> 26); g2 &= 0x3ffffff;
    uint32_t g4 = h4 + (g3 >> 26) - (1u << 26); g3 &= 0x3ffffff;
    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    uint64_t f0 = (uint64_t)h0 | ((uint64_t)h1 << 26) | ((uint64_t)h2 << 52);
    uint64_t f1 = (h2 >> 12) | ((uint64_t)h3 << 14) | ((uint64_t)h4 << 40);
    uint64_t ss0 = rd32(otk+16) | ((uint64_t)rd32(otk+20) << 32);
    uint64_t ss1 = rd32(otk+24) | ((uint64_t)rd32(otk+28) << 32);
    __uint128_t acc = (__uint128_t)f0 + ss0;
    uint64_t o0 = (uint64_t)acc; acc >>= 64;
    acc += f1 + ss1;
    uint64_t o1 = (uint64_t)acc;
    wr32(tag, (uint32_t)o0); wr32(tag+4, (uint32_t)(o0 >> 32));
    wr32(tag+8, (uint32_t)o1); wr32(tag+12, (uint32_t)(o1 >> 32));
}

int ct_eq(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void make_otk(const uint8_t key[32], const uint8_t nonce[12], uint8_t otk[32]) {
    uint8_t block[64];
    chacha_block(key, nonce, 0, block);
    memcpy(otk, block, 32);
    memset(block, 0, 64);
}

void aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t* pt, size_t n, std::vector<uint8_t>& ct, uint8_t tag[16]) {
    ct.resize(n);
    if (n) chacha_xor(key, nonce, 1, pt, ct.data(), n);
    uint8_t otk[32];
    make_otk(key, nonce, otk);
    std::vector<uint8_t> mac(ct.begin(), ct.end());
    while (mac.size() % 16) mac.push_back(0);
    uint8_t lens[16]; memset(lens, 0, 16); wr64(lens+8, n);
    mac.insert(mac.end(), lens, lens+16);
    poly_mac(otk, mac.data(), mac.size(), tag);
    memset(otk, 0, 32);
}

int aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t* ct, size_t n, const uint8_t tag[16], std::vector<uint8_t>& pt) {
    uint8_t otk[32], got[16];
    make_otk(key, nonce, otk);
    std::vector<uint8_t> mac(ct, ct+n);
    while (mac.size() % 16) mac.push_back(0);
    uint8_t lens[16]; memset(lens, 0, 16); wr64(lens+8, n);
    mac.insert(mac.end(), lens, lens+16);
    poly_mac(otk, mac.data(), mac.size(), got);
    memset(otk, 0, 32);
    if (!ct_eq(got, tag, 16)) return 0;
    pt.resize(n);
    if (n) chacha_xor(key, nonce, 1, ct, pt.data(), n);
    return 1;
}

int fill_rand(uint8_t* p, size_t n) {
#ifdef _WIN32
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextA(&prov, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return 0;
    BOOL ok = CryptGenRandom(prov, (DWORD)n, p);
    CryptReleaseContext(prov, 0);
    return ok ? 1 : 0;
#else
    std::ifstream f("/dev/urandom", std::ios::binary);
    if (!f) return 0;
    f.read((char*)p, (std::streamsize)n);
    return f.gcount() == (std::streamsize)n;
#endif
}
