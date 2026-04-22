/**
 * Unsynchronized Robustly Anamorphic ElGamal - Course Project (Strengthened)
 *
 * Inspired by "Anamorphic Encryption, Revisited" (Section 5.2, Construction 9).
 * NOT a full mathematical implementation of the paper.
 *
 * Key simplifications:
 *   - Toy PRF (SplitMix64-style)
 *   - Small parameters: p = 10007, sigma = tau = 16, covert space = 16
 *   - Modular-additive simplification for composing r from t and m_hat
 *   - R_tau implemented as simple modular reduction
 *   - uint64_t instead of big-int; mt19937 instead of CSPRNG
 */

#include <iostream>
#include <cstdint>
#include <random>
#include <tuple>
#include <cassert>
#include <optional>
#include <vector>
#include <unordered_map>
#include <chrono>
#include <string>

using namespace std;

// =====================================================================
// Demo Configuration (centralized parameters)
// =====================================================================

struct DemoConfig {
    uint64_t p;                 // prime modulus
    uint64_t g;                 // generator of Z_p*
    uint32_t covert_space;      // covert message space size (MAX_MHAT)
    uint32_t sigma;             // sender-side x-state space size
    uint32_t tau;               // R_tau extraction buckets
    uint32_t max_attempts;      // safety cap for aEnc repeat-until loop
};

// Demo parameters. With p=10007 and sigma=tau=16, the acceptance
// probability of R_tau(g^r)==y is ~1/tau = 6.25%, so aEnc typically
// needs <20 attempts. max_attempts=10000 is a generous safety bound.
constexpr DemoConfig CFG = {
    .p = 10007,
    .g = 5,
    .covert_space = 16,
    .sigma = 16,
    .tau = 16,
    .max_attempts = 10000
};

// =====================================================================
// Structures
// =====================================================================

struct PublicParams {
    uint64_t p;
    uint64_t g;
};

struct PublicKey {
    uint64_t h;  // h = g^x mod p
};

struct PrivateKey {
    uint64_t x;
};

// ElGamal ciphertext: c1 = g^r, c2 = m * h^r.
// The randomness structure is carried by c1.
struct Ciphertext {
    uint64_t c1;
    uint64_t c2;
};

// Double key shared between anamorphic sender and receiver.
struct DoubleKey {
    uint64_t prf_key;                       // secret PRF key K
    uint32_t sigma;                         // x-state space size
    uint32_t tau;                           // R_tau parameter
    unordered_map<uint64_t, uint8_t> T;     // T[g^{m_hat}] = m_hat
};

// aEnc result: includes attempt count for analysis / report.
struct AnamorphicEncResult {
    bool success;
    Ciphertext ct;
    int attempts;
};

// =====================================================================
// Helper Functions
// =====================================================================

uint64_t mod_pow(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t result = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp & 1) result = (result * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return result;
}

int64_t extended_gcd(int64_t a, int64_t b, int64_t& x, int64_t& y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    int64_t x1, y1;
    int64_t g = extended_gcd(b, a % b, x1, y1);
    x = y1;
    y = x1 - (a / b) * y1;
    return g;
}

// Modular inverse. Requires gcd(a,m)==1; asserts otherwise.
int64_t mod_inverse(int64_t a, int64_t m) {
    int64_t x, y;
    int64_t g = extended_gcd(a, m, x, y);
    assert(g == 1 && "mod_inverse: a and m must be coprime");
    int64_t inv = x % m;
    if (inv < 0) inv += m;
    return inv;
}

// =====================================================================
// Base ElGamal Layer
// =====================================================================

pair<PublicKey, PrivateKey> keygen(const PublicParams& params) {
    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint64_t> dist(1, params.p - 2);

    uint64_t x = dist(rng);
    uint64_t h = mod_pow(params.g, x, params.p);
    return {PublicKey{h}, PrivateKey{x}};
}

Ciphertext encrypt_with_randomness(const PublicParams& params, const PublicKey& pk,
                                    uint64_t m, uint64_t r) {
    assert(m > 0 && m < params.p);     // m in Z_p^*
    assert(r > 0 && r <= params.p - 2);

    uint64_t c1 = mod_pow(params.g, r, params.p);
    uint64_t h_r = mod_pow(pk.h, r, params.p);
    uint64_t c2 = (m * h_r) % params.p;
    return Ciphertext{c1, c2};
}

Ciphertext encrypt(const PublicParams& params, const PublicKey& pk, uint64_t m) {
    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint64_t> dist(1, params.p - 2);

    uint64_t r = dist(rng);
    return encrypt_with_randomness(params, pk, m, r);
}

uint64_t decrypt(const PublicParams& params, const PrivateKey& sk, const Ciphertext& ct) {
    uint64_t s = mod_pow(ct.c1, sk.x, params.p);
    uint64_t s_inv = mod_inverse(static_cast<int64_t>(s), static_cast<int64_t>(params.p));
    return (ct.c2 * s_inv) % params.p;
}

// =====================================================================
// PRF / Tag Extraction
// =====================================================================

// Toy PRF (SplitMix64-style). NOT cryptographically secure.
uint64_t prf(uint64_t key, uint64_t input) {
    uint64_t x = key + input * 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    x = x ^ (x >> 31);
    return x;
}

// R_tau: maps a group element to [0, tau-1].
// Receiver extracts this tag from c1 to avoid enumerating the tau space.
uint32_t R_tau(uint64_t group_element, uint32_t tau) {
    return static_cast<uint32_t>(group_element % tau);
}

// =====================================================================
// Anamorphic Extension Layer
// =====================================================================

// Validates demo configuration and generates the double key.
// Precomputes lookup table T[g^{m_hat} mod p] = m_hat.
DoubleKey aGen(const PublicParams& params, const DemoConfig& cfg) {
    // Sanity checks: parameters must be positive and consistent.
    assert(cfg.sigma > 0 && "sigma must be positive");
    assert(cfg.tau > 0 && "tau must be positive");
    assert(cfg.covert_space > 0 && "covert_space must be positive");
    assert(cfg.max_attempts > 0 && "max_attempts must be positive");
    // For this small demo, g^{m_hat} with m_hat < covert_space is unlikely
    // to collide modulo p=10007 because covert_space=16 << p.
    assert(cfg.covert_space < params.p && "covert_space must be smaller than p");

    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint64_t> dist(1, params.p - 2);

    uint64_t prf_key = dist(rng);

    unordered_map<uint64_t, uint8_t> T;
    for (uint8_t m_hat = 0; m_hat < cfg.covert_space; ++m_hat) {
        T[mod_pow(params.g, m_hat, params.p)] = m_hat;
    }

    return DoubleKey{prf_key, cfg.sigma, cfg.tau, T};
}

// Anamorphic encryption with attempt-count tracking.
//
// Unsynchronized design (inspired by Construction 9):
//   1. Sample (x, y) where x in [sigma], y in [tau].
//   2. t = PRF(K, (x, y)).
//   3. r = t + m_hat (modular-add simplification).
//   4. Accept if R_tau(g^r) == y. This "writes back" y into c1 = g^r.
//   5. Output standard ElGamal ciphertext (c1, c2).
//
// If no valid (x, y) is found within max_attempts, returns success=false.
AnamorphicEncResult aEnc(const PublicParams& params, const PublicKey& pk,
                          uint64_t m, uint8_t m_hat, const DoubleKey& dk,
                          uint32_t max_attempts) {
    assert(m_hat < dk.T.size() && "Covert message out of configured space");

    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint32_t> x_dist(0, dk.sigma - 1);
    uniform_int_distribution<uint32_t> y_dist(0, dk.tau - 1);

    for (int attempt = 1; attempt <= static_cast<int>(max_attempts); ++attempt) {
        uint32_t x = x_dist(rng);
        uint32_t y = y_dist(rng);

        uint64_t prf_input = (static_cast<uint64_t>(x) << 32) | static_cast<uint64_t>(y);
        uint64_t t = prf(dk.prf_key, prf_input);
        uint64_t t_mapped = (t % (params.p - 2)) + 1;
        uint64_t r = ((t_mapped - 1 + m_hat) % (params.p - 2)) + 1;

        if (R_tau(mod_pow(params.g, r, params.p), dk.tau) == y) {
            return AnamorphicEncResult{true, encrypt_with_randomness(params, pk, m, r), attempt};
        }
    }

    // Failed to find a valid (x, y) within the attempt budget.
    return AnamorphicEncResult{false, Ciphertext{0, 0}, static_cast<int>(max_attempts)};
}

// Convenience overload using the global demo config.
AnamorphicEncResult aEnc(const PublicParams& params, const PublicKey& pk,
                          uint64_t m, uint8_t m_hat, const DoubleKey& dk) {
    return aEnc(params, pk, m, m_hat, dk, CFG.max_attempts);
}

// Anamorphic decryption. Extracts covert message from c1, or nullopt.
//
// Recovery logic (inspired by Figure 13):
//   1. y = R_tau(c1)  (extract from ciphertext; no tau enumeration).
//   2. Enumerate x in [0, sigma-1].
//   3. For each x, recompute t = PRF(K, (x, y)), then s = c1 * g^{-t}.
//   4. If s in T, return T[s] = m_hat.
//   5. If no match, return nullopt (robustness: normal ciphertexts rejected).
optional<uint8_t> aDec(const PublicParams& params, const DoubleKey& dk, const Ciphertext& ct) {
    uint32_t y = R_tau(ct.c1, dk.tau);

    for (uint32_t x = 0; x < dk.sigma; ++x) {
        uint64_t prf_input = (static_cast<uint64_t>(x) << 32) | static_cast<uint64_t>(y);
        uint64_t t = prf(dk.prf_key, prf_input);
        uint64_t t_mapped = (t % (params.p - 2)) + 1;

        uint64_t g_inv = mod_pow(params.g, (params.p - 1) - t_mapped, params.p);
        uint64_t s = (ct.c1 * g_inv) % params.p;  // s = g^{m_hat} if correct

        auto it = dk.T.find(s);
        if (it != dk.T.end()) return it->second;
    }

    return nullopt;
}

// =====================================================================
// Utilities
// =====================================================================

void print_separator() {
    cout << "----------------------------------------" << endl;
}

// =====================================================================
// Tests
// =====================================================================

void run_tests(const PublicParams& params, const PublicKey& pk,
               const PrivateKey& sk, const DoubleKey& dk) {
    // Test A: Normal mode
    uint64_t normal_msg = 42;
    cout << "Test A: Normal Mode (m = " << normal_msg << ")" << endl;
    Ciphertext normal_ct = encrypt(params, pk, normal_msg);
    uint64_t normal_dec = decrypt(params, sk, normal_ct);
    cout << "  ct = (" << normal_ct.c1 << ", " << normal_ct.c2 << ")" << endl;
    cout << "  dec = " << normal_dec << " [" << (normal_msg == normal_dec ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

    // Test B: Anamorphic mode
    uint64_t anamorphic_msg = 123;
    uint8_t covert_msg = 7;
    cout << "Test B: Anamorphic Mode (m = " << anamorphic_msg
         << ", m_hat = " << static_cast<int>(covert_msg) << ")" << endl;
    auto enc_res = aEnc(params, pk, anamorphic_msg, covert_msg, dk);
    cout << "  aEnc attempts = " << enc_res.attempts << endl;
    uint64_t normal_dec2 = decrypt(params, sk, enc_res.ct);
    optional<uint8_t> covert_dec = aDec(params, dk, enc_res.ct);
    cout << "  ct = (" << enc_res.ct.c1 << ", " << enc_res.ct.c2 << ")" << endl;
    cout << "  normal dec = " << normal_dec2
         << " [" << (anamorphic_msg == normal_dec2 ? "PASS" : "FAIL") << "]" << endl;
    cout << "  aDec = " << (covert_dec.has_value() ? to_string(covert_dec.value()) : "nullopt")
         << " [" << (covert_dec.has_value() && covert_dec.value() == covert_msg ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

    // Test C: Robustness
    cout << "Test C: Robustness (normal ct -> aDec should return nullopt)" << endl;
    uint64_t robustness_msg = 777;
    Ciphertext robustness_ct = encrypt(params, pk, robustness_msg);
    uint64_t robustness_dec = decrypt(params, sk, robustness_ct);
    optional<uint8_t> robustness_aDec = aDec(params, dk, robustness_ct);
    cout << "  normal dec = " << robustness_dec
         << " [" << (robustness_msg == robustness_dec ? "PASS" : "FAIL") << "]" << endl;
    cout << "  aDec = " << (robustness_aDec.has_value() ? to_string(robustness_aDec.value()) : "nullopt")
         << " [" << (!robustness_aDec.has_value() ? "PASS" : "FAIL") << "]" << endl;
    if (robustness_aDec.has_value()) {
        cout << "  (Note: false positives possible with small demo parameters)" << endl;
    }
    print_separator();

    // Test D: Ciphertext comparison
    cout << "Test D: Ciphertext comparison" << endl;
    cout << "  Normal     : (" << normal_ct.c1 << ", " << normal_ct.c2 << ")" << endl;
    cout << "  Anamorphic : (" << enc_res.ct.c1 << ", " << enc_res.ct.c2 << ")" << endl;
    cout << "  Both are valid ElGamal ciphertexts; only r differs (random vs structured)." << endl;
    print_separator();

    // Test E: Multiple covert messages
    cout << "Test E: Multiple Covert Messages" << endl;
    uint8_t covert_messages[] = {0, 1, 3, 7, 15};
    bool all_pass = true;
    for (uint8_t m_hat : covert_messages) {
        auto res = aEnc(params, pk, anamorphic_msg, m_hat, dk);
        uint64_t dec_normal = decrypt(params, sk, res.ct);
        optional<uint8_t> dec_covert = aDec(params, dk, res.ct);
        bool pass = res.success && (dec_normal == anamorphic_msg)
                    && dec_covert.has_value() && (dec_covert.value() == m_hat);
        all_pass = all_pass && pass;
        cout << "  m_hat = " << static_cast<int>(m_hat)
             << " -> attempts=" << res.attempts
             << ", normal=" << dec_normal
             << ", aDec=" << (dec_covert.has_value() ? to_string(dec_covert.value()) : "nullopt")
             << " [" << (pass ? "PASS" : "FAIL") << "]" << endl;
    }
    cout << "  Overall: [" << (all_pass ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

    // Test F: Same covert message twice
    cout << "Test F: Same Covert Message Encrypted Twice" << endl;
    uint8_t same_covert = 11;
    auto res_f1 = aEnc(params, pk, anamorphic_msg, same_covert, dk);
    auto res_f2 = aEnc(params, pk, anamorphic_msg, same_covert, dk);
    optional<uint8_t> dec_f1 = aDec(params, dk, res_f1.ct);
    optional<uint8_t> dec_f2 = aDec(params, dk, res_f2.ct);
    bool f_pass = res_f1.success && res_f2.success
               && dec_f1.has_value() && dec_f1.value() == same_covert
               && dec_f2.has_value() && dec_f2.value() == same_covert;
    cout << "  ct1 = (" << res_f1.ct.c1 << ", " << res_f1.ct.c2 << ")  [attempts=" << res_f1.attempts << "]" << endl;
    cout << "  ct2 = (" << res_f2.ct.c1 << ", " << res_f2.ct.c2 << ")  [attempts=" << res_f2.attempts << "]" << endl;
    cout << "  aDec1=" << (dec_f1.has_value() ? to_string(dec_f1.value()) : "nullopt")
         << ", aDec2=" << (dec_f2.has_value() ? to_string(dec_f2.value()) : "nullopt")
         << " [" << (f_pass ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

    // Test G: Robustness stress test
    cout << "Test G: Robustness Stress Test (100 normal ciphertexts -> aDec)" << endl;
    int robust_trials = 100;
    int robust_rejected = 0;
    int robust_fp = 0;
    for (int i = 0; i < robust_trials; ++i) {
        Ciphertext ct = encrypt(params, pk, static_cast<uint64_t>(100 + i));
        auto dec = aDec(params, dk, ct);
        if (dec.has_value()) ++robust_fp;
        else ++robust_rejected;
    }
    cout << "  trials=" << robust_trials
         << ", rejected=" << robust_rejected
         << ", false_positives=" << robust_fp << endl;
    cout << "  [" << (robust_fp == 0 ? "PASS" : "PARTIAL") << "]" << endl;
    print_separator();

    // Test H: Anamorphic recovery stress test
    cout << "Test H: Anamorphic Recovery Stress Test (50 random covert messages)" << endl;
    int ani_trials = 50;
    int ani_pass = 0;
    int ani_fail = 0;
    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint8_t> mhat_dist(0, static_cast<uint8_t>(CFG.covert_space - 1));
    for (int i = 0; i < ani_trials; ++i) {
        uint8_t m_hat = mhat_dist(rng);
        auto res = aEnc(params, pk, anamorphic_msg, m_hat, dk);
        if (!res.success) {
            ++ani_fail;
            continue;
        }
        uint64_t d_normal = decrypt(params, sk, res.ct);
        auto d_covert = aDec(params, dk, res.ct);
        bool ok = (d_normal == anamorphic_msg) && d_covert.has_value() && (d_covert.value() == m_hat);
        if (ok) ++ani_pass; else ++ani_fail;
    }
    cout << "  trials=" << ani_trials
         << ", pass=" << ani_pass
         << ", fail=" << ani_fail << endl;
    cout << "  [" << (ani_fail == 0 ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

    // Test I: Attempt-count behavior
    cout << "Test I: aEnc Attempt Count Statistics (100 encryptions)" << endl;
    int n = 100;
    int min_at = INT32_MAX;
    int max_at = 0;
    long long sum_at = 0;
    int success_count = 0;
    for (int i = 0; i < n; ++i) {
        auto res = aEnc(params, pk, anamorphic_msg, static_cast<uint8_t>(i % CFG.covert_space), dk);
        if (res.success) {
            ++success_count;
            min_at = min(min_at, res.attempts);
            max_at = max(max_at, res.attempts);
            sum_at += res.attempts;
        }
    }
    if (success_count > 0) {
        double avg = static_cast<double>(sum_at) / success_count;
        cout << "  success=" << success_count << "/" << n
             << ", min=" << min_at
             << ", max=" << max_at
             << ", avg=" << avg << endl;
    } else {
        cout << "  All aEnc calls failed (unexpected)" << endl;
    }
    print_separator();
}

// =====================================================================
// Lightweight Benchmark
// =====================================================================

using Clock = chrono::high_resolution_clock;
using Duration = chrono::duration<double, micro>;

static double bench_normal_encrypt(const PublicParams& params, const PublicKey& pk, int n) {
    auto t0 = Clock::now();
    for (int i = 0; i < n; ++i) {
        encrypt(params, pk, static_cast<uint64_t>(1 + (i % (params.p - 1))));
    }
    auto t1 = Clock::now();
    return chrono::duration_cast<Duration>(t1 - t0).count() / n;
}

static double bench_anamorphic_encrypt(const PublicParams& params, const PublicKey& pk,
                                        const DoubleKey& dk, int n) {
    auto t0 = Clock::now();
    for (int i = 0; i < n; ++i) {
        aEnc(params, pk, 123, static_cast<uint8_t>(i % CFG.covert_space), dk);
    }
    auto t1 = Clock::now();
    return chrono::duration_cast<Duration>(t1 - t0).count() / n;
}

static double bench_normal_decrypt(const PublicParams& params, const PublicKey& pk,
                                    const PrivateKey& sk, int n) {
    vector<Ciphertext> cts;
    cts.reserve(n);
    for (int i = 0; i < n; ++i) {
        cts.push_back(encrypt(params, pk, static_cast<uint64_t>(1 + (i % (params.p - 1)))));
    }
    auto t0 = Clock::now();
    for (int i = 0; i < n; ++i) {
        decrypt(params, sk, cts[i]);
    }
    auto t1 = Clock::now();
    return chrono::duration_cast<Duration>(t1 - t0).count() / n;
}

static double bench_anamorphic_decrypt(const PublicParams& params, const PublicKey& pk,
                                        const PrivateKey& sk, const DoubleKey& dk, int n) {
    vector<Ciphertext> cts;
    cts.reserve(n);
    for (int i = 0; i < n; ) {
        auto res = aEnc(params, pk, 123, static_cast<uint8_t>(i % CFG.covert_space), dk);
        if (res.success) {
            cts.push_back(res.ct);
            ++i;
        }
        // retry on failure (extremely unlikely with max_attempts=10000)
    }
    auto t0 = Clock::now();
    for (int i = 0; i < n; ++i) {
        aDec(params, dk, cts[i]);
    }
    auto t1 = Clock::now();
    return chrono::duration_cast<Duration>(t1 - t0).count() / n;
}

void run_benchmark(const PublicParams& params, const PublicKey& pk,
                   const PrivateKey& sk, const DoubleKey& dk) {
    cout << "Benchmark (average time per operation, microseconds)" << endl;
    int n = 1000;
    cout << "  Normal encrypt   : " << bench_normal_encrypt(params, pk, n) << " us" << endl;
    cout << "  Anamorphic encrypt: " << bench_anamorphic_encrypt(params, pk, dk, n) << " us" << endl;
    cout << "  Normal decrypt   : " << bench_normal_decrypt(params, pk, sk, n) << " us" << endl;
    cout << "  Anamorphic decrypt: " << bench_anamorphic_decrypt(params, pk, sk, dk, n) << " us" << endl;
    print_separator();
}

// =====================================================================
// Main
// =====================================================================

int main() {
    PublicParams params{CFG.p, CFG.g};

    cout << "=== Unsynchronized Robustly Anamorphic ElGamal (Strengthened) ===" << endl;
    cout << "Config: p=" << CFG.p << ", g=" << CFG.g
         << ", covert_space=" << CFG.covert_space
         << ", sigma=" << CFG.sigma << ", tau=" << CFG.tau
         << ", max_attempts=" << CFG.max_attempts << endl;
    print_separator();

    auto [pk, sk] = keygen(params);
    cout << "Keygen: x=" << sk.x << ", h=" << pk.h << endl;

    DoubleKey dk = aGen(params, CFG);
    cout << "aGen: PRF_key=" << dk.prf_key
         << ", sigma=" << dk.sigma << ", tau=" << dk.tau
         << ", |T|=" << dk.T.size() << endl;
    print_separator();

    run_tests(params, pk, sk, dk);
    run_benchmark(params, pk, sk, dk);

    cout << "=== All tests and benchmark completed ===" << endl;
    return 0;
}
