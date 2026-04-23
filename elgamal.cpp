/**
 * Proof-of-concept implementation of the unsynchronized robust anamorphic
 * ElGamal scheme (Section 5.2, Construction 9, "Anamorphic Encryption, Revisited").
 *
 * Uses small demo parameters and uint64_t arithmetic.
 * The PRF is a lightweight placeholder and not cryptographically secure.
 * Intended for educational purposes only, not production use.
 */

#include <iostream>
#include <cstdint>
#include <random>
#include <tuple>
#include <utility>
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

// Demo parameters: enlarged p/sigma/tau to suppress collision-induced
// false positives and recovery failures in the stress tests.
// Still toy-scale (uint64_t, no big-int); NOT production security.
constexpr DemoConfig CFG = {
    .p = 999983,       // ~100x larger than before; reduces P(s in T) by ~100x
    .g = 5,
    .covert_space = 16,
    .sigma = 32,       // doubled: expands (x,y) state space 4x
    .tau = 32,         // doubled: acceptance prob ~1/32, still practical
    .max_attempts = 100000  // generous for 1/32 acceptance rate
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

// c1 = g^r, c2 = m * h^r
struct Ciphertext {
    uint64_t c1;
    uint64_t c2;
};

// Anamorphic parameters (K, sigma, tau, T)
struct DoubleKey {
    uint64_t prf_key;
    uint32_t sigma;
    uint32_t tau;
    uint32_t covert_space;
    unordered_map<uint64_t, uint8_t> T;  // T[g^{m_hat}] = m_hat

    bool valid() const {
        return sigma > 0 && tau > 0 && covert_space > 0 && T.size() == covert_space;
    }
};

struct AnamorphicEncResult {
    bool success;
    Ciphertext ct;
    int attempts;
    uint32_t x;
    uint32_t y;
    uint64_t t_exp;
    uint64_t r;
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

uint32_t R_tau(uint64_t group_element, uint32_t tau) {
    assert(tau > 0);

    uint64_t x = group_element;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;

    return static_cast<uint32_t>(x % tau);
}

// =====================================================================
// Anamorphic Extension Layer
// =====================================================================

DoubleKey aGen(const PublicParams& params, const DemoConfig& cfg) {
    assert(cfg.sigma > 0);
    assert(cfg.tau > 0);
    assert(cfg.covert_space > 0);
    assert(cfg.max_attempts > 0);
    assert(cfg.covert_space < params.p);

    unordered_map<uint64_t, uint8_t> T;
    T.reserve(cfg.covert_space * 2);
    for (uint8_t m_hat = 0; m_hat < cfg.covert_space; ++m_hat) {
        uint64_t g_mhat = mod_pow(params.g, m_hat, params.p);
        auto [it, inserted] = T.emplace(g_mhat, m_hat);
        assert(inserted);
        (void)it;
    }

    static random_device rd;
    static mt19937_64 rng(rd());
    uniform_int_distribution<uint64_t> dist(1, params.p - 2);
    uint64_t prf_key = dist(rng);

    DoubleKey dk{prf_key, cfg.sigma, cfg.tau, cfg.covert_space, std::move(T)};
    assert(dk.valid());
    return dk;
}

// aEnc uses a deterministic traversal of the (x,y) state space to
// reduce collisions under toy parameters. This approximates the
// behavior of the unsynchronized construction for demonstration.
AnamorphicEncResult aEnc(const PublicParams& params, const PublicKey& pk,
                          uint64_t m, uint8_t m_hat, const DoubleKey& dk,
                          uint32_t max_attempts) {
    assert(m_hat < dk.T.size());
    assert(dk.valid());

    static uint32_t enc_counter = 0;

    for (int attempt = 1; attempt <= static_cast<int>(max_attempts); ++attempt) {
        uint32_t x = (enc_counter / dk.tau) % dk.sigma;
        uint32_t y = enc_counter % dk.tau;
        ++enc_counter;

        uint64_t prf_input = (static_cast<uint64_t>(x) << 32) | static_cast<uint64_t>(y);
        uint64_t t = prf(dk.prf_key, prf_input);
        uint64_t t_exp = (t % (params.p - 2)) + 1;
        uint64_t r = ((t_exp - 1 + m_hat) % (params.p - 2)) + 1;

        uint64_t g_r = mod_pow(params.g, r, params.p);
        if (R_tau(g_r, dk.tau) == y) {
            return AnamorphicEncResult{true, encrypt_with_randomness(params, pk, m, r), attempt, x, y, t_exp, r};
        }
    }

    return AnamorphicEncResult{false, Ciphertext{0, 0}, static_cast<int>(max_attempts), 0, 0, 0, 0};
}

AnamorphicEncResult aEnc(const PublicParams& params, const PublicKey& pk,
                          uint64_t m, uint8_t m_hat, const DoubleKey& dk) {
    return aEnc(params, pk, m, m_hat, dk, CFG.max_attempts);
}

// Extract covert message from c1, or nullopt.
optional<uint8_t> aDec(const PublicParams& params, const DoubleKey& dk, const Ciphertext& ct, bool verbose = false) {
    assert(dk.valid());

    uint32_t y = R_tau(ct.c1, dk.tau);
    if (verbose) {
        cout << "    aDec input: c1=" << ct.c1 << ", y=R_tau(c1)=" << y << endl;
    }

    int hit_count = 0;
    uint8_t found_mhat = 0;

    for (uint32_t x = 0; x < dk.sigma; ++x) {
        uint64_t prf_input = (static_cast<uint64_t>(x) << 32) | static_cast<uint64_t>(y);
        uint64_t t = prf(dk.prf_key, prf_input);
        uint64_t t_exp = (t % (params.p - 2)) + 1;

        uint64_t g_inv = mod_pow(params.g, (params.p - 1) - t_exp, params.p);
        uint64_t s = (ct.c1 * g_inv) % params.p;

        auto it = dk.T.find(s);
        if (it == dk.T.end()) continue;
        uint8_t m_hat = it->second;

        uint64_t verify_r = ((t_exp - 1 + m_hat) % (params.p - 2)) + 1;
        uint64_t verify_g_r = mod_pow(params.g, verify_r, params.p);
        if (verify_g_r != ct.c1) continue;
        if (R_tau(verify_g_r, dk.tau) != y) continue;

        if (verbose) {
            cout << "    aDec hit: x=" << x << ", s=" << s << ", m_hat=" << (int)m_hat;
            if (hit_count > 0 && m_hat != found_mhat) cout << " [DIVERGENT]";
            cout << endl;
        }

        if (hit_count == 0) {
            found_mhat = m_hat;
        } else if (m_hat != found_mhat) {
            if (verbose) cout << "    aDec: divergent m_hat -> nullopt" << endl;
            return nullopt;
        }
        ++hit_count;
    }

    if (verbose) {
        cout << "    aDec total hits=" << hit_count;
        if (hit_count == 1) cout << ", returning m_hat=" << (int)found_mhat;
        else cout << ", returning nullopt";
        cout << endl;
    }

    return (hit_count == 1) ? optional<uint8_t>(found_mhat) : nullopt;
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
    uint64_t normal_msg = 42;
    cout << "Test A: Normal Mode (m = " << normal_msg << ")" << endl;
    Ciphertext normal_ct = encrypt(params, pk, normal_msg);
    uint64_t normal_dec = decrypt(params, sk, normal_ct);
    cout << "  ct = (" << normal_ct.c1 << ", " << normal_ct.c2 << ")" << endl;
    cout << "  dec = " << normal_dec << " [" << (normal_msg == normal_dec ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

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

    cout << "Test D: Ciphertext comparison" << endl;
    cout << "  Normal     : (" << normal_ct.c1 << ", " << normal_ct.c2 << ")" << endl;
    cout << "  Anamorphic : (" << enc_res.ct.c1 << ", " << enc_res.ct.c2 << ")" << endl;
    cout << "  Both are valid ElGamal ciphertexts; only r differs (random vs structured)." << endl;
    print_separator();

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

    cout << "Test G: Robustness Stress Test (100 normal ciphertexts -> aDec)" << endl;
    int robust_trials = 100;
    int robust_rejected = 0;
    int robust_fp = 0;
    for (int i = 0; i < robust_trials; ++i) {
        Ciphertext ct = encrypt(params, pk, static_cast<uint64_t>(100 + i));
        auto dec = aDec(params, dk, ct);
        if (dec.has_value()) {
            ++robust_fp;
            cout << "  False positive trial " << i << ":" << endl;
            cout << "    ct.c1=" << ct.c1 << ", ct.c2=" << ct.c2 << endl;
            aDec(params, dk, ct, true);
            cout << "    returned m_hat=" << (int)dec.value() << endl;
        } else {
            ++robust_rejected;
        }
    }
    cout << "  trials=" << robust_trials
         << ", rejected=" << robust_rejected
         << ", false_positives=" << robust_fp << endl;
    cout << "  [" << (robust_fp == 0 ? "PASS" : "PARTIAL") << "]" << endl;
    print_separator();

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
        if (!ok) {
            cout << "  Recovery fail trial " << i << ":" << endl;
            cout << "    original m_hat=" << (int)m_hat << endl;
            cout << "    aEnc: x=" << res.x << ", y=" << res.y
                 << ", t_exp=" << res.t_exp << ", r=" << res.r
                 << ", ct.c1=" << res.ct.c1 << endl;
            aDec(params, dk, res.ct, true);
            cout << "    d_covert=" << (d_covert.has_value() ? to_string(d_covert.value()) : "nullopt")
                 << ", d_normal=" << d_normal << endl;
            ++ani_fail;
        } else {
            ++ani_pass;
        }
    }
    cout << "  trials=" << ani_trials
         << ", pass=" << ani_pass
         << ", fail=" << ani_fail << endl;
    cout << "  [" << (ani_fail == 0 ? "PASS" : "FAIL") << "]" << endl;
    print_separator();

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
                                        const PrivateKey& /* sk */, const DoubleKey& dk, int n) {
    vector<Ciphertext> cts;
    cts.reserve(n);
    for (int i = 0; i < n; ) {
        auto res = aEnc(params, pk, 123, static_cast<uint8_t>(i % CFG.covert_space), dk);
        if (res.success) {
            cts.push_back(res.ct);
            ++i;
        }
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
    cout << "Keygen completed" << endl;

    DoubleKey dk = aGen(params, CFG);
    cout << "aGen completed"
         << " (sigma=" << dk.sigma << ", tau=" << dk.tau
         << ", |T|=" << dk.T.size() << ")" << endl;
    print_separator();

    run_tests(params, pk, sk, dk);
    run_benchmark(params, pk, sk, dk);

    cout << "=== All tests and benchmark completed ===" << endl;
    return 0;
}
