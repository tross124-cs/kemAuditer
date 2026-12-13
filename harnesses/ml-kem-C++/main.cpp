#include "ml_kem/ml_kem_512.hpp"
#include "ml_kem/ml_kem_768.hpp"
#include "ml_kem/ml_kem_1024.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Seed = std::array<std::uint8_t, 32>;

constexpr std::string_view LIBRARY_NAME = "itzmeanjan/ml-kem";
constexpr std::string_view LIBRARY_FILENAME = "itzmeanjan-ml-kem";

struct Options {
  std::string level;
  std::string mutation = "first-bit";
  std::string sample;
  std::size_t batches = 0;
  std::size_t batch_size = 0;
  bool correctness_only = false;
  bool worker_mode = false;
};

struct MlKem512 {
  static constexpr int level = 512;
  using PublicKey = std::array<std::uint8_t, ml_kem_512::PKEY_BYTE_LEN>;
  using SecretKey = std::array<std::uint8_t, ml_kem_512::SKEY_BYTE_LEN>;
  using Ciphertext = std::array<std::uint8_t, ml_kem_512::CIPHER_TEXT_BYTE_LEN>;
  using SharedSecret = std::array<std::uint8_t, ml_kem_512::SHARED_SECRET_BYTE_LEN>;

  static void keygen(const Seed& d, const Seed& z, PublicKey& public_key, SecretKey& secret_key) {
    ml_kem_512::keygen(
      std::span<const std::uint8_t, 32>{d},
      std::span<const std::uint8_t, 32>{z},
      std::span<std::uint8_t, ml_kem_512::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_512::SKEY_BYTE_LEN>{secret_key});
  }

  static bool encapsulate(
    const Seed& m, const PublicKey& public_key, Ciphertext& ciphertext, SharedSecret& secret)
  {
    return ml_kem_512::encapsulate(
      std::span<const std::uint8_t, 32>{m},
      std::span<const std::uint8_t, ml_kem_512::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_512::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_512::SHARED_SECRET_BYTE_LEN>{secret});
  }

  static void decapsulate(const SecretKey& secret_key, const Ciphertext& ciphertext, SharedSecret& secret) {
    ml_kem_512::decapsulate(
      std::span<const std::uint8_t, ml_kem_512::SKEY_BYTE_LEN>{secret_key},
      std::span<const std::uint8_t, ml_kem_512::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_512::SHARED_SECRET_BYTE_LEN>{secret});
  }
};

struct MlKem768 {
  static constexpr int level = 768;
  using PublicKey = std::array<std::uint8_t, ml_kem_768::PKEY_BYTE_LEN>;
  using SecretKey = std::array<std::uint8_t, ml_kem_768::SKEY_BYTE_LEN>;
  using Ciphertext = std::array<std::uint8_t, ml_kem_768::CIPHER_TEXT_BYTE_LEN>;
  using SharedSecret = std::array<std::uint8_t, ml_kem_768::SHARED_SECRET_BYTE_LEN>;

  static void keygen(const Seed& d, const Seed& z, PublicKey& public_key, SecretKey& secret_key) {
    ml_kem_768::keygen(
      std::span<const std::uint8_t, 32>{d},
      std::span<const std::uint8_t, 32>{z},
      std::span<std::uint8_t, ml_kem_768::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_768::SKEY_BYTE_LEN>{secret_key});
  }

  static bool encapsulate(
    const Seed& m, const PublicKey& public_key, Ciphertext& ciphertext, SharedSecret& secret)
  {
    return ml_kem_768::encapsulate(
      std::span<const std::uint8_t, 32>{m},
      std::span<const std::uint8_t, ml_kem_768::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_768::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_768::SHARED_SECRET_BYTE_LEN>{secret});
  }

  static void decapsulate(const SecretKey& secret_key, const Ciphertext& ciphertext, SharedSecret& secret) {
    ml_kem_768::decapsulate(
      std::span<const std::uint8_t, ml_kem_768::SKEY_BYTE_LEN>{secret_key},
      std::span<const std::uint8_t, ml_kem_768::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_768::SHARED_SECRET_BYTE_LEN>{secret});
  }
};

struct MlKem1024 {
  static constexpr int level = 1024;
  using PublicKey = std::array<std::uint8_t, ml_kem_1024::PKEY_BYTE_LEN>;
  using SecretKey = std::array<std::uint8_t, ml_kem_1024::SKEY_BYTE_LEN>;
  using Ciphertext = std::array<std::uint8_t, ml_kem_1024::CIPHER_TEXT_BYTE_LEN>;
  using SharedSecret = std::array<std::uint8_t, ml_kem_1024::SHARED_SECRET_BYTE_LEN>;

  static void keygen(const Seed& d, const Seed& z, PublicKey& public_key, SecretKey& secret_key) {
    ml_kem_1024::keygen(
      std::span<const std::uint8_t, 32>{d},
      std::span<const std::uint8_t, 32>{z},
      std::span<std::uint8_t, ml_kem_1024::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_1024::SKEY_BYTE_LEN>{secret_key});
  }

  static bool encapsulate(
    const Seed& m, const PublicKey& public_key, Ciphertext& ciphertext, SharedSecret& secret)
  {
    return ml_kem_1024::encapsulate(
      std::span<const std::uint8_t, 32>{m},
      std::span<const std::uint8_t, ml_kem_1024::PKEY_BYTE_LEN>{public_key},
      std::span<std::uint8_t, ml_kem_1024::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_1024::SHARED_SECRET_BYTE_LEN>{secret});
  }

  static void decapsulate(const SecretKey& secret_key, const Ciphertext& ciphertext, SharedSecret& secret) {
    ml_kem_1024::decapsulate(
      std::span<const std::uint8_t, ml_kem_1024::SKEY_BYTE_LEN>{secret_key},
      std::span<const std::uint8_t, ml_kem_1024::CIPHER_TEXT_BYTE_LEN>{ciphertext},
      std::span<std::uint8_t, ml_kem_1024::SHARED_SECRET_BYTE_LEN>{secret});
  }
};

template<typename Scheme>
struct Keypair {
  typename Scheme::PublicKey public_key{};
  typename Scheme::SecretKey secret_key{};
};

template<typename Scheme>
struct Encapsulation {
  typename Scheme::Ciphertext ciphertext{};
  typename Scheme::SharedSecret secret{};
};

std::uint8_t result_sink = 0;

std::string utc_datetime() {
  SYSTEMTIME now{};
  GetSystemTime(&now);
  std::ostringstream value;
  value << std::setfill('0') << std::setw(4) << now.wYear << '-'
        << std::setw(2) << now.wMonth << '-' << std::setw(2) << now.wDay << 'T'
        << std::setw(2) << now.wHour << ':' << std::setw(2) << now.wMinute << ':'
        << std::setw(2) << now.wSecond << '.' << std::setw(3) << now.wMilliseconds << 'Z';
  return value.str();
}

void random_bytes(std::span<std::uint8_t> bytes) {
  if (bytes.empty()) {
    return;
  }
  if (bytes.size() > std::numeric_limits<ULONG>::max()) {
    throw std::length_error("BCryptGenRandom request exceeds ULONG size");
  }
  const NTSTATUS status = BCryptGenRandom(
    nullptr,
    bytes.data(),
    static_cast<ULONG>(bytes.size()),
    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status < 0) {
    throw std::runtime_error("BCryptGenRandom failed with NTSTATUS " + std::to_string(status));
  }
}

template<std::size_t Size>
void random_bytes(std::array<std::uint8_t, Size>& bytes) {
  random_bytes(std::span<std::uint8_t>{bytes});
}

bool mutation_is_supported(std::string_view mutation) {
  return mutation == "first-bit" || mutation == "last-bit" || mutation == "random-bits";
}

template<typename Scheme>
typename Scheme::Ciphertext mutate_ciphertext(
  const typename Scheme::Ciphertext& ciphertext, std::string_view mutation)
{
  auto mutated = ciphertext;
  if (mutation == "first-bit") {
    mutated.front() ^= 0x80U;
  } else if (mutation == "last-bit") {
    mutated.back() ^= 0x01U;
  } else if (mutation == "random-bits") {
    typename Scheme::Ciphertext mask{};
    do {
      random_bytes(mask);
    } while (std::all_of(mask.begin(), mask.end(), [](std::uint8_t value) { return value == 0; }));
    for (std::size_t i = 0; i < mutated.size(); ++i) {
      mutated[i] ^= mask[i];
    }
  } else {
    throw std::invalid_argument("unsupported mutation method: " + std::string(mutation));
  }
  return mutated;
}

template<typename Scheme>
Keypair<Scheme> generate_keypair() {
  Seed d{};
  Seed z{};
  random_bytes(d);
  random_bytes(z);

  Keypair<Scheme> keypair;
  Scheme::keygen(d, z, keypair.public_key, keypair.secret_key);
  return keypair;
}

template<typename Scheme>
Encapsulation<Scheme> encapsulate(const typename Scheme::PublicKey& public_key) {
  Seed m{};
  random_bytes(m);

  Encapsulation<Scheme> encapsulation;
  if (!Scheme::encapsulate(m, public_key, encapsulation.ciphertext, encapsulation.secret)) {
    throw std::runtime_error("ML-KEM encapsulation rejected the generated public key");
  }
  return encapsulation;
}

template<typename Secret>
bool secrets_equal(const Secret& left, const Secret& right) {
  std::uint8_t difference = 0;
  for (std::size_t i = 0; i < left.size(); ++i) {
    difference |= static_cast<std::uint8_t>(left[i] ^ right[i]);
  }
  return difference == 0;
}

template<typename Scheme>
void run_correctness(const Options& options) {
  std::size_t accepted_mismatches = 0;
  std::size_t rejected_matches = 0;
  const char* debug_setting = std::getenv("KEMAUDITER_DEBUG");

  for (std::size_t batch = 0; batch < options.batches; ++batch) {
    if (debug_setting != nullptr && debug_setting[0] == '1') {
      std::cout << "Correctness batch " << batch + 1 << "/" << options.batches << std::endl;
    }

    auto keypair = generate_keypair<Scheme>();
    std::vector<typename Scheme::SharedSecret> expected(options.batch_size);
    std::vector<typename Scheme::Ciphertext> valid(options.batch_size);
    std::vector<typename Scheme::Ciphertext> invalid(options.batch_size);

    for (std::size_t i = 0; i < options.batch_size; ++i) {
      auto encapsulation = encapsulate<Scheme>(keypair.public_key);
      expected[i] = encapsulation.secret;
      valid[i] = encapsulation.ciphertext;
      invalid[i] = mutate_ciphertext<Scheme>(valid[i], options.mutation);
    }

    for (std::size_t i = 0; i < options.batch_size; ++i) {
      typename Scheme::SharedSecret accepted{};
      typename Scheme::SharedSecret rejected{};
      Scheme::decapsulate(keypair.secret_key, valid[i], accepted);
      Scheme::decapsulate(keypair.secret_key, invalid[i], rejected);
      accepted_mismatches += !secrets_equal(expected[i], accepted);
      rejected_matches += secrets_equal(expected[i], rejected);
    }
  }

  if (accepted_mismatches != 0 || rejected_matches != 0) {
    throw std::runtime_error(
      "correctness failed: " + std::to_string(accepted_mismatches) +
      " valid-secret mismatches, " + std::to_string(rejected_matches) +
      " invalid-secret matches");
  }
  std::cout << "Correctness verified across " << options.batches << " batches of "
            << options.batch_size << " ciphertexts.\n";
}

std::uint64_t configured_delay_milliseconds() {
  std::uint64_t delay_ms = 0;
  if (const char* value = std::getenv("KEMAUDITER_DELAY"); value != nullptr) {
    const auto* end = value + std::char_traits<char>::length(value);
    const auto parsed = std::from_chars(value, end, delay_ms);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
      throw std::invalid_argument("Invalid KEMAUDITER_DELAY milliseconds value.");
    }
  }
  if (delay_ms > 2'147'483'647) {
    throw std::invalid_argument(
      "KEMAUDITER_DELAY must not exceed 2147483647 milliseconds.");
  }
  return delay_ms;
}

template<typename Scheme>
double measure_sample(
  const typename Scheme::SecretKey& secret_key,
  const std::vector<typename Scheme::Ciphertext>& ciphertexts,
  bool invalid)
{
  std::vector<typename Scheme::SharedSecret> secrets(ciphertexts.size());
  const auto delay_ms = configured_delay_milliseconds();
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t i = 0; i < ciphertexts.size(); ++i) {
    if (invalid && delay_ms > 0) {
      const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(delay_ms);
      while (std::chrono::steady_clock::now() < deadline) {
      }
    }
    Scheme::decapsulate(secret_key, ciphertexts[i], secrets[i]);
  }
  const auto finished = std::chrono::steady_clock::now();

  for (const auto& secret : secrets) {
    result_sink = static_cast<std::uint8_t>(result_sink ^ secret[0]);
  }
  const auto elapsed = std::chrono::duration<double, std::nano>(finished - started).count();
  return elapsed / static_cast<double>(ciphertexts.size());
}

template<typename Scheme>
void warmup(std::string_view mutation) {
  auto keypair = generate_keypair<Scheme>();
  const auto encapsulation = encapsulate<Scheme>(keypair.public_key);
  typename Scheme::SharedSecret accepted{};
  typename Scheme::SharedSecret rejected{};
  Scheme::decapsulate(keypair.secret_key, encapsulation.ciphertext, accepted);
  const auto invalid = mutate_ciphertext<Scheme>(encapsulation.ciphertext, mutation);
  Scheme::decapsulate(keypair.secret_key, invalid, rejected);
  result_sink = static_cast<std::uint8_t>(result_sink ^ accepted[0] ^ rejected[0] ^ encapsulation.secret[0]);
}

std::size_t sample_index(const std::string& sample) {
  if (sample == "valid") return 0;
  if (sample == "invalid-first-bit") return 1;
  if (sample == "invalid-last-bit") return 2;
  if (sample == "invalid-random-bits") return 3;
  throw std::invalid_argument("unsupported sample category: " + sample);
}

template<typename Scheme>
struct PreparedBatch {
  Keypair<Scheme> keypair;
  std::array<std::vector<typename Scheme::Ciphertext>, 4> ciphertexts;
};

template<typename Scheme>
PreparedBatch<Scheme> prepare_worker_batch(std::size_t batch_size) {
  warmup<Scheme>("first-bit");
  PreparedBatch<Scheme> prepared;
  prepared.keypair = generate_keypair<Scheme>();
  for (std::size_t i = 0; i < batch_size; ++i) {
    const auto encapsulation = encapsulate<Scheme>(prepared.keypair.public_key);
    prepared.ciphertexts[0].push_back(encapsulation.ciphertext);
    prepared.ciphertexts[1].push_back(mutate_ciphertext<Scheme>(encapsulation.ciphertext, "first-bit"));
    prepared.ciphertexts[2].push_back(mutate_ciphertext<Scheme>(encapsulation.ciphertext, "last-bit"));
    prepared.ciphertexts[3].push_back(mutate_ciphertext<Scheme>(encapsulation.ciphertext, "random-bits"));
    result_sink = static_cast<std::uint8_t>(result_sink ^ encapsulation.secret[0]);
  }
  return prepared;
}

template<typename Scheme>
void write_results(
  const Options& options,
  const std::vector<double>& valid,
  const std::vector<double>& invalid)
{
  const char* verification_setting = std::getenv("KEMAUDITER_VERIFY_CORRECTNESS");
  const bool verify_correctness =
    verification_setting == nullptr || verification_setting[0] != '0';
  const auto delay_ms = configured_delay_milliseconds();
  std::filesystem::create_directories("results");
  const auto filename =
    "timing_results_" + std::string(LIBRARY_FILENAME) + "_ml-kem-" + options.level + "_" +
    options.mutation + "_n" + std::to_string(options.batches) + "_b" +
    std::to_string(options.batch_size) + ".json";
  const std::filesystem::path path = std::filesystem::path("results") / filename;
  std::ofstream output(path, std::ios::trunc);
  if (!output) {
    throw std::runtime_error("could not create result file " + path.string());
  }

  output << "{\n"
         << "  \"datetime\": \"" << utc_datetime() << "\",\n"
         << "  \"algorithm\": \"ML-KEM-" << options.level << "\",\n"
         << "  \"library\": \"" << LIBRARY_NAME << "\",\n"
         << "  \"level\": " << Scheme::level << ",\n"
         << "  \"mutation\": \"" << options.mutation << "\",\n"
         << "  \"N\": " << options.batches << ",\n"
         << "  \"B\": " << options.batch_size << ",\n"
         << "  \"verify_correctness\": " << (verify_correctness ? "true" : "false") << ",\n"
         << "  \"delay\": " << delay_ms << ",\n"
         << "  \"delay_unit\": \"ms\",\n"
         << "  \"valid\": [";
  for (std::size_t i = 0; i < valid.size(); ++i) {
    output << (i == 0 ? "\n    " : ",\n    ") << std::fixed << std::setprecision(9) << valid[i];
  }
  output << "\n  ],\n  \"invalid\": [";
  for (std::size_t i = 0; i < invalid.size(); ++i) {
    output << (i == 0 ? "\n    " : ",\n    ") << std::fixed << std::setprecision(9) << invalid[i];
  }
  output << "\n  ]\n}\n";
  output.close();
  if (!output) {
    throw std::runtime_error("failed writing result file " + path.string());
  }
  std::cout << "Results saved to " << path.string() << '\n';
}

const std::string* mutation_for_sample(const std::string& sample) {
  static const std::string first_bit = "first-bit";
  static const std::string last_bit = "last-bit";
  static const std::string random_bits = "random-bits";
  if (sample == "invalid-first-bit") return &first_bit;
  if (sample == "invalid-last-bit") return &last_bit;
  if (sample == "invalid-random-bits") return &random_bits;
  return nullptr;
}

template<typename Scheme>
double run_one_sample(const Options& options, const std::string& sample) {
  const std::string* mutation = mutation_for_sample(sample);
  if (sample != "valid" && mutation == nullptr) {
    throw std::invalid_argument("unsupported sample category: " + sample);
  }
  warmup<Scheme>(mutation == nullptr ? "first-bit" : *mutation);
  auto keypair = generate_keypair<Scheme>();
  std::vector<typename Scheme::Ciphertext> ciphertexts(options.batch_size);
  for (auto& ciphertext : ciphertexts) {
    const auto encapsulation = encapsulate<Scheme>(keypair.public_key);
    ciphertext = mutation == nullptr
      ? encapsulation.ciphertext
      : mutate_ciphertext<Scheme>(encapsulation.ciphertext, *mutation);
    result_sink = static_cast<std::uint8_t>(result_sink ^ encapsulation.secret[0]);
  }
  return measure_sample<Scheme>(keypair.secret_key, ciphertexts, mutation != nullptr);
}

std::size_t parse_positive_size(std::string_view value, std::string_view name) {
  std::size_t parsed = 0;
  const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
  if (error != std::errc{} || end != value.data() + value.size() || parsed == 0) {
    throw std::invalid_argument(std::string(name) + " must be a positive integer");
  }
  return parsed;
}

Options parse_options(int argc, char* argv[]) {
  Options options;
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument(argv[i]);
    if (argument == "--correctness") {
      options.correctness_only = true;
    } else if (argument == "--worker") {
      options.worker_mode = true;
    } else if ((argument == "--level" || argument == "--mutation" ||
                argument == "--sample" ||
                argument == "--batches" || argument == "--batch-size") &&
               i + 1 < argc) {
      const std::string_view value(argv[++i]);
      if (argument == "--level") {
        options.level = value;
      } else if (argument == "--mutation") {
        options.mutation = value;
      } else if (argument == "--sample") {
        options.sample = value;
      } else if (argument == "--batches") {
        options.batches = parse_positive_size(value, argument);
      } else {
        options.batch_size = parse_positive_size(value, argument);
      }
    } else {
      throw std::invalid_argument("unknown or incomplete argument: " + std::string(argument));
    }
  }

  if (options.level != "512" && options.level != "768" && options.level != "1024") {
    throw std::invalid_argument("--level must be 512, 768, or 1024");
  }
  if (!mutation_is_supported(options.mutation)) {
    throw std::invalid_argument("--mutation must be first-bit, last-bit, or random-bits");
  }
  if (options.batch_size == 0) {
    throw std::invalid_argument("--batch-size must be positive");
  }
  if (options.correctness_only && (options.worker_mode || !options.sample.empty())) {
    throw std::invalid_argument("--correctness cannot be combined with sample mode");
  }
  if (options.worker_mode && !options.sample.empty()) {
    throw std::invalid_argument("--worker cannot be combined with --sample");
  }
  if (!options.correctness_only && !options.worker_mode && options.sample.empty()) {
    throw std::invalid_argument("provide --sample or --worker");
  }
  if (options.correctness_only && options.batches == 0) {
    throw std::invalid_argument("--batches must be positive for correctness mode");
  }
  return options;
}

template<typename Scheme>
void execute(const Options& options) {
  if (options.correctness_only) {
    run_correctness<Scheme>(options);
  } else if (options.worker_mode) {
    auto prepared = prepare_worker_batch<Scheme>(options.batch_size);
    std::cout << "KEMAUDITER_WORKER_READY=1" << std::endl;
    std::string sample;
    while (std::getline(std::cin, sample)) {
      const auto requested_index = sample_index(sample);
      const double timing = measure_sample<Scheme>(
        prepared.keypair.secret_key,
        prepared.ciphertexts[requested_index],
        requested_index != 0);
      prepared = prepare_worker_batch<Scheme>(options.batch_size);
      std::cout << "KEMAUDITER_SAMPLE_RESULT=" << std::fixed << std::setprecision(9)
                << timing << std::endl;
    }
  } else {
    const double timing = run_one_sample<Scheme>(options, options.sample);
    std::cout << "KEMAUDITER_SAMPLE_RESULT=" << std::fixed << std::setprecision(9)
              << timing << std::endl;
  }
}

}

int main(int argc, char* argv[]) {
  try {
    const Options options = parse_options(argc, argv);
    if (options.level == "512") {
      execute<MlKem512>(options);
    } else if (options.level == "768") {
      execute<MlKem768>(options);
    } else {
      execute<MlKem1024>(options);
    }
  } catch (const std::exception& error) {
    std::cerr << "ML-KEM C++ harness failed: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
