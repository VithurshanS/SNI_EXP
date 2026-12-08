#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

namespace sni_exp {

using SteadyClock = std::chrono::steady_clock;

/// Return current UTC timestamp in ISO-8601 format with microseconds.
std::string utc_now_iso8601();

/// Return elapsed milliseconds between two steady_clock time points.
double elapsed_ms(SteadyClock::time_point start, SteadyClock::time_point end);

/// Generate a 32-character lowercase hex message ID using OpenSSL RAND_bytes.
std::string generate_msg_id();

/// Compute lowercase hex SHA-256 prefix of `data` (default 16 hex chars).
std::string sha256_prefix(const std::string& data, std::size_t hex_chars = 16);

/// Escape a string for safe embedding inside a JSON string literal.
std::string json_escape(const std::string& input);

/// Extract a string field value from a flat JSON object string.
std::optional<std::string> extract_json_string(const std::string& json, const std::string& key);

/// Extract an unsigned 64-bit integer field value from a flat JSON object string.
std::optional<std::uint64_t> extract_json_uint64(const std::string& json, const std::string& key);

/// Thread-safe append of one JSON line to `path`, creating parent directories and flushing immediately.
bool append_jsonl(const std::string& path, const std::string& line);

/// Drain the OpenSSL error queue into a single human-readable string.
std::string openssl_error_string();

}  // namespace sni_exp
