#include "common/util.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>

namespace sni_exp {
namespace {

std::mutex g_log_mutex;

char hex_digit(unsigned v) {
    return static_cast<char>(v < 10 ? ('0' + v) : ('a' + (v - 10)));
}

std::string to_hex(const unsigned char* bytes, std::size_t len) {
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(hex_digit((bytes[i] >> 4) & 0x0F));
        out.push_back(hex_digit(bytes[i] & 0x0F));
    }
    return out;
}

}  // namespace

std::string utc_now_iso8601() {
    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(now - secs).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
    std::tm tm_utc{};
    gmtime_r(&tt, &tm_utc);

    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%06lldZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
                  static_cast<long long>(us));
    return std::string(buf);
}

double elapsed_ms(SteadyClock::time_point start, SteadyClock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

std::string generate_msg_id() {
    unsigned char buf[16]{};
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        const auto ns = std::chrono::steady_clock::now().time_since_epoch().count();
        std::ostringstream oss;
        oss << std::hex << std::setw(16) << std::setfill('0') << ns;
        return oss.str();
    }
    return to_hex(buf, sizeof(buf));
}

std::string sha256_prefix(const std::string& data, std::size_t hex_chars) {
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digest_len = 0;
    if (EVP_Digest(data.data(), data.size(), digest, &digest_len, EVP_sha256(), nullptr) != 1) {
        return "";
    }
    std::string full = to_hex(digest, digest_len);
    if (hex_chars < full.size()) {
        full.resize(hex_chars);
    }
    return full;
}

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

namespace {

std::optional<std::size_t> find_key_colon(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string::npos) {
        std::size_t after = pos + needle.size();
        while (after < json.size() && std::isspace(static_cast<unsigned char>(json[after]))) {
            ++after;
        }
        if (after < json.size() && json[after] == ':') {
            return after + 1;
        }
        pos += needle.size();
    }
    return std::nullopt;
}

}  // namespace

std::optional<std::string> extract_json_string(const std::string& json, const std::string& key) {
    auto pos_opt = find_key_colon(json, key);
    if (!pos_opt) return std::nullopt;

    std::size_t i = *pos_opt;
    while (i < json.size() && std::isspace(static_cast<unsigned char>(json[i]))) {
        ++i;
    }
    if (i >= json.size() || json[i] != '"') return std::nullopt;
    ++i;

    std::string result;
    while (i < json.size()) {
        char c = json[i++];
        if (c == '"') {
            return result;
        }
        if (c == '\\') {
            if (i >= json.size()) return std::nullopt;
            char esc = json[i++];
            switch (esc) {
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                case '/': result.push_back('/'); break;
                case 'b': result.push_back('\b'); break;
                case 'f': result.push_back('\f'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                case 'u':
                    if (i + 4 <= json.size()) {
                        unsigned code = 0;
                        std::istringstream iss(json.substr(i, 4));
                        iss >> std::hex >> code;
                        result.push_back(static_cast<char>(code & 0xFF));
                        i += 4;
                    }
                    break;
                default: result.push_back(esc); break;
            }
        } else {
            result.push_back(c);
        }
    }
    return std::nullopt;
}

std::optional<std::uint64_t> extract_json_uint64(const std::string& json, const std::string& key) {
    auto pos_opt = find_key_colon(json, key);
    if (!pos_opt) return std::nullopt;

    std::size_t i = *pos_opt;
    while (i < json.size() && std::isspace(static_cast<unsigned char>(json[i]))) {
        ++i;
    }
    if (i >= json.size() || !std::isdigit(static_cast<unsigned char>(json[i]))) {
        return std::nullopt;
    }
    std::uint64_t val = 0;
    while (i < json.size() && std::isdigit(static_cast<unsigned char>(json[i]))) {
        val = val * 10 + static_cast<std::uint64_t>(json[i] - '0');
        ++i;
    }
    return val;
}

bool append_jsonl(const std::string& path, const std::string& line) {
    if (path.empty()) return false;
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::error_code ec;
    const auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
    }
    std::ofstream ofs(path, std::ios::app);
    if (!ofs.is_open()) return false;
    ofs << line << '\n';
    ofs.flush();
    return static_cast<bool>(ofs);
}

std::string openssl_error_string() {
    std::ostringstream oss;
    unsigned long err = 0;
    bool first = true;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        if (!first) oss << "; ";
        oss << buf;
        first = false;
    }
    return oss.str();
}

}  // namespace sni_exp
