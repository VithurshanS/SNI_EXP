#pragma once

#include <openssl/ssl.h>

#include <cstdint>
#include <optional>
#include <string>

namespace sni_exp {

constexpr std::uint32_t kMaxFrameBytes = 65536;
constexpr const char* kDefaultAlpn = "sni-exp/1";

struct ClientMessage {
    std::string msg_id;
    std::string client_ts_utc;
    std::string text;
};

struct ServerAck {
    std::string msg_id;
    std::string server_rx_ts_utc;
    std::uint64_t received_bytes = 0;
    std::string sha256_prefix;
    std::string status;
    std::string server_seen_sni;
};

std::string encode_client_message(const ClientMessage& msg);
std::optional<ClientMessage> decode_client_message(const std::string& json);

std::string encode_server_ack(const ServerAck& ack);
std::optional<ServerAck> decode_server_ack(const std::string& json);

/// Prefix `payload` with a 4-byte big-endian length header.
std::string encode_frame(const std::string& payload);

/// Write all bytes to an OpenSSL SSL* object (handles partial writes and SSL_ERROR_WANT_*).
bool ssl_write_all(SSL* ssl, const void* data, std::size_t len, std::string& err_out);

/// Read exact `len` bytes from an OpenSSL SSL* object.
bool ssl_read_exact(SSL* ssl, void* data, std::size_t len, std::string& err_out);

/// Write one length-prefixed frame over an OpenSSL SSL* object.
bool ssl_write_frame(SSL* ssl, const std::string& payload, std::string& err_out);

/// Read one length-prefixed frame from an OpenSSL SSL* object, enforcing kMaxFrameBytes.
bool ssl_read_frame(SSL* ssl, std::string& payload_out, std::string& err_out);

}  // namespace sni_exp
