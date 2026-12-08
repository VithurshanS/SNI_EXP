#include "common/protocol.hpp"
#include "common/util.hpp"

#include <arpa/inet.h>

#include <cstring>
#include <sstream>
#include <vector>

namespace sni_exp {

std::string encode_client_message(const ClientMessage& msg) {
    std::ostringstream oss;
    oss << "{\"msg_id\":\"" << json_escape(msg.msg_id)
        << "\",\"client_ts_utc\":\"" << json_escape(msg.client_ts_utc)
        << "\",\"text\":\"" << json_escape(msg.text) << "\"}";
    return oss.str();
}

std::optional<ClientMessage> decode_client_message(const std::string& json) {
    auto id = extract_json_string(json, "msg_id");
    auto ts = extract_json_string(json, "client_ts_utc");
    auto text = extract_json_string(json, "text");
    if (!id || !ts || !text) return std::nullopt;
    return ClientMessage{*id, *ts, *text};
}

std::string encode_server_ack(const ServerAck& ack) {
    std::ostringstream oss;
    oss << "{\"msg_id\":\"" << json_escape(ack.msg_id)
        << "\",\"server_rx_ts_utc\":\"" << json_escape(ack.server_rx_ts_utc)
        << "\",\"received_bytes\":" << ack.received_bytes
        << ",\"sha256_prefix\":\"" << json_escape(ack.sha256_prefix)
        << "\",\"status\":\"" << json_escape(ack.status)
        << "\",\"server_seen_sni\":\"" << json_escape(ack.server_seen_sni) << "\"}";
    return oss.str();
}

std::optional<ServerAck> decode_server_ack(const std::string& json) {
    auto id = extract_json_string(json, "msg_id");
    auto ts = extract_json_string(json, "server_rx_ts_utc");
    auto bytes = extract_json_uint64(json, "received_bytes");
    auto hash = extract_json_string(json, "sha256_prefix");
    auto status = extract_json_string(json, "status");
    auto sni = extract_json_string(json, "server_seen_sni");
    if (!id || !ts || !bytes || !hash || !status) return std::nullopt;
    return ServerAck{*id, *ts, *bytes, *hash, *status, sni.value_or("")};
}

std::string encode_frame(const std::string& payload) {
    const std::uint32_t net_len = htonl(static_cast<std::uint32_t>(payload.size()));
    std::string frame(4 + payload.size(), '\0');
    std::memcpy(frame.data(), &net_len, 4);
    if (!payload.empty()) {
        std::memcpy(frame.data() + 4, payload.data(), payload.size());
    }
    return frame;
}

bool ssl_write_all(SSL* ssl, const void* data, std::size_t len, std::string& err_out) {
    const auto* ptr = static_cast<const unsigned char*>(data);
    std::size_t written = 0;
    while (written < len) {
        int n = SSL_write(ssl, ptr + written, static_cast<int>(len - written));
        if (n > 0) {
            written += static_cast<std::size_t>(n);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            continue;
        }
        err_out = "SSL_write failed (code=" + std::to_string(err) + "): " + openssl_error_string();
        return false;
    }
    return true;
}

bool ssl_read_exact(SSL* ssl, void* data, std::size_t len, std::string& err_out) {
    auto* ptr = static_cast<unsigned char*>(data);
    std::size_t read_total = 0;
    while (read_total < len) {
        int n = SSL_read(ssl, ptr + read_total, static_cast<int>(len - read_total));
        if (n > 0) {
            read_total += static_cast<std::size_t>(n);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            continue;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
            err_out = "peer closed TLS stream cleanly (EOF)";
        } else {
            err_out = "SSL_read failed (code=" + std::to_string(err) + "): " + openssl_error_string();
        }
        return false;
    }
    return true;
}

bool ssl_write_frame(SSL* ssl, const std::string& payload, std::string& err_out) {
    if (payload.size() > kMaxFrameBytes) {
        err_out = "payload exceeds kMaxFrameBytes";
        return false;
    }
    const std::string frame = encode_frame(payload);
    return ssl_write_all(ssl, frame.data(), frame.size(), err_out);
}

bool ssl_read_frame(SSL* ssl, std::string& payload_out, std::string& err_out) {
    std::uint32_t net_len = 0;
    if (!ssl_read_exact(ssl, &net_len, sizeof(net_len), err_out)) {
        return false;
    }
    const std::uint32_t len = ntohl(net_len);
    if (len > kMaxFrameBytes) {
        err_out = "incoming frame length (" + std::to_string(len) + ") exceeds kMaxFrameBytes";
        return false;
    }
    payload_out.assign(len, '\0');
    if (len == 0) return true;
    return ssl_read_exact(ssl, payload_out.data(), len, err_out);
}

}  // namespace sni_exp
