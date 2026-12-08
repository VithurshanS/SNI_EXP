#include "client/frag_bio.hpp"
#include "common/protocol.hpp"
#include "common/util.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::mutex g_keylog_mutex;
std::string g_keylog_path;

void keylog_callback(const SSL*, const char* line) {
    if (g_keylog_path.empty() || !line) return;
    std::lock_guard<std::mutex> lock(g_keylog_mutex);
    std::ofstream ofs(g_keylog_path, std::ios::app);
    if (ofs.is_open()) {
        ofs << line << '\n';
    }
}

struct ClientConfig {
    std::string ip = "129.159.229.155";
    int port = 8443;
    std::string sni = "exp-primary.vsi.technology";
    std::string verify_host = "exp-primary.vsi.technology";
    std::string ca_file = "certs/ca.crt";
    std::string mode = "tcp-tls";  // tcp-tls | tcp-tls-frag | udp-quic
    std::string message = "Hello from Ubuntu SNI experiment client";
    std::size_t frag_bytes = 32;
    int frag_delay_ms = 5;
    int timeout_ms = 10000;
    std::string log_path = "logs/client.jsonl";
    std::string keylog_path;
    std::string alpn = sni_exp::kDefaultAlpn;
    bool interactive = false;
    bool non_interactive = false;
};

struct ClientResult {
    std::string run_ts_utc;
    std::string dest_ip;
    int dest_port = 0;
    std::string mode;
    std::string sni;
    std::string verify_host;
    bool socket_created = false;
    bool transport_connected = false;
    bool tls_handshake_ok = false;
    std::string cert_verify_result = "not_run";
    bool cert_verify_ok = false;
    std::string tls_version;
    std::string cipher;
    std::string alpn;
    double conn_ms = 0.0;
    double tls_ms = 0.0;
    double msg_send_ms = 0.0;
    double app_rtt_ms = 0.0;
    std::string msg_id;
    bool ack_received = false;
    bool ack_hash_match = false;
    std::string server_seen_sni;
    std::string error_stage;
    std::string error_detail;
};

void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " [options]\n"
        << "Options:\n"
        << "  --ip <addr>            Server IP or host (default: 129.159.229.155)\n"
        << "  --port <port>          Server port (default: 8443)\n"
        << "  --sni <hostname>       SNI hostname to send in ClientHello (default: exp-primary.vsi.technology)\n"
        << "  --verify-host <host>   Expected cert hostname for verification (default: exp-primary.vsi.technology)\n"
        << "  --ca-file <path>       Root CA PEM file (default: certs/ca.crt)\n"
        << "  --mode <mode>          tcp-tls | tcp-tls-frag | udp-quic (default: tcp-tls)\n"
        << "  --message <text>       Text message to send\n"
        << "  --frag-bytes <n>       ClientHello fragment size for tcp-tls-frag (default: 32)\n"
        << "  --frag-delay-ms <ms>   Delay between ClientHello fragments (default: 5)\n"
        << "  --timeout-ms <ms>      Connect/IO timeout in ms (default: 10000)\n"
        << "  --log <path>           Client JSONL log path (default: logs/client.jsonl)\n"
        << "  --keylog <path>        Optional SSLKEYLOGFILE path\n"
        << "  --alpn <proto>         ALPN protocol (default: sni-exp/1)\n"
        << "  --interactive          Prompt interactively for parameters\n"
        << "  --non-interactive      Run directly with defaults/flags\n"
        << "  -h, --help             Show this help\n";
}

std::string prompt_line(const std::string& label, const std::string& def) {
    std::cout << label << " [" << def << "]: " << std::flush;
    std::string line;
    if (!std::getline(std::cin, line) || line.empty()) {
        return def;
    }
    return line;
}

void run_interactive_prompts(ClientConfig& cfg) {
    std::cout << "=== SNI Visibility Experiment Client (Interactive Mode) ===\n";
    cfg.ip = prompt_line("Destination Server IP", cfg.ip);
    cfg.port = std::stoi(prompt_line("Destination Port", std::to_string(cfg.port)));
    cfg.mode = prompt_line("Transport Mode (tcp-tls | tcp-tls-frag | udp-quic)", cfg.mode);
    cfg.sni = prompt_line("Custom SNI Hostname to Send", cfg.sni);
    cfg.verify_host = prompt_line("Expected Certificate Hostname (--verify-host)", cfg.verify_host);
    cfg.message = prompt_line("Text Message", cfg.message);
    if (cfg.mode == "tcp-tls-frag") {
        cfg.frag_bytes = static_cast<std::size_t>(
            std::stoul(prompt_line("ClientHello Fragment Size (bytes)", std::to_string(cfg.frag_bytes))));
        cfg.frag_delay_ms = std::stoi(
            prompt_line("Inter-Fragment Delay (ms)", std::to_string(cfg.frag_delay_ms)));
    }
}

bool set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
}

bool resolve_target(const std::string& ip_or_host, int port, int socktype,
                    struct sockaddr_storage& addr_out, socklen_t& len_out,
                    std::string& resolved_ip_out, std::string& err_out) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    struct addrinfo* res = nullptr;
    const std::string port_str = std::to_string(port);
    int rc = getaddrinfo(ip_or_host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        err_out = std::string("getaddrinfo failed: ") + gai_strerror(rc);
        return false;
    }
    std::memcpy(&addr_out, res->ai_addr, res->ai_addrlen);
    len_out = static_cast<socklen_t>(res->ai_addrlen);

    char ipbuf[INET6_ADDRSTRLEN]{};
    if (res->ai_family == AF_INET) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(res->ai_addr);
        inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
    } else if (res->ai_family == AF_INET6) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(res->ai_addr);
        inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
    }
    resolved_ip_out = ipbuf;
    freeaddrinfo(res);
    return true;
}

int connect_tcp_with_timeout(const struct sockaddr_storage& addr, socklen_t addr_len,
                             int timeout_ms, bool& socket_created_out, std::string& err_out) {
    int fd = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        err_out = std::string("socket() failed: ") + std::strerror(errno);
        return -1;
    }
    socket_created_out = true;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int rc = connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        err_out = std::string("connect() failed: ") + std::strerror(errno);
        close(fd);
        return -1;
    }

    if (rc != 0) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc == 0) {
            err_out = "TCP connect timed out after " + std::to_string(timeout_ms) + " ms";
            close(fd);
            return -1;
        }
        if (prc < 0) {
            err_out = std::string("poll() failed: ") + std::strerror(errno);
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            err_out = std::string("TCP handshake failed: ") +
                      std::strerror(so_err != 0 ? so_err : errno);
            close(fd);
            return -1;
        }
    }

    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags);
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    set_socket_timeouts(fd, timeout_ms);
    return fd;
}

void record_ssl_negotiated_info(SSL* ssl, ClientResult& res) {
    const char* ver = SSL_get_version(ssl);
    res.tls_version = ver ? ver : "";
    const char* cipher = SSL_get_cipher_name(ssl);
    res.cipher = cipher ? cipher : "";
    const unsigned char* alpn = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
    if (alpn && alpn_len > 0) {
        res.alpn.assign(reinterpret_cast<const char*>(alpn), alpn_len);
    }
    long vr = SSL_get_verify_result(ssl);
    res.cert_verify_ok = (vr == X509_V_OK);
    const char* vr_str = X509_verify_cert_error_string(vr);
    res.cert_verify_result = (vr == X509_V_OK)
                                 ? "X509_V_OK"
                                 : (std::string(vr_str ? vr_str : "verify_error") +
                                    " (code=" + std::to_string(vr) + ")");
}

void exchange_app_message(SSL* ssl, const ClientConfig& cfg, ClientResult& res) {
    sni_exp::ClientMessage msg;
    msg.msg_id = sni_exp::generate_msg_id();
    msg.client_ts_utc = sni_exp::utc_now_iso8601();
    msg.text = cfg.message;
    res.msg_id = msg.msg_id;

    const std::string encoded = sni_exp::encode_client_message(msg);
    const std::string expected_hash = sni_exp::sha256_prefix(cfg.message, 16);

    const auto t_send_start = sni_exp::SteadyClock::now();
    std::string io_err;
    if (!sni_exp::ssl_write_frame(ssl, encoded, io_err)) {
        res.error_stage = "app_send";
        res.error_detail = io_err;
        return;
    }
    const auto t_send_end = sni_exp::SteadyClock::now();
    res.msg_send_ms = sni_exp::elapsed_ms(t_send_start, t_send_end);

    std::string ack_payload;
    if (!sni_exp::ssl_read_frame(ssl, ack_payload, io_err)) {
        res.error_stage = "app_ack_read";
        res.error_detail = io_err;
        return;
    }
    const auto t_ack_rx = sni_exp::SteadyClock::now();
    res.app_rtt_ms = sni_exp::elapsed_ms(t_send_start, t_ack_rx);

    auto ack_opt = sni_exp::decode_server_ack(ack_payload);
    if (!ack_opt) {
        res.error_stage = "app_ack_parse";
        res.error_detail = "malformed ServerAck JSON";
        return;
    }

    res.server_seen_sni = ack_opt->server_seen_sni;
    if (ack_opt->msg_id != msg.msg_id) {
        res.error_stage = "app_ack_mismatch";
        res.error_detail = "msg_id mismatch: expected " + msg.msg_id + ", got " + ack_opt->msg_id;
        return;
    }

    res.ack_received = true;
    res.ack_hash_match = (ack_opt->sha256_prefix == expected_hash);
    if (!res.ack_hash_match) {
        res.error_stage = "app_ack_hash_mismatch";
        res.error_detail = "sha256 prefix mismatch";
    }
}

ClientResult run_tcp_tls(const ClientConfig& cfg) {
    ClientResult res;
    res.run_ts_utc = sni_exp::utc_now_iso8601();
    res.dest_ip = cfg.ip;
    res.dest_port = cfg.port;
    res.mode = cfg.mode;
    res.sni = cfg.sni;
    res.verify_host = cfg.verify_host;

    struct sockaddr_storage addr{};
    socklen_t addr_len = 0;
    std::string resolved_ip;
    std::string err;
    if (!resolve_target(cfg.ip, cfg.port, SOCK_STREAM, addr, addr_len, resolved_ip, err)) {
        res.error_stage = "dns_resolve";
        res.error_detail = err;
        return res;
    }
    res.dest_ip = resolved_ip;

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        res.error_stage = "ssl_ctx";
        res.error_detail = sni_exp::openssl_error_string();
        return res;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(ctx, cfg.ca_file.c_str(), nullptr) != 1) {
        res.error_stage = "ca_load";
        res.error_detail = "Failed to load CA file '" + cfg.ca_file + "': " +
                           sni_exp::openssl_error_string();
        SSL_CTX_free(ctx);
        return res;
    }
    if (!cfg.keylog_path.empty()) {
        g_keylog_path = cfg.keylog_path;
        SSL_CTX_set_keylog_callback(ctx, keylog_callback);
    }

    const auto t_conn_start = sni_exp::SteadyClock::now();
    int fd = connect_tcp_with_timeout(addr, addr_len, cfg.timeout_ms, res.socket_created, err);
    if (fd < 0) {
        res.error_stage = "tcp_connect";
        res.error_detail = err;
        SSL_CTX_free(ctx);
        return res;
    }
    res.transport_connected = true;
    res.conn_ms = sni_exp::elapsed_ms(t_conn_start, sni_exp::SteadyClock::now());

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        res.error_stage = "ssl_new";
        res.error_detail = sni_exp::openssl_error_string();
        close(fd);
        SSL_CTX_free(ctx);
        return res;
    }

    SSL_set_tlsext_host_name(ssl, cfg.sni.c_str());
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (SSL_set1_host(ssl, cfg.verify_host.c_str()) != 1) {
        res.error_stage = "set1_host";
        res.error_detail = sni_exp::openssl_error_string();
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return res;
    }

    if (!cfg.alpn.empty()) {
        std::vector<unsigned char> wire;
        wire.push_back(static_cast<unsigned char>(cfg.alpn.size()));
        wire.insert(wire.end(), cfg.alpn.begin(), cfg.alpn.end());
        SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned int>(wire.size()));
    }

    BIO* sock_bio = BIO_new_socket(fd, BIO_CLOSE);
    if (cfg.mode == "tcp-tls-frag") {
        BIO* frag = sni_exp::create_frag_bio(cfg.frag_bytes, cfg.frag_delay_ms);
        BIO_push(frag, sock_bio);
        SSL_set_bio(ssl, frag, frag);
    } else {
        SSL_set_bio(ssl, sock_bio, sock_bio);
    }

    const auto t_tls_start = sni_exp::SteadyClock::now();
    int hs = SSL_connect(ssl);
    res.tls_ms = sni_exp::elapsed_ms(t_tls_start, sni_exp::SteadyClock::now());
    record_ssl_negotiated_info(ssl, res);

    if (hs != 1) {
        res.error_stage = res.cert_verify_ok ? "tls_handshake" : "cert_verify";
        res.error_detail = sni_exp::openssl_error_string();
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return res;
    }
    res.tls_handshake_ok = true;

    exchange_app_message(ssl, cfg, res);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return res;
}

ClientResult run_udp_quic(const ClientConfig& cfg) {
    ClientResult res;
    res.run_ts_utc = sni_exp::utc_now_iso8601();
    res.dest_ip = cfg.ip;
    res.dest_port = cfg.port;
    res.mode = cfg.mode;
    res.sni = cfg.sni;
    res.verify_host = cfg.verify_host;

#ifndef SNI_EXP_HAS_QUIC_CLIENT
    res.error_stage = "quic_unsupported";
    res.error_detail = "UDP/QUIC client requires OpenSSL >= 3.2";
    return res;
#else
    struct sockaddr_storage addr{};
    socklen_t addr_len = 0;
    std::string resolved_ip;
    std::string err;
    if (!resolve_target(cfg.ip, cfg.port, SOCK_DGRAM, addr, addr_len, resolved_ip, err)) {
        res.error_stage = "dns_resolve";
        res.error_detail = err;
        return res;
    }
    res.dest_ip = resolved_ip;

    SSL_CTX* ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) {
        res.error_stage = "ssl_ctx_quic";
        res.error_detail = sni_exp::openssl_error_string();
        return res;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(ctx, cfg.ca_file.c_str(), nullptr) != 1) {
        res.error_stage = "ca_load";
        res.error_detail = "Failed to load CA file '" + cfg.ca_file + "': " +
                           sni_exp::openssl_error_string();
        SSL_CTX_free(ctx);
        return res;
    }
    if (!cfg.keylog_path.empty()) {
        g_keylog_path = cfg.keylog_path;
        SSL_CTX_set_keylog_callback(ctx, keylog_callback);
    }

    int fd = socket(addr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        res.error_stage = "udp_socket";
        res.error_detail = std::string("socket() failed: ") + std::strerror(errno);
        SSL_CTX_free(ctx);
        return res;
    }
    res.socket_created = true;
    set_socket_timeouts(fd, cfg.timeout_ms);

    // Note: UDP connect() only sets default peer address locally; it does NOT prove delivery.
    if (connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), addr_len) < 0) {
        res.error_stage = "udp_connect";
        res.error_detail = std::string("connect() failed: ") + std::strerror(errno);
        close(fd);
        SSL_CTX_free(ctx);
        return res;
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        res.error_stage = "ssl_new";
        res.error_detail = sni_exp::openssl_error_string();
        close(fd);
        SSL_CTX_free(ctx);
        return res;
    }

    BIO* dgram_bio = BIO_new_dgram(fd, BIO_CLOSE);
    SSL_set_bio(ssl, dgram_bio, dgram_bio);
    SSL_set_blocking_mode(ssl, 1);

    BIO_ADDR* peer = BIO_ADDR_new();
    if (addr.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(&addr);
        BIO_ADDR_rawmake(peer, AF_INET, &sin->sin_addr, sizeof(sin->sin_addr), sin->sin_port);
    } else {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(&addr);
        BIO_ADDR_rawmake(peer, AF_INET6, &sin6->sin6_addr, sizeof(sin6->sin6_addr), sin6->sin6_port);
    }
    SSL_set1_initial_peer_addr(ssl, peer);
    BIO_ADDR_free(peer);

    SSL_set_tlsext_host_name(ssl, cfg.sni.c_str());
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    SSL_set1_host(ssl, cfg.verify_host.c_str());

    const std::string alpn = cfg.alpn.empty() ? sni_exp::kDefaultAlpn : cfg.alpn;
    std::vector<unsigned char> wire;
    wire.push_back(static_cast<unsigned char>(alpn.size()));
    wire.insert(wire.end(), alpn.begin(), alpn.end());
    SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned int>(wire.size()));

    const auto t_hs_start = sni_exp::SteadyClock::now();
    int hs = SSL_connect(ssl);
    const double hs_ms = sni_exp::elapsed_ms(t_hs_start, sni_exp::SteadyClock::now());
    res.conn_ms = hs_ms;
    res.tls_ms = hs_ms;
    record_ssl_negotiated_info(ssl, res);

    if (hs != 1) {
        // transport_connected stays false if QUIC handshake never completed with peer
        res.error_stage = res.cert_verify_ok ? "quic_handshake" : "cert_verify";
        res.error_detail = sni_exp::openssl_error_string();
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return res;
    }

    res.transport_connected = true;
    res.tls_handshake_ok = true;

    exchange_app_message(ssl, cfg, res);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return res;
#endif
}

std::string build_client_jsonl(const ClientResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(3);
    oss << "{\"role\":\"client\""
        << ",\"run_ts_utc\":\"" << sni_exp::json_escape(r.run_ts_utc) << "\""
        << ",\"dest_ip\":\"" << sni_exp::json_escape(r.dest_ip) << "\""
        << ",\"dest_port\":" << r.dest_port
        << ",\"mode\":\"" << sni_exp::json_escape(r.mode) << "\""
        << ",\"sni\":\"" << sni_exp::json_escape(r.sni) << "\""
        << ",\"verify_host\":\"" << sni_exp::json_escape(r.verify_host) << "\""
        << ",\"socket_created\":" << (r.socket_created ? "true" : "false")
        << ",\"transport_connected\":" << (r.transport_connected ? "true" : "false")
        << ",\"tls_handshake_ok\":" << (r.tls_handshake_ok ? "true" : "false")
        << ",\"cert_verify_ok\":" << (r.cert_verify_ok ? "true" : "false")
        << ",\"cert_verify_result\":\"" << sni_exp::json_escape(r.cert_verify_result) << "\""
        << ",\"tls_version\":\"" << sni_exp::json_escape(r.tls_version) << "\""
        << ",\"cipher\":\"" << sni_exp::json_escape(r.cipher) << "\""
        << ",\"alpn\":\"" << sni_exp::json_escape(r.alpn) << "\""
        << ",\"conn_ms\":" << r.conn_ms
        << ",\"tls_ms\":" << r.tls_ms
        << ",\"msg_send_ms\":" << r.msg_send_ms
        << ",\"app_rtt_ms\":" << r.app_rtt_ms
        << ",\"msg_id\":\"" << sni_exp::json_escape(r.msg_id) << "\""
        << ",\"ack_received\":" << (r.ack_received ? "true" : "false")
        << ",\"ack_hash_match\":" << (r.ack_hash_match ? "true" : "false")
        << ",\"server_seen_sni\":\"" << sni_exp::json_escape(r.server_seen_sni) << "\""
        << ",\"error_stage\":\"" << sni_exp::json_escape(r.error_stage) << "\""
        << ",\"error_detail\":\"" << sni_exp::json_escape(r.error_detail) << "\""
        << "}";
    return oss.str();
}

void print_summary(const ClientResult& r) {
    std::cout << std::fixed << std::setprecision(3);
    std::cout << "\n=== Client Experiment Result ===\n"
              << "  Destination:          " << r.dest_ip << ":" << r.dest_port << " (" << r.mode << ")\n"
              << "  Configured SNI:       " << r.sni << "\n"
              << "  Expected Cert Host:   " << r.verify_host << "\n"
              << "  Socket Created:       " << (r.socket_created ? "yes" : "no") << "\n"
              << "  Transport Connected:  " << (r.transport_connected ? "yes" : "no") << "\n"
              << "  TLS Handshake:        " << (r.tls_handshake_ok ? "SUCCESS" : "FAILURE") << "\n"
              << "  Cert Verification:    " << r.cert_verify_result << "\n"
              << "  TLS Version / Cipher: " << (r.tls_version.empty() ? "-" : r.tls_version)
              << " / " << (r.cipher.empty() ? "-" : r.cipher) << "\n"
              << "  Negotiated ALPN:      " << (r.alpn.empty() ? "-" : r.alpn) << "\n"
              << "  Connect Time (ms):    " << r.conn_ms << "\n"
              << "  Handshake Time (ms):  " << r.tls_ms << "\n"
              << "  Msg Send Time (ms):   " << r.msg_send_ms << "\n"
              << "  App ACK RTT (ms):     " << r.app_rtt_ms << "\n"
              << "  Message ID:           " << (r.msg_id.empty() ? "-" : r.msg_id) << "\n"
              << "  App ACK Received:     " << (r.ack_received ? "YES" : "NO")
              << (r.ack_received ? (r.ack_hash_match ? " (SHA-256 verified)" : " (HASH MISMATCH)") : "") << "\n";
    if (!r.server_seen_sni.empty()) {
        std::cout << "  Server Logged SNI:    " << r.server_seen_sni << "\n";
    }
    if (!r.error_stage.empty()) {
        std::cout << "  Error Stage:          " << r.error_stage << " -> " << r.error_detail << "\n";
    }
}

}  // namespace

int main(int argc, char* argv[]) {
    ClientConfig cfg;
    bool message_set = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                std::exit(2);
            }
            return argv[++i];
        };

        if (arg == "--ip") cfg.ip = need_val("--ip");
        else if (arg == "--port") cfg.port = std::stoi(need_val("--port"));
        else if (arg == "--sni") cfg.sni = need_val("--sni");
        else if (arg == "--verify-host") cfg.verify_host = need_val("--verify-host");
        else if (arg == "--ca-file") cfg.ca_file = need_val("--ca-file");
        else if (arg == "--mode") cfg.mode = need_val("--mode");
        else if (arg == "--message") {
            cfg.message = need_val("--message");
            message_set = true;
        } else if (arg == "--frag-bytes") cfg.frag_bytes = std::stoul(need_val("--frag-bytes"));
        else if (arg == "--frag-delay-ms") cfg.frag_delay_ms = std::stoi(need_val("--frag-delay-ms"));
        else if (arg == "--timeout-ms") cfg.timeout_ms = std::stoi(need_val("--timeout-ms"));
        else if (arg == "--log") cfg.log_path = need_val("--log");
        else if (arg == "--keylog") cfg.keylog_path = need_val("--keylog");
        else if (arg == "--alpn") cfg.alpn = need_val("--alpn");
        else if (arg == "--interactive") cfg.interactive = true;
        else if (arg == "--non-interactive") cfg.non_interactive = true;
        else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (cfg.interactive || (!message_set && !cfg.non_interactive && argc == 1)) {
        run_interactive_prompts(cfg);
    }

    ClientResult res = (cfg.mode == "udp-quic") ? run_udp_quic(cfg) : run_tcp_tls(cfg);
    print_summary(res);

    const std::string json_line = build_client_jsonl(res);
    if (!sni_exp::append_jsonl(cfg.log_path, json_line)) {
        std::cerr << "Warning: failed to write client log to " << cfg.log_path << "\n";
    } else {
        std::cout << "  Logged to:            " << cfg.log_path << "\n";
    }

    return (res.tls_handshake_ok && res.ack_received && res.ack_hash_match) ? 0 : 1;
}
