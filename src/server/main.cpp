#include "common/protocol.hpp"
#include "common/util.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_stop{false};
std::mutex g_stdout_mutex;

void handle_signal(int) {
    g_stop.store(true);
}

struct ServerConfig {
    int tcp_port = 8443;
    int udp_port = 8443;
    std::string primary_cert = "certs/primary.crt";
    std::string primary_key = "certs/primary.key";
    std::string alt_host = "exp-alt.vsi.technology";
    std::string alt_cert = "certs/alt.crt";
    std::string alt_key = "certs/alt.key";
    std::string log_path = "logs/server.jsonl";
    std::string alpn = sni_exp::kDefaultAlpn;
    int io_timeout_ms = 15000;
};

struct SniDispatchContext {
    SSL_CTX* primary_ctx = nullptr;
    SSL_CTX* alt_ctx = nullptr;
    std::string alt_host;
    std::string alpn;
    int sni_ex_idx = -1;
};

struct ConnSniState {
    std::string seen_sni;
};

void free_conn_sni_state(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
    delete static_cast<ConnSniState*>(ptr);
}

int sni_callback(SSL* ssl, int*, void* arg) {
    auto* dispatch = static_cast<SniDispatchContext*>(arg);
    const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    std::string sni = name ? name : "";

    auto* state = static_cast<ConnSniState*>(SSL_get_ex_data(ssl, dispatch->sni_ex_idx));
    if (!state) {
        state = new ConnSniState();
        SSL_set_ex_data(ssl, dispatch->sni_ex_idx, state);
    }
    state->seen_sni = sni;

    // Non-validating SNI handling: accept and log any SNI.
    // Serve alt_ctx only if it matches alt_host and alt_ctx is loaded; otherwise primary_ctx.
    if (dispatch->alt_ctx && !sni.empty() && sni == dispatch->alt_host) {
        SSL_set_SSL_CTX(ssl, dispatch->alt_ctx);
    }
    return SSL_TLSEXT_ERR_OK;
}

int alpn_select_cb(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void* arg) {
    auto* dispatch = static_cast<SniDispatchContext*>(arg);
    const std::string& target = dispatch->alpn;
    if (target.empty()) return SSL_TLSEXT_ERR_NOACK;

    unsigned int i = 0;
    while (i < inlen) {
        unsigned char len = in[i];
        if (i + 1 + len > inlen) break;
        if (len == target.size() &&
            std::memcmp(in + i + 1, target.data(), len) == 0) {
            *out = in + i + 1;
            *outlen = len;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + len;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

SSL_CTX* create_tls_ctx(const SSL_METHOD* method, const std::string& cert_path,
                        const std::string& key_path, SniDispatchContext* dispatch,
                        bool attach_callbacks, std::string& err_out) {
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        err_out = "SSL_CTX_new failed: " + sni_exp::openssl_error_string();
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path.c_str()) != 1) {
        err_out = "Failed to load cert '" + cert_path + "': " + sni_exp::openssl_error_string();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
        err_out = "Failed to load key '" + key_path + "': " + sni_exp::openssl_error_string();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        err_out = "Private key mismatch for '" + cert_path + "': " + sni_exp::openssl_error_string();
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (attach_callbacks && dispatch) {
        SSL_CTX_set_tlsext_servername_callback(ctx, sni_callback);
        SSL_CTX_set_tlsext_servername_arg(ctx, dispatch);
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, dispatch);
    }
    return ctx;
}

void format_peer_addr(const struct sockaddr_storage& addr, std::string& ip_out, int& port_out) {
    char buf[INET6_ADDRSTRLEN]{};
    if (addr.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(&addr);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        port_out = ntohs(sin->sin_port);
    } else if (addr.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(&addr);
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        port_out = ntohs(sin6->sin6_port);
    }
    ip_out = buf;
}

void log_server_event(const ServerConfig& cfg, const std::string& transport,
                      const std::string& client_ip, int client_port,
                      const std::string& t_conn_arrival, const std::string& t_tls_done,
                      const std::string& t_app_rx, const std::string& seen_sni,
                      const std::string& tls_ver, const std::string& cipher,
                      const std::string& alpn, bool handshake_ok, bool msg_received,
                      const std::string& msg_id, const std::string& msg_text,
                      std::uint64_t msg_bytes, const std::string& err_detail) {
    std::ostringstream oss;
    oss << "{\"role\":\"server\""
        << ",\"transport\":\"" << sni_exp::json_escape(transport) << "\""
        << ",\"client_ip\":\"" << sni_exp::json_escape(client_ip) << "\""
        << ",\"client_port\":" << client_port
        << ",\"t_conn_arrival\":\"" << sni_exp::json_escape(t_conn_arrival) << "\""
        << ",\"t_tls_done\":\"" << sni_exp::json_escape(t_tls_done) << "\""
        << ",\"t_app_rx\":\"" << sni_exp::json_escape(t_app_rx) << "\""
        << ",\"seen_sni\":\"" << sni_exp::json_escape(seen_sni) << "\""
        << ",\"tls_version\":\"" << sni_exp::json_escape(tls_ver) << "\""
        << ",\"cipher\":\"" << sni_exp::json_escape(cipher) << "\""
        << ",\"alpn\":\"" << sni_exp::json_escape(alpn) << "\""
        << ",\"handshake_ok\":" << (handshake_ok ? "true" : "false")
        << ",\"msg_received\":" << (msg_received ? "true" : "false")
        << ",\"msg_id\":\"" << sni_exp::json_escape(msg_id) << "\""
        << ",\"received_bytes\":" << msg_bytes
        << ",\"message\":\"" << sni_exp::json_escape(msg_text) << "\""
        << ",\"error\":\"" << sni_exp::json_escape(err_detail) << "\""
        << "}";
    const std::string line = oss.str();
    sni_exp::append_jsonl(cfg.log_path, line);

    std::lock_guard<std::mutex> lock(g_stdout_mutex);
    std::cout << "[" << t_conn_arrival << "] " << transport
              << " from " << client_ip << ":" << client_port
              << " | SNI=\"" << (seen_sni.empty() ? "<none>" : seen_sni) << "\""
              << " | HS=" << (handshake_ok ? "OK" : "FAIL")
              << " (" << (tls_ver.empty() ? "-" : tls_ver) << ")"
              << " | Msg=" << (msg_received ? ("\"" + msg_text + "\"") : "<none>");
    if (!err_detail.empty()) {
        std::cout << " | Err=" << err_detail;
    }
    std::cout << std::endl;
}

void handle_ssl_session(SSL* ssl, const std::string& transport,
                        const std::string& client_ip, int client_port,
                        const std::string& t_conn_arrival,
                        const ServerConfig& cfg, int sni_ex_idx,
                        bool perform_accept) {
    bool handshake_ok = true;
    std::string err_detail;
    if (perform_accept) {
        if (SSL_accept(ssl) != 1) {
            handshake_ok = false;
            err_detail = "SSL_accept failed: " + sni_exp::openssl_error_string();
        }
    }

    const std::string t_tls_done = sni_exp::utc_now_iso8601();

    std::string seen_sni;
    if (auto* st = static_cast<ConnSniState*>(SSL_get_ex_data(ssl, sni_ex_idx))) {
        seen_sni = st->seen_sni;
    } else if (const char* sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)) {
        seen_sni = sn;
    }

    const char* ver = SSL_get_version(ssl);
    const std::string tls_ver = ver ? ver : "";
    const char* ciph = SSL_get_cipher_name(ssl);
    const std::string cipher = ciph ? ciph : "";
    const unsigned char* alpn_ptr = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
    const std::string alpn = (alpn_ptr && alpn_len > 0)
                                 ? std::string(reinterpret_cast<const char*>(alpn_ptr), alpn_len)
                                 : "";

    if (!handshake_ok) {
        log_server_event(cfg, transport, client_ip, client_port,
                         t_conn_arrival, t_tls_done, "", seen_sni,
                         tls_ver, cipher, alpn, false, false, "", "", 0, err_detail);
        return;
    }

    std::string payload;
    std::string io_err;
    if (!sni_exp::ssl_read_frame(ssl, payload, io_err)) {
        log_server_event(cfg, transport, client_ip, client_port,
                         t_conn_arrival, t_tls_done, "", seen_sni,
                         tls_ver, cipher, alpn, true, false, "", "", 0, io_err);
        return;
    }

    const std::string t_app_rx = sni_exp::utc_now_iso8601();
    auto msg_opt = sni_exp::decode_client_message(payload);
    if (!msg_opt) {
        log_server_event(cfg, transport, client_ip, client_port,
                         t_conn_arrival, t_tls_done, t_app_rx, seen_sni,
                         tls_ver, cipher, alpn, true, false, "", "", 0,
                         "malformed ClientMessage JSON");
        return;
    }

    sni_exp::ServerAck ack;
    ack.msg_id = msg_opt->msg_id;
    ack.server_rx_ts_utc = t_app_rx;
    ack.received_bytes = msg_opt->text.size();
    ack.sha256_prefix = sni_exp::sha256_prefix(msg_opt->text, 16);
    ack.status = "ok";
    ack.server_seen_sni = seen_sni;

    const std::string ack_json = sni_exp::encode_server_ack(ack);
    if (!sni_exp::ssl_write_frame(ssl, ack_json, io_err)) {
        err_detail = "ACK write failed: " + io_err;
    }

    log_server_event(cfg, transport, client_ip, client_port,
                     t_conn_arrival, t_tls_done, t_app_rx, seen_sni,
                     tls_ver, cipher, alpn, true, true, msg_opt->msg_id,
                     msg_opt->text, msg_opt->text.size(), err_detail);

    SSL_shutdown(ssl);
}

int create_bound_socket(int port, int socktype, int proto, std::string& err_out) {
    int fd = socket(AF_INET6, socktype, proto);
    if (fd < 0) {
        err_out = std::string("socket() failed: ") + std::strerror(errno);
        return -1;
    }
    int one = 1;
    int zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));  // dual-stack IPv4 + IPv6

    struct sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(static_cast<uint16_t>(port));
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        err_out = std::string("bind(port=") + std::to_string(port) + ") failed: " + std::strerror(errno);
        close(fd);
        return -1;
    }
    return fd;
}

void run_tcp_listener(const ServerConfig& cfg, SniDispatchContext* dispatch) {
    std::string err;
    int listen_fd = create_bound_socket(cfg.tcp_port, SOCK_STREAM, IPPROTO_TCP, err);
    if (listen_fd < 0) {
        std::cerr << "TCP listener error: " << err << "\n";
        return;
    }
    if (listen(listen_fd, 64) < 0) {
        std::cerr << "TCP listen() failed: " << std::strerror(errno) << "\n";
        close(listen_fd);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(g_stdout_mutex);
        std::cout << "TCP/TLS server listening on 0.0.0.0:" << cfg.tcp_port << std::endl;
    }

    while (!g_stop.load()) {
        struct pollfd pfd{};
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        int prc = poll(&pfd, 1, 250);
        if (prc <= 0) continue;

        struct sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        int client_fd = accept(listen_fd, reinterpret_cast<struct sockaddr*>(&peer), &peer_len);
        if (client_fd < 0) continue;

        const std::string t_arrival = sni_exp::utc_now_iso8601();
        struct timeval tv{};
        tv.tv_sec = cfg.io_timeout_ms / 1000;
        tv.tv_usec = (cfg.io_timeout_ms % 1000) * 1000;
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        std::string client_ip;
        int client_port = 0;
        format_peer_addr(peer, client_ip, client_port);

        std::thread([client_fd, client_ip, client_port, t_arrival, &cfg, dispatch]() {
            SSL* ssl = SSL_new(dispatch->primary_ctx);
            if (!ssl) {
                close(client_fd);
                return;
            }
            BIO* bio = BIO_new_socket(client_fd, BIO_CLOSE);
            SSL_set_bio(ssl, bio, bio);
            handle_ssl_session(ssl, "tcp-tls", client_ip, client_port,
                               t_arrival, cfg, dispatch->sni_ex_idx, true);
            SSL_free(ssl);
        }).detach();
    }

    close(listen_fd);
}

#ifdef SNI_EXP_HAS_QUIC_SERVER
void run_quic_listener(const ServerConfig& cfg, SniDispatchContext* dispatch) {
    std::string err;
    int udp_fd = create_bound_socket(cfg.udp_port, SOCK_DGRAM, IPPROTO_UDP, err);
    if (udp_fd < 0) {
        std::cerr << "UDP/QUIC listener error: " << err << "\n";
        return;
    }

    SSL* listener = SSL_new_listener(dispatch->primary_ctx, 0);
    if (!listener) {
        std::cerr << "SSL_new_listener failed: " << sni_exp::openssl_error_string() << "\n";
        close(udp_fd);
        return;
    }

    BIO* dgram = BIO_new_dgram(udp_fd, BIO_CLOSE);
    SSL_set_bio(listener, dgram, dgram);
    SSL_set_blocking_mode(listener, 0);

    if (SSL_listen(listener) != 1) {
        std::cerr << "SSL_listen failed: " << sni_exp::openssl_error_string() << "\n";
        SSL_free(listener);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(g_stdout_mutex);
        std::cout << "UDP/QUIC server listening on 0.0.0.0:" << cfg.udp_port << std::endl;
    }

    while (!g_stop.load()) {
        struct pollfd pfd{};
        pfd.fd = udp_fd;
        pfd.events = POLLIN;
        poll(&pfd, 1, 200);

        SSL* conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            continue;
        }
        const std::string t_arrival = sni_exp::utc_now_iso8601();
        SSL_set_blocking_mode(conn, 1);

        std::string client_ip = "quic-peer";
        int client_port = 0;
        BIO_ADDR* peer_addr = BIO_ADDR_new();
        BIO* rbio = SSL_get_rbio(conn);
        if (peer_addr && rbio && BIO_dgram_get_peer(rbio, peer_addr) > 0) {
            char* host_str = BIO_ADDR_hostname_string(peer_addr, 1);
            if (host_str) {
                client_ip = host_str;
                OPENSSL_free(host_str);
            }
            client_port = ntohs(BIO_ADDR_rawport(peer_addr));
        }
        if (peer_addr) BIO_ADDR_free(peer_addr);

        std::thread([conn, client_ip, client_port, t_arrival, &cfg, dispatch]() {
            SSL* stream = SSL_accept_stream(conn, 0);
            if (!stream) {
                std::string seen_sni;
                if (auto* st = static_cast<ConnSniState*>(SSL_get_ex_data(conn, dispatch->sni_ex_idx))) {
                    seen_sni = st->seen_sni;
                }
                log_server_event(cfg, "udp-quic", client_ip, client_port,
                                 t_arrival, sni_exp::utc_now_iso8601(), "", seen_sni,
                                 "", "", "", false, false, "", "", 0,
                                 "SSL_accept_stream failed: " + sni_exp::openssl_error_string());
                SSL_free(conn);
                return;
            }
            // Copy SNI state reference onto stream if needed, or read from conn inside handler
            std::string seen_sni;
            if (auto* st = static_cast<ConnSniState*>(SSL_get_ex_data(conn, dispatch->sni_ex_idx))) {
                seen_sni = st->seen_sni;
            } else if (const char* sn = SSL_get_servername(conn, TLSEXT_NAMETYPE_host_name)) {
                seen_sni = sn;
            }
            auto* stream_st = new ConnSniState{seen_sni};
            SSL_set_ex_data(stream, dispatch->sni_ex_idx, stream_st);

            handle_ssl_session(stream, "udp-quic", client_ip, client_port,
                               t_arrival, cfg, dispatch->sni_ex_idx, false);
            SSL_free(stream);
            SSL_shutdown(conn);
            SSL_free(conn);
        }).detach();
    }

    SSL_free(listener);
}
#endif

void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " [options]\n"
        << "  --tcp-port <port>      TCP/TLS port (default: 8443, 0 to disable)\n"
        << "  --udp-port <port>      UDP/QUIC port (default: 8443, 0 to disable)\n"
        << "  --primary-cert <path>  Default server certificate PEM\n"
        << "  --primary-key <path>   Default server private key PEM\n"
        << "  --alt-host <host>      Optional SNI hostname for alt cert\n"
        << "  --alt-cert <path>      Optional alt server certificate PEM\n"
        << "  --alt-key <path>       Optional alt server private key PEM\n"
        << "  --log <path>           Server JSONL log path (default: logs/server.jsonl)\n"
        << "  --alpn <proto>         ALPN protocol (default: sni-exp/1)\n"
        << "  -h, --help             Show this help\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    ServerConfig cfg;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--tcp-port") cfg.tcp_port = std::stoi(need_val("--tcp-port"));
        else if (arg == "--udp-port") cfg.udp_port = std::stoi(need_val("--udp-port"));
        else if (arg == "--primary-cert") cfg.primary_cert = need_val("--primary-cert");
        else if (arg == "--primary-key") cfg.primary_key = need_val("--primary-key");
        else if (arg == "--alt-host") cfg.alt_host = need_val("--alt-host");
        else if (arg == "--alt-cert") cfg.alt_cert = need_val("--alt-cert");
        else if (arg == "--alt-key") cfg.alt_key = need_val("--alt-key");
        else if (arg == "--log") cfg.log_path = need_val("--log");
        else if (arg == "--alpn") cfg.alpn = need_val("--alpn");
        else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    const int sni_ex_idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, free_conn_sni_state);
    std::string err;

    SniDispatchContext tcp_dispatch;
    tcp_dispatch.alt_host = cfg.alt_host;
    tcp_dispatch.alpn = cfg.alpn;
    tcp_dispatch.sni_ex_idx = sni_ex_idx;

    SniDispatchContext quic_dispatch;
    quic_dispatch.alt_host = cfg.alt_host;
    quic_dispatch.alpn = cfg.alpn;
    quic_dispatch.sni_ex_idx = sni_ex_idx;

    if (cfg.tcp_port > 0) {
        tcp_dispatch.primary_ctx = create_tls_ctx(TLS_server_method(), cfg.primary_cert,
                                                  cfg.primary_key, &tcp_dispatch, true, err);
        if (!tcp_dispatch.primary_ctx) {
            std::cerr << "TCP primary CTX error: " << err << "\n";
            return 1;
        }
        if (!cfg.alt_cert.empty() && !cfg.alt_key.empty()) {
            tcp_dispatch.alt_ctx = create_tls_ctx(TLS_server_method(), cfg.alt_cert,
                                                  cfg.alt_key, nullptr, false, err);
            if (!tcp_dispatch.alt_ctx) {
                std::cerr << "Warning: TCP alt CTX not loaded (" << err << ")\n";
            }
        }
    }

    if (cfg.udp_port > 0) {
#ifdef SNI_EXP_HAS_QUIC_SERVER
        quic_dispatch.primary_ctx = create_tls_ctx(OSSL_QUIC_server_method(), cfg.primary_cert,
                                                   cfg.primary_key, &quic_dispatch, true, err);
        if (!quic_dispatch.primary_ctx) {
            std::cerr << "QUIC primary CTX error: " << err << "\n";
            return 1;
        }
        if (!cfg.alt_cert.empty() && !cfg.alt_key.empty()) {
            quic_dispatch.alt_ctx = create_tls_ctx(OSSL_QUIC_server_method(), cfg.alt_cert,
                                                   cfg.alt_key, nullptr, false, err);
            if (!quic_dispatch.alt_ctx) {
                std::cerr << "Warning: QUIC alt CTX not loaded (" << err << ")\n";
            }
        }
#else
        std::cout << "UDP/QUIC server disabled: OpenSSL >= 3.5 required (TCP/TLS on port "
                  << cfg.tcp_port << " is active)" << std::endl;
#endif
    }

    std::vector<std::thread> listeners;
    if (cfg.tcp_port > 0) {
        listeners.emplace_back(run_tcp_listener, std::cref(cfg), &tcp_dispatch);
    }
#ifdef SNI_EXP_HAS_QUIC_SERVER
    if (cfg.udp_port > 0) {
        listeners.emplace_back(run_quic_listener, std::cref(cfg), &quic_dispatch);
    }
#endif

    for (auto& t : listeners) {
        t.join();
    }

    if (tcp_dispatch.alt_ctx) SSL_CTX_free(tcp_dispatch.alt_ctx);
    if (tcp_dispatch.primary_ctx) SSL_CTX_free(tcp_dispatch.primary_ctx);
    if (quic_dispatch.alt_ctx) SSL_CTX_free(quic_dispatch.alt_ctx);
    if (quic_dispatch.primary_ctx) SSL_CTX_free(quic_dispatch.primary_ctx);
    return 0;
}
