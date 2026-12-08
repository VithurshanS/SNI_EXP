#include "client/frag_bio.hpp"

#include <algorithm>
#include <chrono>
#include <thread>

namespace sni_exp {
namespace {

struct FragState {
    std::size_t frag_bytes = 32;
    int frag_delay_ms = 5;
    bool fragmented_client_hello = false;
};

int frag_create(BIO* b) {
    auto* state = new FragState();
    BIO_set_data(b, state);
    BIO_set_init(b, 1);
    return 1;
}

int frag_destroy(BIO* b) {
    if (!b) return 0;
    auto* state = static_cast<FragState*>(BIO_get_data(b));
    delete state;
    BIO_set_data(b, nullptr);
    BIO_set_init(b, 0);
    return 1;
}

int frag_write(BIO* b, const char* data, int len) {
    BIO* next = BIO_next(b);
    if (!next || !data || len <= 0) return 0;

    auto* state = static_cast<FragState*>(BIO_get_data(b));
    BIO_clear_retry_flags(b);

    const auto* bytes = reinterpret_cast<const unsigned char*>(data);
    const bool is_client_hello = (!state->fragmented_client_hello &&
                                  len >= 6 &&
                                  bytes[0] == 0x16 &&
                                  bytes[5] == 0x01);

    if (!is_client_hello || state->frag_bytes == 0 ||
        static_cast<std::size_t>(len) <= state->frag_bytes) {
        int ret = BIO_write(next, data, len);
        BIO_copy_next_retry(b);
        return ret;
    }

    state->fragmented_client_hello = true;
    int total_written = 0;
    while (total_written < len) {
        const int chunk = static_cast<int>(
            std::min<std::size_t>(state->frag_bytes, static_cast<std::size_t>(len - total_written)));
        int written = BIO_write(next, data + total_written, chunk);
        if (written <= 0) {
            BIO_copy_next_retry(b);
            return total_written > 0 ? total_written : written;
        }
        total_written += written;
        if (total_written < len && state->frag_delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(state->frag_delay_ms));
        }
    }
    return total_written;
}

int frag_read(BIO* b, char* data, int len) {
    BIO* next = BIO_next(b);
    if (!next) return 0;
    BIO_clear_retry_flags(b);
    int ret = BIO_read(next, data, len);
    BIO_copy_next_retry(b);
    return ret;
}

long frag_ctrl(BIO* b, int cmd, long num, void* ptr) {
    BIO* next = BIO_next(b);
    if (!next) return 0;
    return BIO_ctrl(next, cmd, num, ptr);
}

const BIO_METHOD* get_frag_bio_method() {
    static BIO_METHOD* method = []() {
        BIO_METHOD* m = BIO_meth_new(BIO_TYPE_FILTER, "sni_frag_bio");
        BIO_meth_set_create(m, frag_create);
        BIO_meth_set_destroy(m, frag_destroy);
        BIO_meth_set_write(m, frag_write);
        BIO_meth_set_read(m, frag_read);
        BIO_meth_set_ctrl(m, frag_ctrl);
        return m;
    }();
    return method;
}

}  // namespace

BIO* create_frag_bio(std::size_t frag_bytes, int frag_delay_ms) {
    BIO* b = BIO_new(get_frag_bio_method());
    if (!b) return nullptr;
    auto* state = static_cast<FragState*>(BIO_get_data(b));
    state->frag_bytes = frag_bytes;
    state->frag_delay_ms = frag_delay_ms;
    return b;
}

}  // namespace sni_exp
