#pragma once

#include <openssl/bio.h>

#include <cstddef>

namespace sni_exp {

/// Create an OpenSSL filter BIO that splits the first TLS ClientHello record
/// into chunks of `frag_bytes` with `frag_delay_ms` between writes.
/// Caller pushes this onto a socket BIO via `BIO_push(frag_bio, sock_bio)`.
BIO* create_frag_bio(std::size_t frag_bytes, int frag_delay_ms);

}  // namespace sni_exp
