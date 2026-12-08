#include "common/protocol.hpp"
#include "common/util.hpp"

#include <arpa/inet.h>

#include <cassert>
#include <cstring>
#include <iostream>

int main() {
    // 1. json_escape + ClientMessage round-trip
    sni_exp::ClientMessage msg;
    msg.msg_id = "0123456789abcdef0123456789abcdef";
    msg.client_ts_utc = "2026-12-08T04:00:00.000000Z";
    msg.text = "Hello \"SNI\" world\nline2\\slash";

    const std::string encoded = sni_exp::encode_client_message(msg);
    auto decoded = sni_exp::decode_client_message(encoded);
    assert(decoded.has_value());
    assert(decoded->msg_id == msg.msg_id);
    assert(decoded->client_ts_utc == msg.client_ts_utc);
    assert(decoded->text == msg.text);

    // 2. ServerAck round-trip
    sni_exp::ServerAck ack;
    ack.msg_id = msg.msg_id;
    ack.server_rx_ts_utc = "2026-12-08T04:00:00.012345Z";
    ack.received_bytes = msg.text.size();
    ack.sha256_prefix = sni_exp::sha256_prefix(msg.text, 16);
    ack.status = "ok";
    ack.server_seen_sni = "custom.vsi.technology";

    assert(ack.sha256_prefix.size() == 16);
    const std::string ack_json = sni_exp::encode_server_ack(ack);
    auto ack_dec = sni_exp::decode_server_ack(ack_json);
    assert(ack_dec.has_value());
    assert(ack_dec->msg_id == ack.msg_id);
    assert(ack_dec->received_bytes == ack.received_bytes);
    assert(ack_dec->sha256_prefix == ack.sha256_prefix);
    assert(ack_dec->server_seen_sni == ack.server_seen_sni);

    // 3. Length-prefixed frame encoding
    const std::string frame = sni_exp::encode_frame(encoded);
    assert(frame.size() == 4 + encoded.size());
    std::uint32_t net_len = 0;
    std::memcpy(&net_len, frame.data(), 4);
    assert(ntohl(net_len) == encoded.size());

    // 4. UTC ISO-8601 timestamp format
    const std::string ts = sni_exp::utc_now_iso8601();
    assert(ts.size() == 27 && ts.back() == 'Z');

    std::cout << "All common unit tests passed.\n";
    return 0;
}
