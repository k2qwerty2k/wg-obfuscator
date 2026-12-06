#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include "wg-obfuscator.h"
#include "obfuscation.h"
#include "masking.h"
#include "masking_rtp.h"

/*
 * RTP masking.
 *
 * Wire format:
 *   data packet   = [RTP header, 12 bytes][encoded WG payload]
 *   signal packet = [RTP header, PT=RTP_SIGNAL_PT][encoded marker]
 *
 * The RTP header is a "classic" 12-byte version 2 header with CC=0 and no
 * extension: [V=2|P|X|CC][M|PT(7bit)][SEQ 16bit][TS 32bit][SSRC 32bit].
 * Each session (remote peer) has its own SSRC, data payload type, sequence
 * counter and timestamp counter per direction.
 *
 * The marker is encoded with the obfuscation key (see encode()/decode() in
 * obfuscation.h), so a signal packet can only be validated by a peer that
 * knows the key. This doubles as a key check (PSK confirmation) on top of
 * the key check performed by every data packet decode.
 */

// Per-peer session state. Keyed by the REMOTE peer address (the address we
// send to or receive from). On the client side all local WireGuard clients
// share a single state for the target; on the server side every remote
// client gets its own state.
typedef struct {
    struct sockaddr_in peer;   // hash key: remote peer address
    uint32_t ssrc_in, ssrc_out;
    uint8_t  pt_in,  pt_out;   // data payload types, 96..126
    uint16_t seq_in, seq_out;
    uint32_t ts_in,  ts_out;   // incremented by payload length
    uint8_t  announced;        // 1 if the peer completed a valid signal exchange (key confirmed)
    time_t   last_seen;
    UT_hash_handle hh;
} rtp_peer_t;

static rtp_peer_t *rtp_peers = NULL;
static int rtp_gc_counter = 0;

static uint32_t rand_u32(void) {
    return (uint32_t)rand();
}

static void rand_bytes(uint8_t* p, size_t n){ for(size_t i=0;i<n;i++) p[i]=rand()&0xFF; }

static rtp_peer_t *rtp_peer_get(const struct sockaddr_in *remote) {
    rtp_peer_t *p = NULL, *tmp_p = NULL;
    HASH_FIND(hh, rtp_peers, remote, sizeof(*remote), p);
    if (!p) {
        // Opportunistic GC of stale sessions (e.g. peers that never completed
        // the signal exchange, or old connections after a restart)
        if (++rtp_gc_counter >= 10000) {
            rtp_gc_counter = 0;
            time_t now_gc = time(NULL);
            HASH_ITER(hh, rtp_peers, p, tmp_p) {
                if (now_gc - p->last_seen > 1800) {
                    HASH_DEL(rtp_peers, p);
                    free(p);
                }
            }
            p = NULL;
        }
        p = calloc(1, sizeof(*p));
        if (!p) {
            return NULL;
        }
        p->peer = *remote;
        p->ssrc_out = rand_u32();
        p->ssrc_in  = rand_u32();
        p->pt_out   = 96 + (rand() % 31); // 96..126
        p->pt_in    = 96 + (rand() % 31);
        p->seq_out  = (uint16_t)rand_u32();
        p->seq_in   = (uint16_t)rand_u32();
        p->ts_out   = rand_u32();
        p->ts_in    = rand_u32();
        p->last_seen = time(NULL);
        HASH_ADD(hh, rtp_peers, peer, sizeof(p->peer), p);
        log(LL_DEBUG, "RTP masking: new session for remote %s:%d (pt_out=%u pt_in=%u ssrc_out=%08X ssrc_in=%08X)",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port),
            p->pt_out, p->pt_in, p->ssrc_out, p->ssrc_in);
    }
    p->last_seen = time(NULL);
    return p;
}

static int rtp_write_header(uint8_t *b, uint16_t seq, uint32_t ts, uint32_t ssrc, uint16_t pt) {
    b[0] = 0x80; // V=2, P=0, X=0, CC=0
    b[1] = (uint8_t)((rand() & 0x80) | pt); // M random, PT in the low 7 bits
    uint16_t seq_be = htons(seq);
    uint32_t ts_be   = htonl(ts);
    uint32_t ssrc_be = htonl(ssrc);
    memcpy(b + 2, &seq_be, 2);
    memcpy(b + 4, &ts_be, 4);
    memcpy(b + 8, &ssrc_be, 4);
    return RTP_OVERHEAD;
}

static void rtp_write_marker(uint8_t *out, uint32_t type, const uint8_t nonce[16]) {
    out[0] = type & 0xFF;
    out[1] = (type >> 8) & 0xFF;
    out[2] = (type >> 16) & 0xFF;
    out[3] = (type >> 24) & 0xFF;
    out[4] = RTP_MARKER_VERSION;
    out[5] = 0;
    out[6] = 0;
    out[7] = 0;
    memcpy(out + 8, nonce, 16);
}

// Returns 1 if the buffer starts with a plausible RTP v2 header (CC=0, PT in 96..127).
static int rtp_looks_like_header(const uint8_t *buf, int len) {
    if (len < RTP_OVERHEAD) return 0;
    if ((buf[0] & 0xC0) != 0x80) return 0; // V=2
    if ((buf[0] & 0x3F) != 0)    return 0; // P=0, X=0, CC=0
    if ((buf[1] & 0x7F) < 96)    return 0; // dynamic payload type range
    return 1;
}

// Wrap the payload into an RTP packet, using our OUT stream toward the remote.
static int rtp_wrap(uint8_t **buf_ptr, size_t data_len, const struct sockaddr_in *remote) {
    if (data_len > BUFFER_SIZE) {
        log(LL_WARN, "Can't wrap data in RTP, data too large (%zu bytes)", data_len);
        return -1;
    }
    rtp_peer_t *p = rtp_peer_get(remote);
    if (!p) {
        log(LL_ERROR, "RTP masking: failed to allocate session state for %s:%d",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        return -1;
    }
    p->seq_out = (uint16_t)(p->seq_out + 1);
    p->ts_out = p->ts_out + (uint32_t)data_len; // ~samples at a 90 kHz clock
    *buf_ptr -= RTP_OVERHEAD;
    rtp_write_header(*buf_ptr, p->seq_out, p->ts_out, p->ssrc_out, p->pt_out);
    return RTP_OVERHEAD + (int)data_len;
}

// Unwrap an RTP packet received from the remote. Learns/adopts the remote's
// stream parameters (PT/SSRC) from the header.
static int rtp_unwrap(uint8_t **buf_ptr, size_t len, const struct sockaddr_in *remote) {
    if (len < RTP_OVERHEAD + 4) return -1; // header + at least a 4-byte payload
    if (!rtp_looks_like_header(*buf_ptr, len)) return -1;

    rtp_peer_t *p = rtp_peer_get(remote);
    if (!p) return -1;

    // Adopt the remote stream parameters (self-heals after a restart)
    uint16_t pt = (*buf_ptr)[1] & 0x7F;
    uint32_t ssrc_be;
    memcpy(&ssrc_be, *buf_ptr + 8, 4);
    uint32_t ssrc = ntohl(ssrc_be);
    if (pt != p->pt_in || ssrc != p->ssrc_in) {
        log(LL_DEBUG, "RTP masking: adopted remote stream from %s:%d (pt=%u ssrc=%08X, was pt=%u ssrc=%08X)",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port), pt, ssrc, p->pt_in, p->ssrc_in);
        p->pt_in = pt;
        p->ssrc_in = ssrc;
    }

    // Move the buffer pointer to avoid moving the data
    *buf_ptr += RTP_OVERHEAD;
    return (int)len - RTP_OVERHEAD;
}

// Build a signal (marker) packet addressed to the remote and send it.
static int rtp_send_signal(obfuscator_config_t *config,
                           const struct sockaddr_in *remote,
                           send_data_callback_t send_cb) {
    uint8_t nonce[16];
    rand_bytes(nonce, 16);
    uint8_t marker[RTP_MARKER_LEN];
    rtp_write_marker(marker, RTP_MARKER_REQ, nonce);
    int key_length = (int)strlen(config->xor_key);
    int enc_len = encode(marker, RTP_MARKER_LEN, config->xor_key, key_length, OBFUSCATION_VERSION, 0);
    if (enc_len < RTP_MARKER_LEN) {
        log(LL_ERROR, "RTP masking: failed to encode signal marker");
        return -1;
    }
    rtp_peer_t *p = rtp_peer_get(remote);
    if (!p) {
        log(LL_ERROR, "RTP masking: failed to allocate session state for %s:%d",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        return -1;
    }
    uint8_t packet[RTP_OVERHEAD + RTP_MARKER_LEN + 16];
    p->seq_out = (uint16_t)(p->seq_out + 1);
    p->ts_out = p->ts_out + (uint32_t)enc_len;
    rtp_write_header(packet, p->seq_out, p->ts_out, p->ssrc_out, RTP_SIGNAL_PT);
    memcpy(packet + RTP_OVERHEAD, marker, enc_len);
    int total = RTP_OVERHEAD + enc_len;

    int sent = send_cb(packet, total);
    if (sent < 0) {
        serror("RTP masking: send signal packet to %s:%d", inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        return -1;
    }
    if (sent != total) {
        log(LL_WARN, "Partial send of RTP signal packet to %s:%d (%d of %d bytes)",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port), sent, total);
        return -1;
    }
    log(LL_TRACE, "Sent RTP signal request (%d bytes) to %s:%d", total,
        inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
    return 0;
}

/*
 * Handle a signal packet (PT=RTP_SIGNAL_PT) received from the remote.
 * The marker must decode correctly with the key (PSK confirmation).
 * Returns the consumed length (0 = packet fully consumed by the handler) or a
 * negative error if the packet does not look like a valid signal for us.
 */
static int rtp_handle_signal(uint8_t **buffer_ptr, int length,
                             obfuscator_config_t *config,
                             const struct sockaddr_in *remote,
                             send_data_callback_t send_back_callback) {
    uint8_t *buf = *buffer_ptr;
    int marker_len = length - RTP_OVERHEAD;
    if (marker_len < RTP_MARKER_LEN) {
        return -EINVAL; // too short to be our signal
    }

    // Decode into a local copy (decode() mutates the buffer).
    // Only the first RTP_MARKER_LEN bytes are needed for verification, but the
    // keystream depends on the full length, so the whole payload must be copied.
    uint8_t *marker = malloc(marker_len);
    if (!marker) return -EINVAL;
    memcpy(marker, buf + RTP_OVERHEAD, marker_len);

    int key_length = (int)strlen(config->xor_key);
    uint8_t version = 0;
    int decoded = decode(marker, marker_len, config->xor_key, key_length, &version);
    if (decoded < RTP_MARKER_LEN || decoded > marker_len) {
        free(marker);
        log(LL_DEBUG, "RTP masking: signal from %s:%d failed the key check",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        return -EINVAL;
    }

    uint32_t mtype = marker[0] | (marker[1] << 8) | (marker[2] << 16) | (marker[3] << 24);
    uint32_t mver  = marker[4] | (marker[5] << 8) | (marker[6] << 16) | (marker[7] << 24);

    // The marker decoded correctly, so the remote peer knows the key.
    rtp_peer_t *peer = rtp_peer_get(remote);
    if (peer) {
        peer->announced = 1;
    }
    if (mver != RTP_MARKER_VERSION) {
        free(marker);
        log(LL_DEBUG, "RTP masking: unknown signal marker version %u from %s:%d, ignoring",
            mver, inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        return 0;
    }

    if (mtype == RTP_MARKER_REQ) {
        // Respond with a signal response echoing the request nonce
        uint8_t nonce[16];
        memcpy(nonce, marker + 8, 16);
        free(marker);
        marker = malloc(marker_len);
        if (!marker) return -1;
        rtp_write_marker(marker, RTP_MARKER_RESP, nonce);
        int enc_len = encode(marker, RTP_MARKER_LEN, config->xor_key, key_length, OBFUSCATION_VERSION, 0);
        if (enc_len < RTP_MARKER_LEN) {
            free(marker);
            log(LL_ERROR, "RTP masking: failed to encode signal response");
            return -1;
        }
        rtp_peer_t *p = rtp_peer_get(remote);
        if (!p) {
            free(marker);
            return -1;
        }
        uint8_t resp[RTP_OVERHEAD + RTP_MARKER_LEN + 16];
        p->seq_out = (uint16_t)(p->seq_out + 1);
        p->ts_out = p->ts_out + (uint32_t)enc_len;
        rtp_write_header(resp, p->seq_out, p->ts_out, p->ssrc_out, RTP_SIGNAL_PT);
        memcpy(resp + RTP_OVERHEAD, marker, enc_len);
        free(marker);
        int sent = send_back_callback(resp, RTP_OVERHEAD + enc_len);
        if (sent < 0) {
            serror("RTP masking: send signal response to %s:%d", inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        } else if (sent != RTP_OVERHEAD + enc_len) {
            log(LL_WARN, "Partial send of RTP signal response to %s:%d (%d of %d bytes)",
                inet_ntoa(remote->sin_addr), ntohs(remote->sin_port), sent, RTP_OVERHEAD + enc_len);
        } else {
            log(LL_TRACE, "Sent RTP signal response (%d bytes) to %s:%d", RTP_OVERHEAD + enc_len,
                inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        }
        return 0;
    }

    if (mtype == RTP_MARKER_RESP) {
        log(LL_TRACE, "RTP masking: signal confirmed by %s:%d (key check passed)",
            inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
        free(marker);
        return 0;
    }

    log(LL_DEBUG, "RTP masking: unknown signal marker type %04X from %s:%d, ignoring",
        mtype, inet_ntoa(remote->sin_addr), ntohs(remote->sin_port));
    free(marker);
    return 0;
}

static int rtp_on_data_unwrap(uint8_t **buffer_ptr, int length,
                              obfuscator_config_t *config,
                              client_entry_t *client,
                              direction_t direction,
                              const struct sockaddr_in *src_addr,
                              const struct sockaddr_in *dest_addr,
                              send_data_callback_t send_back_callback,
                              send_data_callback_t send_forward_callback) {
    (void)direction;
    (void)dest_addr;
    (void)send_forward_callback;

    uint8_t *buf = *buffer_ptr;
    if (length < RTP_OVERHEAD + 4) return -EINVAL;
    if (!rtp_looks_like_header(buf, length)) return -EINVAL;

    // src_addr is always the remote peer in the unwrap direction
    if ((buf[1] & 0x7F) == RTP_SIGNAL_PT) {
        return rtp_handle_signal(buffer_ptr, length, config, src_addr, send_back_callback);
    }

    // Data packet
    if (!client && !config->masking_handler_set) {
        // AUTO brute-force path: the peer must have completed a valid signal
        // exchange first (key confirmed). Otherwise a plain (unmasked)
        // obfuscated packet from the same key could be misread as RTP-wrapped.
        rtp_peer_t *peer = rtp_peer_get(src_addr);
        if (!peer || !peer->announced) {
            return -EINVAL;
        }
        // Verify by decoding with the key (the "magic"), otherwise a random
        // obfuscated packet may be misinterpreted as RTP.
        int payload_len = length - RTP_OVERHEAD;
        uint8_t *payload = buf + RTP_OVERHEAD;
        if (payload_len < 4 || !is_obfuscated(payload)) {
            return -EINVAL;
        }
        uint8_t *copy = malloc(payload_len);
        if (!copy) return -EINVAL;
        memcpy(copy, payload, payload_len);
        int key_length = (int)strlen(config->xor_key);
        uint8_t version = 0;
        int dlen = decode(copy, payload_len, config->xor_key, key_length, &version);
        int ok = (dlen >= 4 && dlen <= payload_len &&
                  WG_TYPE(copy) >= 1 && WG_TYPE(copy) <= 4);
        free(copy);
        if (!ok) {
            log(LL_DEBUG, "RTP masking: auto-verification failed for packet from %s:%d, not our masking",
                inet_ntoa(src_addr->sin_addr), ntohs(src_addr->sin_port));
            return -EINVAL;
        }
    }

    int rlen = rtp_unwrap(buffer_ptr, length, src_addr);
    if (rlen < 0) {
        return rlen;
    }
    log(LL_TRACE, "Unwrapped RTP data packet from %s:%d (%d bytes)",
        inet_ntoa(src_addr->sin_addr), ntohs(src_addr->sin_port), rlen);
    return rlen;
}

static int rtp_on_data_wrap(uint8_t **buffer_ptr, int length,
                            obfuscator_config_t *config,
                            client_entry_t *client,
                            direction_t direction,
                            const struct sockaddr_in *src_addr,
                            const struct sockaddr_in *dest_addr,
                            send_data_callback_t send_back_callback,
                            send_data_callback_t send_forward_callback) {
    (void)config;
    (void)client;
    (void)direction;
    (void)src_addr;
    (void)send_back_callback;
    (void)send_forward_callback;

    // dest_addr is always the remote peer in the wrap direction
    int rlen = rtp_wrap(buffer_ptr, length, dest_addr);
    if (rlen >= 0) {
        log(LL_TRACE, "Wrapped RTP data packet to %s:%d (%d bytes)",
            inet_ntoa(dest_addr->sin_addr), ntohs(dest_addr->sin_port), rlen);
    }
    return rlen;
}

static void rtp_on_handshake_req(obfuscator_config_t *config,
                                 client_entry_t *client,
                                 direction_t direction,
                                 const struct sockaddr_in *src_addr,
                                 const struct sockaddr_in *dest_addr,
                                 send_data_callback_t send_back_callback,
                                 send_data_callback_t send_forward_callback) {
    (void)client;
    (void)direction;
    (void)src_addr;
    (void)send_back_callback;
    (void)send_forward_callback;

    // Announce the session to the remote (dest_addr) with a signal request
    if (rtp_send_signal(config, dest_addr, send_forward_callback) == 0) {
        log(LL_INFO, "RTP masking: session announced to %s:%d",
            inet_ntoa(dest_addr->sin_addr), ntohs(dest_addr->sin_port));
    }
}

static void rtp_on_timer(obfuscator_config_t *config,
                         client_entry_t *client,
                         const struct sockaddr_in *client_addr,
                         const struct sockaddr_in *server_addr,
                         send_data_callback_t send_to_client_callback,
                         send_data_callback_t send_to_server_callback) {
    // Keepalive: send signal requests to the obfuscated side(s), like STUN does
    if (client->client_obfuscated) {
        rtp_send_signal(config, client_addr, send_to_client_callback);
    }
    if (client->server_obfuscated) {
        rtp_send_signal(config, server_addr, send_to_server_callback);
    }
}

masking_handler_t rtp_masking_handler = {
    .name = "RTP",
    .on_handshake_req = rtp_on_handshake_req,
    .on_data_wrap = rtp_on_data_wrap,
    .on_data_unwrap = rtp_on_data_unwrap,
    .on_timer = rtp_on_timer,
    .timer_interval_s = 30, // keepalive interval
};
