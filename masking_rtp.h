#ifndef _MASKING_RTP_H_
#define _MASKING_RTP_H_

#include <stdint.h>
#include <netinet/in.h>
#include "masking.h"

// Bytes prepended in front of the payload when wrapping data in an RTP packet.
// Must fit into PREBUFFER_SIZE so that wrapping can be done by shifting the
// buffer pointer instead of moving the payload.
#define RTP_OVERHEAD 12

_Static_assert(RTP_OVERHEAD <= PREBUFFER_SIZE,
               "PREBUFFER_SIZE is too small to hold the RTP wrap header");

// Fixed payload type used for signaling packets (session handshake / keepalive).
#define RTP_SIGNAL_PT 96

// Marker (token) version inside signaling packets.
#define RTP_MARKER_VERSION 1

// Marker types (little-endian u32 in the first 4 bytes of the encoded marker)
#define RTP_MARKER_REQ  0x05  // signal request
#define RTP_MARKER_RESP 0x06  // signal response (echoes the request nonce)

// Marker layout (before encoding): [u32le type][u32le version][16-byte nonce]
#define RTP_MARKER_LEN 24

extern masking_handler_t rtp_masking_handler;

#endif // _MASKING_RTP_H_
