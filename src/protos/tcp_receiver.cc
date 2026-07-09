//--------------------------------------------------------------------- SOL
// This file is part of abcip, a simple packet crafting tool.
// Copyright (C) 2010-2026 Charles R. Combs
//
// Abcip is free software: you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.
//--------------------------------------------------------------------- EOL

//-------------------------------------------------------------------------
// TcpReceiver / TcpSender implementation
//
// Wire format parsing
// -------------------
// Ethernet header  (14 bytes)            [dst(6) src(6) ethertype(2)]
// IPv4 header      (20+ bytes)           [ver/ihl, ..., proto, ..., src, dst]
// IPv6 header      (40 bytes fixed)      [ver/tc/fl, len, next, hop, src, dst]
// TCP header        (20+ bytes)          [src, dst, seq, ack, off, ctl, win, ...]
//
// We extract from TCP:
//   ctl  (flags byte)
//   seq  (network order -> host order)
//   payload length = total TCP segment length - TCP header length
//
// and pass them to TcpProtocol::Recv(ctl, payload_len, seq, una=0).
//
// TcpSender
// ---------
// TcpProtocol::GetHeader() normally closes the loop by calling
// peer->Recv() immediately after computing the outgoing header.  We
// override GetHeader() in TcpSender to skip that call so the packet
// travels through the wire buffer before the peer is notified.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "tcp_receiver.h"
#include "tcp.h"
#include "packet.h"

#include <netinet/in.h>   // ntohl, ntohs, IPPROTO_TCP, IPPROTO_IPV6
#include <cstddef>
#include <cstring>

//=========================================================================
// Wire-format constants
//=========================================================================

// Ethernet
static constexpr uint32_t ETH_HDR_LEN    = 14;
static constexpr uint16_t ETHERTYPE_IP4  = 0x0800;
static constexpr uint16_t ETHERTYPE_IP6  = 0x86DD;
static constexpr uint16_t ETHERTYPE_VLAN = 0x8100;

// IPv4 field offsets (within the IP header)
static constexpr uint32_t IP4_OFF_VER_IHL = 0;   // 1 byte: version(4) + IHL(4)
static constexpr uint32_t IP4_OFF_TOTLEN  = 2;   // 2 bytes total length
static constexpr uint32_t IP4_OFF_PROTO   = 9;   // 1 byte protocol
static constexpr uint32_t IP4_MIN_HDR     = 20;

// IPv6 field offsets (within the IP header)
static constexpr uint32_t IP6_OFF_NEXT    = 6;   // 1 byte next header
static constexpr uint32_t IP6_OFF_PLEN    = 4;   // 2 bytes payload length
static constexpr uint32_t IP6_HDR_LEN     = 40;

// TCP field offsets (within the TCP header)
static constexpr uint32_t TCP_OFF_SEQ     = 4;   // 4 bytes sequence number
static constexpr uint32_t TCP_OFF_DOFF    = 12;  // 1 byte data offset (high nibble)
static constexpr uint32_t TCP_OFF_CTL     = 13;  // 1 byte control flags
static constexpr uint32_t TCP_MIN_HDR     = 20;

//=========================================================================
// Helper: read big-endian 16/32 from unaligned byte pointer
//=========================================================================

static inline uint16_t read16(const uint8_t* p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t read32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

//=========================================================================
// TcpReceiver
//=========================================================================

TcpReceiver::TcpReceiver(TcpProtocol* p) : peer(p) { }
TcpReceiver::~TcpReceiver() = default;

// Entry point: full Ethernet frame
bool TcpReceiver::Receive(const uint8_t* pkt, uint32_t len)
{
    if (!pkt || len < ETH_HDR_LEN)
        return false;

    const uint8_t* p   = pkt + ETH_HDR_LEN;
    uint32_t       rem = len  - ETH_HDR_LEN;
    uint16_t ethertype = read16(pkt + 12);

    while (ethertype == ETHERTYPE_VLAN) {
        if (rem < 4) return false;
        ethertype = read16(p + 2);
        p   += 4;
        rem -= 4;
    }

    if (ethertype == ETHERTYPE_IP4)
        return ParseIPv4(p, rem);

    if (ethertype == ETHERTYPE_IP6)
        return ParseIPv6(p, rem);

    // Some stacks use a small raw shim before the IP header instead of
    // Ethernet.  Accept those by locating the first plausible IP header.
    for (uint32_t off = 0; off <= 8 && off < len; ++off) {
        uint8_t version = (pkt[off] >> 4) & 0xF;

        if (version == 4 && ParseIPv4(pkt + off, len - off))
            return true;

        if (version == 6 && ParseIPv6(pkt + off, len - off))
            return true;
    }

    return false;  // unsupported ethertype
}

// Entry point: raw IP packet (no Ethernet header)
bool TcpReceiver::ReceiveIP(const uint8_t* pkt, uint32_t len)
{
    if (!pkt || len < 1)
        return false;

    uint8_t version = (pkt[0] >> 4) & 0xF;

    if (version == 4)
        return ParseIPv4(pkt, len);

    if (version == 6)
        return ParseIPv6(pkt, len);

    return false;
}

//-------------------------------------------------------------------------
// IPv4 parser
//
// IPv4 layout:
//   byte 0     : version(4b) + IHL(4b)   <- IHL = header length in 32-bit words
//   bytes 2-3  : total length (header + payload)
//   byte 9     : protocol
//   bytes 12-15: source IP
//   bytes 16-19: destination IP
//   [options if IHL > 5]
//   [TCP header + payload]
//-------------------------------------------------------------------------
bool TcpReceiver::ParseIPv4(const uint8_t* pkt, uint32_t len)
{
    if (len < IP4_MIN_HDR)
        return false;

    uint8_t proto = pkt[IP4_OFF_PROTO];
    if (proto != IPPROTO_TCP)
        return false;

    uint32_t ip_hdr_len = (pkt[IP4_OFF_VER_IHL] & 0x0F) * 4;
    if (ip_hdr_len < IP4_MIN_HDR || ip_hdr_len > len)
        return false;

    uint16_t ip_total = read16(pkt + IP4_OFF_TOTLEN);
    if (ip_total < ip_hdr_len || ip_total > len)
        ip_total = (uint16_t)len;   // be lenient with capture truncation

    uint32_t tcp_seg_len = (uint32_t)ip_total - ip_hdr_len;
    return ParseTCP(pkt + ip_hdr_len, tcp_seg_len);
}

//-------------------------------------------------------------------------
// IPv6 parser
//
// IPv6 fixed header (40 bytes):
//   bytes 0-3  : version(4b) + traffic class(8b) + flow label(20b)
//   bytes 4-5  : payload length (after fixed header, including extensions)
//   byte  6    : next header
//   byte  7    : hop limit
//   bytes 8-23 : source address
//   bytes 24-39: destination address
//
// Extension headers are chained via "next header" fields.
// We skip all non-TCP extension headers to find the TCP segment.
//-------------------------------------------------------------------------
bool TcpReceiver::ParseIPv6(const uint8_t* pkt, uint32_t len)
{
    if (len < IP6_HDR_LEN)
        return false;

    uint16_t payload_len = read16(pkt + IP6_OFF_PLEN);
    uint8_t  next        = pkt[IP6_OFF_NEXT];

    const uint8_t* p   = pkt + IP6_HDR_LEN;
    uint32_t       rem = (payload_len < len - IP6_HDR_LEN)
                       ? payload_len
                       : len - IP6_HDR_LEN;

    // Walk extension headers.
    // Each extension header has: next_header(1), length_in_8byte_units(1), data...
    // Length field means (len+1)*8 total bytes EXCEPT for fragment header (fixed 8).
    while (next != IPPROTO_TCP)
    {
        // Extension header types we can skip:
        //   0   = hop-by-hop options
        //   43  = routing
        //   44  = fragment  (fixed 8-byte header, no length field in same format)
        //   60  = destination options
        //   135 = mobility
        //   139 = HIP
        //   140 = shim6

        if (next == 44) {
            // Fragment header: always 8 bytes; next_header is byte 0
            if (rem < 8) return false;
            next = p[0];
            p   += 8;
            rem -= 8;
        }
        else if (next ==  0 || next == 43 || next == 60 ||
                 next == 135|| next == 139|| next == 140)
        {
            if (rem < 2) return false;
            uint32_t ext_len = ((uint32_t)p[1] + 1) * 8;
            if (ext_len > rem) return false;
            next = p[0];
            p   += ext_len;
            rem -= ext_len;
        }
        else
        {
            // Unknown next header -- not TCP, give up
            return false;
        }
    }

    return ParseTCP(p, rem);
}

//-------------------------------------------------------------------------
// TCP parser
//
// TCP header layout:
//   bytes 0-1  : source port
//   bytes 2-3  : destination port
//   bytes 4-7  : sequence number
//   bytes 8-11 : acknowledgment number
//   byte  12   : data offset (high nibble, in 32-bit words) + reserved(3b) + NS
//   byte  13   : control flags [CWR ECE URG ACK PSH RST SYN FIN]
//   bytes 14-15: window size
//   bytes 16-17: checksum
//   bytes 18-19: urgent pointer
//   [options if data offset > 5]
//   [payload]
//
// We extract:
//   ctl          = byte 13 (the flags)
//   seq          = bytes 4-7 (big-endian)
//   tcp_hdr_len  = (byte 12 >> 4) * 4
//   payload_len  = tcp_seg_len - tcp_hdr_len
//
// These map directly onto TcpProtocol::Recv(ctl, payload_len, seq, una=0).
// Passing una=0 means we never trigger automatic ACK generation from inside
// Recv() -- the caller controls that by scheduling explicit b(ack) commands.
//-------------------------------------------------------------------------
bool TcpReceiver::ParseTCP(const uint8_t* pkt, uint32_t tcp_seg_len)
{
    if (!pkt || tcp_seg_len < TCP_MIN_HDR)
        return false;

    uint32_t tcp_hdr_len = ((pkt[TCP_OFF_DOFF] >> 4) & 0xF) * 4;
    if (tcp_hdr_len < TCP_MIN_HDR || tcp_hdr_len > tcp_seg_len)
        return false;

    uint8_t  ctl     = pkt[TCP_OFF_CTL];
    uint32_t seq     = read32(pkt + TCP_OFF_SEQ);
    uint32_t pay_len = tcp_seg_len - tcp_hdr_len;

    // Drive the peer's receive-side state machine exactly as if the packet
    // arrived from the network.
    peer->Recv(ctl, pay_len, seq, 0);

    return true;
}


//=========================================================================
// TcpSender
//
// Subclasses TcpProtocol; overrides GetHeader() to suppress the in-process
// peer->Recv() call, leaving it to TcpReceiver::Receive() instead.
//
// The trick: TcpProtocol::GetHeader() calls
//
//     if (auto* p = (TcpProtocol*)GetPeer()) p->Recv(ctl, slen, seq, una);
//
// We replicate the full GetHeader() logic but omit that line.
// Because TcpImpl and its fields are private, the cleanest way to do this
// without forking tcp.cc is to temporarily clear the peer pointer before
// delegating to the base class, then restore it afterwards.
//
// This is safe because:
//   - GetHeader() is the only method in TcpProtocol that reads GetPeer().
//   - The Packet& and TcpImpl are already fully updated by the base call.
//   - We restore the peer before returning so that all other code (Flush,
//     Respond, etc.) continues to work normally.
//=========================================================================

TcpSender::TcpSender(PseudoHdr* ph) : TcpProtocol(ph) { }

const uint8_t* TcpSender::GetHeader(Packet& p, uint32_t& len)
{
    // Temporarily sever the peer link so the base class GetHeader()
    // does not call peer->Recv() on our behalf.
    Protocol* saved_peer = GetPeer();
    SetPeer(nullptr);

    const uint8_t* result = TcpProtocol::GetHeader(p, len);

    // Restore the peer so Respond()/Flush() still work.
    SetPeer(saved_peer);

    return result;
}
