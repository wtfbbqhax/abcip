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
// TcpReceiver: a wire-aware TCP receiver that parses a real packet buffer
// instead of using TcpProtocol's internal peer-call shortcut.
//
// In the original design, AbcIpImpl::Link() pairs each TcpProtocol in sa
// with the one in sb via SetPeer(). When TcpProtocol::GetHeader() builds
// an outgoing packet it immediately calls peer->Recv(ctl, len, seq, una)
// -- bypassing the wire entirely.
//
// This module replaces that shortcut with a two-step model:
//
//   1. TcpSender  -- subclasses TcpProtocol and overrides GetHeader() so
//                    that after building the header it does NOT call
//                    peer->Recv(). Instead it stashes the outgoing ctl,
//                    seq, payload-len, and una for the sender side.
//
//   2. TcpReceiver -- a standalone object that accepts a raw packet buffer
//                    (as it would arrive over the wire), parses the TCP
//                    header from it, and drives the peer TcpProtocol's
//                    Recv() with values extracted from the wire bytes.
//
// Usage (see tcp_receiver.cc for details):
//
//   // Build the session as usual through AbcIp/Pile.
//   // Replace the TcpProtocol in sa/sb with TcpSender instances.
//   // Create one TcpReceiver per direction, linked to the opposite-
//   // direction TcpProtocol.
//
//   TcpReceiver rx(peer_tcp_proto);
//   rx.Receive(raw_bytes, length);   // parse & drive peer state
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>

#include "tcp.h"    // TcpProtocol -- needed for TcpSender inheritance

class Packet;

//-------------------------------------------------------------------------
// TcpReceiver
//
// Accepts a raw Ethernet/IP/TCP packet buffer (starting at the Ethernet
// header), walks past every fixed-size layer to reach the TCP header,
// parses ctl/seq/len, and drives TcpProtocol::Recv() on the peer.
//
// Supported outer stacks (auto-detected from ethertype / IP protocol):
//   eth : ip4 : tcp
//   eth : ip6 : tcp
//
// The receiver does NOT validate checksums -- it trusts the bytes it gets,
// just as a real NIC would pass them up the stack.
//-------------------------------------------------------------------------
class TcpReceiver {
public:
    // peer  -- the TcpProtocol on the receiving end whose Recv() we drive.
    //          This is the sa-side TcpProtocol when traffic flows b->a,
    //          and the sb-side TcpProtocol when traffic flows a->b.
    explicit TcpReceiver(TcpProtocol* peer);
    ~TcpReceiver();

    // Feed a complete wire-format packet (starting at Ethernet header).
    // Returns true if the TCP header was found and Recv() was called.
    bool Receive(const uint8_t* pkt, uint32_t len);

    // Feed a complete wire-format IP packet (starting at the IPv4/IPv6
    // header, no Ethernet framing). Useful when the stack starts at ip4:.
    bool ReceiveIP(const uint8_t* pkt, uint32_t len);

private:
    bool ParseIPv4(const uint8_t* pkt, uint32_t len);
    bool ParseIPv6(const uint8_t* pkt, uint32_t len);
    bool ParseTCP(const uint8_t* pkt, uint32_t tcp_payload_len);

    TcpProtocol* peer;
};

//-------------------------------------------------------------------------
// TcpSender
//
// Subclasses TcpProtocol and overrides GetHeader() so that, after building
// the outgoing TCP header, it does NOT call peer->Recv() in-process.
// Instead the caller is expected to route the packet through TcpReceiver
// on the other end.
//
// Drop-in replacement for TcpProtocol inside a Pile when you want true
// wire separation. The Pile still calls Store/Fetch/GetHeader/GetPayload
// exactly as before; only the implicit peer notification is suppressed.
//
// To inject TcpSender into a Pile:
//   - Build AbcIp as usual.
//   - After construction, retrieve the TcpProtocol* at the TCP layer and
//     swap it for a TcpSender* (see NetworkEndpoint in net_endpoint.h).
//-------------------------------------------------------------------------
class TcpSender : public TcpProtocol {
public:
    explicit TcpSender(PseudoHdr* ph);
    ~TcpSender() override = default;

    // Override GetHeader to suppress the peer->Recv() call.
    const uint8_t* GetHeader(Packet&, uint32_t&) override;
};
