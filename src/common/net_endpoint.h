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
// NetworkEndpoint: a wire-separated view of an AbcIp session
//
// Problem
// -------
// AbcIp owns two Pile instances (sa, sb) and two TcpProtocol objects that
// are wired together via SetPeer().  When AbcIp::AtoB() runs, the TCP
// sender immediately calls peer->Recv() in the same stack frame -- the
// "wire" exists only as a conceptual boundary.
//
// NetworkEndpoint replaces that shortcut:
//
//   ┌──────────────────────────────────────────────────────┐
//   │  NetworkEndpoint                                     │
//   │                                                      │
//   │  AbcIp session                                       │
//   │   ├── Pile sa (TcpSender replaces TcpProtocol)      │
//   │   └── Pile sb (TcpSender replaces TcpProtocol)      │
//   │                                                      │
//   │  TcpReceiver rx_b  <-- parses packets from sa       │
//   │  TcpReceiver rx_a  <-- parses packets from sb       │
//   └──────────────────────────────────────────────────────┘
//
// Workflow
// --------
//   NetworkEndpoint ep("eth:ip4:tcp");
//
//   // Send a SYN from a to b.  The returned buffer is a real wire packet.
//   PacketBuf pkt = ep.AtoB("syn");
//
//   // Route it through a (possibly real) channel.  Here we loop back:
//   ep.DeliverToB(pkt.data(), pkt.size());
//
//   // The b-side TcpSender now knows the remote ISN and will generate
//   // a correct SYN-ACK when we call:
//   pkt = ep.BtoA("syn,ack");
//   ep.DeliverToA(pkt.data(), pkt.size());
//
//   // From here the session proceeds normally.
//
// The "deliver" step can be replaced by any real transport: write to a
// raw socket, copy into another NetworkEndpoint, etc.
//
// Configuration is the same as for AbcIo/AbcIp -- use the Configure()
// method or call SetConfig() before generating packets.
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Opaque buffer for a single wire-format packet.
using PacketBuf = std::vector<uint8_t>;

class AbcIp;
class TcpReceiver;

class NetworkEndpoint {
public:
    // stk  -- protocol stack string, e.g. "eth:ip4:tcp"
    // user -- user type (default "user")
    explicit NetworkEndpoint(
        const char* stk  = "eth:ip4:tcp",
        const char* user = "user");

    ~NetworkEndpoint();

    // ----------------------------------------------------------------
    // Packet generation
    //
    // Each call generates the next packet in the given direction using
    // the supplied .abc-style option string (e.g. "syn", "ack,len=64").
    // Returns the complete wire-format bytes of all packets produced
    // (including TCP segments and automatic ACK flushes).
    //
    // The returned vector may contain more than one packet when TCP
    // segmentation (max=N) is in use; call DeliverToB/DeliverToA
    // once per packet.
    // ----------------------------------------------------------------
    std::vector<PacketBuf> AtoB(const std::string& opts = "");
    std::vector<PacketBuf> BtoA(const std::string& opts = "");

    // ----------------------------------------------------------------
    // Wire delivery
    //
    // Feed a received packet buffer to the appropriate side so that
    // the TCP state machine is updated from the wire bytes.
    //
    // DeliverToB(pkt) -- packet sent by a, now arriving at b.
    //                    Updates the sb-side TcpSender's peer state
    //                    (i.e. the sa-side TcpSender's Recv).
    //
    // DeliverToA(pkt) -- packet sent by b, now arriving at a.
    //                    Updates the sa-side TcpSender's peer state.
    // ----------------------------------------------------------------
    bool DeliverToB(const uint8_t* pkt, uint32_t len);
    bool DeliverToA(const uint8_t* pkt, uint32_t len);

    // Convenience overloads for PacketBuf
    bool DeliverToB(const PacketBuf& pkt)
        { return DeliverToB(pkt.data(), (uint32_t)pkt.size()); }
    bool DeliverToA(const PacketBuf& pkt)
        { return DeliverToA(pkt.data(), (uint32_t)pkt.size()); }

    // ----------------------------------------------------------------
    // Configuration
    //
    // Apply an .abc-style config string before the next packet pair.
    // Equivalent to a c() statement, e.g.:
    //   ep.Configure("ip4:a=\"192.168.1.1\", tcp:b=80");
    // ----------------------------------------------------------------
    bool Configure(const std::string& opts);

private:
    class NetworkEndpointImpl* my;
};
