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
// Encapsulates two EndpointNode objects (one per direction) and provides
// the two-step generate/deliver API:
//
//   NetworkEndpoint ep("eth:ip4:tcp");
//
//   auto syn = ep.AtoB("syn");      // generate wire bytes from a
//   ep.DeliverToB(syn[0]);          // update b's TCP state from wire
//
//   auto synack = ep.BtoA("syn,ack");
//   ep.DeliverToA(synack[0]);       // update a's TCP state from wire
//
//   auto ack = ep.AtoB("ack");
//   ep.DeliverToB(ack[0]);
//
// The DeliverTo* step can be replaced by any real transport -- socket,
// pipe, shared memory. The bytes are complete wire-format Ethernet frames.
//
// For a truly independent per-side object, use EndpointNode directly.
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <string>
#include <vector>

using PacketBuf = std::vector<uint8_t>;

class NetworkEndpoint {
public:
    // stk  -- protocol stack, e.g. "eth:ip4:tcp"
    // user -- user type (default "user")
    explicit NetworkEndpoint(
        const char* stk  = "eth:ip4:tcp",
        const char* user = "user");

    ~NetworkEndpoint();

    // Generate packets in the a->b direction.
    std::vector<PacketBuf> AtoB(const std::string& opts = "");

    // Generate packets in the b->a direction.
    std::vector<PacketBuf> BtoA(const std::string& opts = "");

    // Parse an incoming packet and update the b-side TCP state.
    // Call this with each packet returned by AtoB() before calling BtoA().
    bool DeliverToB(const uint8_t* pkt, uint32_t len);
    bool DeliverToA(const uint8_t* pkt, uint32_t len);

    bool DeliverToB(const PacketBuf& p)
        { return DeliverToB(p.data(), (uint32_t)p.size()); }
    bool DeliverToA(const PacketBuf& p)
        { return DeliverToA(p.data(), (uint32_t)p.size()); }

    // Apply configuration to both sides (same syntax as a c() statement).
    // e.g. ep.Configure("ip4:a=\"1.2.3.4\",ip4:b=\"5.6.7.8\",tcp:b=80");
    bool Configure(const std::string& opts);

private:
    class NetworkEndpointImpl* my;
};
