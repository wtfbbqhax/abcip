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
// EndpointNode: a single, independent network endpoint
//
// Motivation
// ----------
// AbcIp and NetworkEndpoint both encapsulate BOTH sides of a connection
// (sa + sb). This is convenient for loopback testing but wrong when the
// two sides should be truly separate processes, hosts, or objects.
//
// EndpointNode represents exactly ONE side of a TCP session.  Two nodes
// are connected by routing raw packet bytes between them -- the caller
// decides how (loopback, socket, queue, another process).
//
//   ┌─────────────────┐    wire bytes    ┌─────────────────┐
//   │  EndpointNode A │ ───────────────> │  EndpointNode B │
//   │  (role = "a")   │ <─────────────── │  (role = "b")   │
//   └─────────────────┘                  └─────────────────┘
//
// Each node owns:
//   - One Pile (protocol stack for its own send direction)
//   - One User (payload source / data stream)
//   - One TcpReceiver (parses incoming wire bytes, updates TCP state)
//   - One CapturingWriter (collects outgoing packet bytes)
//
// The TcpProtocol peer link is severed at construction. The node's TCP
// state is updated ONLY via Receive() -- never by in-process shortcut.
//
// Usage
// -----
//   EndpointNode alice("eth:ip4:tcp", "a");  // "a" = initiator role
//   EndpointNode bob  ("eth:ip4:tcp", "b");  // "b" = responder role
//
//   // Optional: configure addresses/ports (same syntax as abcip c() stmt)
//   alice.Configure("ip4:a=\"1.2.3.4\", ip4:b=\"5.6.7.8\", tcp:b=443");
//   bob.Configure  ("ip4:a=\"1.2.3.4\", ip4:b=\"5.6.7.8\", tcp:b=443");
//
//   // Three-way handshake
//   auto syn = alice.Send("syn");
//   bob.Receive(syn[0]);                     // bob learns alice's ISN
//
//   auto synack = bob.Send("syn,ack");
//   alice.Receive(synack[0]);                // alice learns bob's ISN
//
//   auto ack = alice.Send("ack");
//   bob.Receive(ack[0]);
//
//   // Data
//   auto data = alice.Send("ack,len=512");
//   for (auto& pkt : data) bob.Receive(pkt);
//
// The bytes returned by Send() are complete wire-format Ethernet frames
// (or whatever the root protocol is). Pass them to any transport.
//
// Role
// ----
// The role string ("a" or "b") determines which side of each symmetric
// address/port assignment this node takes, and which DumbUser stream key
// is used (a.data / b.data, a.file / b.file).
//
// It must match what the peer expects: if alice uses role "a", bob must
// use role "b", and the Configure() calls must use the same "a" and "b"
// address/port values on both nodes.
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <string>
#include <vector>

using PacketBuf = std::vector<uint8_t>;

class EndpointNode {
public:
    // stk  -- protocol stack, e.g. "eth:ip4:tcp"
    // role -- "a" (initiator) or "b" (responder); controls src/dst assignment
    // user -- user type (default "user" = DumbUser)
    EndpointNode(
        const char* stk  = "eth:ip4:tcp",
        const char* role = "a",
        const char* user = "user");

    ~EndpointNode();

    // Non-copyable
    EndpointNode(const EndpointNode&) = delete;
    EndpointNode& operator=(const EndpointNode&) = delete;

    // ------------------------------------------------------------------
    // Send
    //
    // Generate one or more outgoing packets from this endpoint.
    // opts is an .abc-style option string, e.g.:
    //   "syn"           -- SYN packet
    //   "syn,ack"       -- SYN-ACK packet
    //   "ack,len=1460"  -- data segment
    //   "fin,ack"       -- FIN
    //   ""              -- empty (no-op options, flushes any pending data)
    //
    // Returns the wire bytes of every packet generated (there may be more
    // than one when TCP segmentation with max=N is in use).
    //
    // IMPORTANT: call Receive() on the peer node with these bytes before
    // the peer calls Send() that depends on knowing your sequence number
    // (e.g. the peer must receive your SYN before it can send a SYN-ACK).
    // ------------------------------------------------------------------
    std::vector<PacketBuf> Send(const std::string& opts = "");

    // ------------------------------------------------------------------
    // Receive
    //
    // Feed a packet that arrived from the peer into this node's receive
    // path. The wire bytes are parsed, and the TCP state machine is
    // updated (seq tracking, ack number, ISN learning).
    //
    // Returns true if a TCP segment was successfully parsed.
    // ------------------------------------------------------------------
    bool Receive(const uint8_t* pkt, uint32_t len);
    bool Receive(const PacketBuf& pkt)
        { return Receive(pkt.data(), (uint32_t)pkt.size()); }

    // Receive a raw IP packet (no Ethernet/VLAN framing).
    bool ReceiveIP(const uint8_t* pkt, uint32_t len);
    bool ReceiveIP(const PacketBuf& pkt)
        { return ReceiveIP(pkt.data(), (uint32_t)pkt.size()); }

    // ------------------------------------------------------------------
    // Configure
    //
    // Apply an .abc-style config string (equivalent to a c() statement).
    // Must be called before the first Send() if you need non-default
    // addresses or ports.
    //
    // The "a" and "b" keys set the source and destination addresses/ports
    // for this node's role. Both nodes in a pair must be configured with
    // the same "a" and "b" values -- the role ("a" or "b") determines
    // which is src and which is dst.
    //
    // Example:
    //   node.Configure("ip4:a=\"192.168.1.1\",ip4:b=\"10.0.0.2\",tcp:b=80");
    // ------------------------------------------------------------------
    bool Configure(const std::string& opts);

    // ------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------

    // The role this node was created with ("a" or "b").
    const char* Role() const;

    // Layer number for the named protocol in this node's stack.
    // Returns 0 if the protocol is not present.
    unsigned GetLayer(const std::string& proto) const;

private:
    class EndpointNodeImpl* my;
};
