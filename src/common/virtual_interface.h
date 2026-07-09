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
// VirtualInterface: a persistent L2 port identity that routes packets
// to and from a transient EndpointNode
//
// Ownership model
// ---------------
// VirtualInterface has the LONGER lifetime.  It models a physical or
// virtual NIC port on a switch -- something that persists across many
// connections.  An EndpointNode is a transient session object (one TCP
// flow) that gets attached to the interface for the duration of that
// session, then detached and replaced.
//
// Layer split
// -----------
// VirtualInterface owns L2: Ethernet (MAC src/dst) and 802.1Q VLAN.
// EndpointNode owns L3+: IP, TCP, application payload.
//
// EndpointNode must be constructed with a stack starting at ip4 or ip6
// (not eth).  For example: "ip4:tcp", "ip6:tcp".
//
// Physical layer (MbufPolicy)
// ---------------------------
// VirtualInterface does NOT own a physical interface device.  Physical
// I/O is delegated to an MbufPolicy instance provided by the caller.
//
// A single MbufPolicy may be shared by many VirtualInterfaces -- they
// all ride the same physical medium.  VirtualInterface stamps its own
// eth+vlan headers onto every frame it transmits, and strips them from
// every frame it receives, regardless of which MbufPolicy sits below.
//
// Two transmit/receive modes are available:
//
//   Without MbufPolicy (direct mode):
//     Transmit(opts) returns frames as PacketBuf vectors.  The caller
//     routes them to the wire however it sees fit.  Receive(frame) accepts
//     raw frames from the caller.  This is the original API and is always
//     available regardless of whether a policy is bound.
//
//   With MbufPolicy (policy mode):
//     BindPolicy(policy) connects a policy below the VI.
//     Transmit(opts)      -- generates frames and calls policy.Transmit()
//                            for each one; returns nothing.
//     ReceivePending()    -- calls policy.Receive() until empty, strips
//                            L2 from each frame, and delivers L3 to the
//                            attached node.  Returns count of frames
//                            delivered.
//     The direct Transmit/Receive API continues to work regardless.
//
// Demultiplexing of received frames to the correct VI on ingress is the
// caller's responsibility.  MbufPolicy delivers raw frames from the
// medium; the caller examines VLAN tags (or other L2 fields) to decide
// which VI should process each frame and calls Receive() on that VI.
//
// Topology
// --------
//
//   EndpointNode (ip4:tcp, "a")          EndpointNode (ip4:tcp, "b")
//        |                                      |
//   VirtualInterface (vi_client)          VirtualInterface (vi_server)
//   MAC, RouterMAC, VLAN, IP              MAC, RouterMAC, VLAN, IP
//        |                                      |
//        +──────────── MbufPolicy ─────────────+
//                   (shared, one per physical NIC)
//                          |
//                    physical medium
//
// ARP
// ---
// VirtualInterface is responsible for all L2 address resolution because
// it owns the MAC and IP identity of the port.
//
// GratuitousArp():
//   Builds a GARP frame.  In direct mode it is returned to the caller.
//   If a policy is bound, it is also transmitted immediately.
//
// HandleArp(frame):
//   Inspects an inbound frame.  If it is an ARP request for our IP,
//   builds and returns an ARP reply.  If a policy is bound, the reply
//   is also transmitted immediately.
//
// Usage -- direct mode (no policy)
// ---------------------------------
//   VirtualInterface vi;
//   vi.SetSrcMac("aa:bb:cc:11:11:11");
//   vi.SetRouterMac("00:de:ad:be:ef:00");
//   vi.SetVlan(10);
//   vi.SetIP("10.0.10.1");
//   vi.Attach(node);
//
//   auto syn = vi.Transmit("syn");       // returns frames
//   vi_server.Receive(syn[0]);           // caller routes manually
//
// Usage -- policy mode
// --------------------
//   CaptureMbufPolicy policy;
//   vi_client.BindPolicy(policy);
//   vi_server.BindPolicy(policy);
//
//   vi_client.Transmit("syn");           // frames go to policy.tx_frames
//   auto tx = policy.Drain();
//   for (auto& f : tx) {
//       auto reply = vi_server.HandleArp(f);  // demux by VLAN / frame type
//       if (!reply.empty()) policy.Enqueue(reply);
//       else policy.Enqueue(f);
//   }
//   vi_server.ReceivePending();          // deliver queued frames to server node
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "mbuf_policy.h"

using PacketBuf = std::vector<uint8_t>;

class EndpointNode;

class VirtualInterface {
public:
    VirtualInterface();
    ~VirtualInterface();

    VirtualInterface(const VirtualInterface&) = delete;
    VirtualInterface& operator=(const VirtualInterface&) = delete;

    // ------------------------------------------------------------------
    // Node lifecycle
    // ------------------------------------------------------------------
    void Attach(std::shared_ptr<EndpointNode> node);
    void Detach();
    std::shared_ptr<EndpointNode> Node() const;

    // ------------------------------------------------------------------
    // Physical layer binding
    //
    // BindPolicy(policy):
    //   Connect an MbufPolicy below this VI.  The policy is NOT owned by
    //   the VI -- it must outlive the VI, and may be shared with other VIs.
    //   Pass nullptr to unbind.
    //
    // Policy():
    //   Return the currently bound policy, or nullptr if unbound.
    // ------------------------------------------------------------------
    void        BindPolicy(MbufPolicy* policy);
    MbufPolicy* Policy() const;

    // ------------------------------------------------------------------
    // L2 identity (persistent -- survives node attach/detach)
    //
    // SetSrcMac:    This interface's own Ethernet MAC address.
    //               Used as eth.src on all outgoing frames.
    //
    // SetRouterMac: The next-hop MAC (router or L3 switch uplink).
    //               Used as eth.dst on all outgoing frames.
    //
    // SetVlan:      802.1Q VLAN ID (1..4094) and optional PCP (0..7).
    //               vid=0 means untagged (no VLAN tag prepended).
    //
    // SetIP:        IPv4 address of this interface.
    //               Used for ARP (gratuitous and replies).
    // ------------------------------------------------------------------
    void SetSrcMac(const std::string& mac);
    void SetRouterMac(const std::string& mac);
    void SetVlan(uint16_t vid, uint8_t pcp = 0);
    void SetIP(const std::string& ipv4);

    // ------------------------------------------------------------------
    // Egress -- direct mode
    //
    // Generates frames from the attached node (if any), stamps L2 headers,
    // and returns them.
    //
    // If a policy is bound, each frame is also forwarded to
    // policy->Transmit() after being returned.  The caller still receives
    // the frames either way.
    // ------------------------------------------------------------------
    std::vector<PacketBuf> Transmit(const std::string& opts = "");

    // ------------------------------------------------------------------
    // Ingress -- direct mode
    //
    // Strips L2 from the frame and delivers the IP payload to the
    // attached node's ReceiveIP().
    //
    // Returns true if a TCP segment was parsed successfully.
    // ------------------------------------------------------------------
    bool Receive(const uint8_t* pkt, uint32_t len);
    bool Receive(const PacketBuf& pkt)
        { return Receive(pkt.data(), (uint32_t)pkt.size()); }

    // ------------------------------------------------------------------
    // Ingress -- policy mode
    //
    // Drains all available frames from the bound policy, strips L2 from
    // each, and delivers the IP payload to the attached node.
    //
    // Returns the number of frames successfully delivered to the node.
    // Returns 0 if no policy is bound, no frames are available, or no
    // node is attached.
    // ------------------------------------------------------------------
    unsigned ReceivePending();

    // ------------------------------------------------------------------
    // ARP
    //
    // GratuitousArp():
    //   Build a GARP frame.  If a policy is bound, transmit it immediately
    //   in addition to returning it.  Returns empty if SetSrcMac() or
    //   SetIP() has not been called.
    //
    // HandleArp(frame):
    //   Inspect an inbound frame.  If it is an ARP request targeting our
    //   IP, build and return an ARP reply.  If a policy is bound, transmit
    //   the reply immediately in addition to returning it.
    //   Returns empty PacketBuf if not a matching ARP request.
    // ------------------------------------------------------------------
    PacketBuf GratuitousArp();
    PacketBuf HandleArp(const uint8_t* pkt, uint32_t len);
    PacketBuf HandleArp(const PacketBuf& pkt)
        { return HandleArp(pkt.data(), (uint32_t)pkt.size()); }

    // ------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------
    const std::string& SrcMac()    const;
    const std::string& RouterMac() const;
    uint16_t           Vlan()      const;
    uint8_t            Pcp()       const;
    const std::string& IP()        const;

private:
    class VirtualInterfaceImpl* my;
};
