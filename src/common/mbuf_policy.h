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
// MbufPolicy: the physical-layer I/O contract
//
// Design intent
// =============
// MbufPolicy is the seam between the logical network simulation layer
// (VirtualInterface, EndpointNode) and the real or simulated physical
// medium.  It answers one question: "how does a fully-framed Ethernet
// packet get onto, and come off of, the wire?"
//
// The name deliberately references the mbuf (memory buffer) idiom from
// BSD/DPDK networking: a policy object that controls how packet memory
// moves through the transmit and receive paths.  Future implementations
// may replace the simple PacketBuf (std::vector<uint8_t>) with zero-copy
// or ring-buffer backed descriptors without changing the virtual interface
// above this layer.
//
// Relationship to VirtualInterface
// ---------------------------------
// VirtualInterface does NOT own an MbufPolicy.  The policy lives below
// the VI layer and is injected at the point where frames need to cross
// the physical boundary.  A single MbufPolicy instance may serve any
// number of VirtualInterfaces simultaneously -- they share the physical
// medium.
//
//   VirtualInterface A ──┐
//   VirtualInterface B ──┤──► MbufPolicy ──► physical medium
//   VirtualInterface C ──┘
//
// Each VI stamps its own eth+vlan headers before handing frames down to
// the policy.  The policy does not interpret or modify frame contents; it
// is a pure transport.
//
// VirtualInterface is responsible for:
//   - Attaching/detaching EndpointNodes (session lifetime)
//   - Stamping Ethernet src/dst MAC addresses
//   - Inserting and populating 802.1Q VLAN tags
//   - ARP announcement and response generation
//   - Stripping L2 headers on inbound frames before passing L3 to the node
//
// MbufPolicy is responsible for:
//   - Moving complete wire-format frames to/from the medium
//   - Nothing else
//
// Initial implementation
// ----------------------
// The first concrete implementation (DefaultMbufPolicy, or any subclass
// provided at construction time) represents a SINGLE physical interface.
// All VirtualInterfaces share this one transmit queue and one receive
// source.  Frame demultiplexing to the correct VI on ingress is the
// caller's responsibility.
//
// Future direction
// ----------------
// When multiple physical interfaces must be supported at production scale,
// the expectation is:
//
//   1. A new MbufPolicy subclass is written for each underlying transport
//      (DPDK port, raw socket, AF_XDP socket, loopback queue, etc.).
//
//   2. A dispatch table or policy selector is introduced above MbufPolicy
//      to route frames from a VI to the correct physical interface -- this
//      is the "level of support which supports many interfaces without
//      performance penalty".  It is expected to be a compile-time construct
//      (template policy, static dispatch, or link-time substitution) rather
//      than runtime virtual dispatch, to avoid per-packet overhead.
//
//   3. The VI layer remains unchanged.  It stamps its headers and calls the
//      same Transmit/Receive interface.  The physical routing is opaque to it.
//
// The virtual function call in this initial interface WILL be replaced in
// a future performance-critical implementation.  The vtable overhead is
// acceptable for the current simulation use case and serves as the correct
// abstraction boundary during development.
//
// Packet representation
// ---------------------
// Frames are represented as PacketBuf (std::vector<uint8_t>) in the
// initial implementation.  This is the same type used throughout the VI
// and EndpointNode layers.  A future implementation may introduce a more
// efficient mbuf descriptor without changing the MbufPolicy interface -- 
// the interface accepts a span (pointer + length) as the primitive, which
// is compatible with both owned vectors and externally-managed buffers.
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <vector>

using PacketBuf = std::vector<uint8_t>;

class MbufPolicy {
public:
    virtual ~MbufPolicy() = default;

    // ------------------------------------------------------------------
    // Transmit
    //
    // Send a complete wire-format Ethernet frame (including all L2 headers
    // stamped by VirtualInterface) to the physical medium.
    //
    // The frame bytes are owned by the caller and may be freed immediately
    // after this call returns.  Implementations that require the buffer to
    // outlive the call must copy.
    //
    // Returns true if the frame was accepted for transmission.
    // Returns false on a transient error (full queue, link down).
    // ------------------------------------------------------------------
    virtual bool Transmit(const uint8_t* frame, uint32_t len) = 0;

    bool Transmit(const PacketBuf& frame)
        { return Transmit(frame.data(), (uint32_t)frame.size()); }

    // ------------------------------------------------------------------
    // Receive
    //
    // Dequeue one received frame from the physical medium into buf.
    // buf is resized to the received frame length.
    //
    // Returns true if a frame was received.
    // Returns false if no frame is currently available (non-blocking) or
    // on error.
    //
    // The initial implementation is non-blocking: it returns immediately
    // if no frame is ready.  Polling loops are the caller's responsibility.
    // ------------------------------------------------------------------
    virtual bool Receive(PacketBuf& buf) = 0;
};

//-------------------------------------------------------------------------
// CaptureMbufPolicy: captures transmitted frames into an in-memory queue
// for test and simulation use.  Received frames are fed by the caller
// via Enqueue().
//
// This is the default implementation for the current simulation context.
// It has no dependency on any real physical interface.
//
// Usage:
//   CaptureMbufPolicy policy;
//
//   // Transmit side: frames go into policy.tx_frames
//   vi.Transmit("syn");    // -> VI calls policy.Transmit(frame)
//   for (auto& f : policy.Drain()) { ... }
//
//   // Receive side: push frames in, VI.Receive() pulls them out
//   policy.Enqueue(arriving_frame);
//   vi.Receive(policy);    // -> VI calls policy.Receive(buf)
//-------------------------------------------------------------------------
class CaptureMbufPolicy : public MbufPolicy {
public:
    // Transmitted frames accumulate here until Drain() is called.
    std::vector<PacketBuf> tx_frames;

    bool Transmit(const uint8_t* frame, uint32_t len) override
    {
        tx_frames.emplace_back(frame, frame + len);
        return true;
    }

    // Drain and return all accumulated transmitted frames.
    std::vector<PacketBuf> Drain()
    {
        std::vector<PacketBuf> out;
        out.swap(tx_frames);
        return out;
    }

    // Push a frame into the receive queue.
    void Enqueue(const PacketBuf& frame)
        { rx_queue.push_back(frame); }
    void Enqueue(const uint8_t* p, uint32_t len)
        { rx_queue.emplace_back(p, p+len); }

    // Pop one frame from the receive queue into buf.
    bool Receive(PacketBuf& buf) override
    {
        if (rx_queue.empty()) return false;
        buf = std::move(rx_queue.front());
        rx_queue.erase(rx_queue.begin());
        return true;
    }

    bool RxEmpty() const { return rx_queue.empty(); }

private:
    std::vector<PacketBuf> rx_queue;
};
