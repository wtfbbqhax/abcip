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
// ClientPool: a sequencing iterator over unique unidirectional flow keys
// and a factory for the EndpointNodes that represent those flows
//
// A flow key (FlowKey) uniquely identifies a unidirectional L4 flow:
//
//   (src_ip, dst_ip, protocol, src_port, dst_port)
//
// ClientPool iterates over a Cartesian product of source IPs × source
// ports, holding destination IP, destination port, and protocol fixed.
// This models a pool of clients (possibly spread across multiple source
// IPs, e.g. a /24 subnet) connecting to a single server endpoint.
//
// Iteration order
// ---------------
// Source port is the fast axis, source IP is the slow axis:
//
//   (ip[0], port[0]), (ip[0], port[1]), ..., (ip[0], port[N-1]),
//   (ip[1], port[0]), (ip[1], port[1]), ..., (ip[1], port[N-1]),
//   ...
//   (ip[M-1], port[0]), ..., (ip[M-1], port[N-1])
//
// This matches real ephemeral-port behavior: a single source IP exhausts
// its port range before the OS would assign a new source IP.
//
// The pool has two modes:
//   Bounded  (default): Next() returns false when all (ip × port)
//            combinations have been emitted.  Exhausted() returns true.
//   Wrapping:           Next() wraps src_port, then src_ip, and always
//            returns true.  Use for traffic generators that need to replay
//            flows indefinitely without stopping.
//
// Source IP range
// ---------------
// Specified as a base IPv4 address and a count.  The pool increments the
// host part of the address for each successive IP.  No CIDR-awareness:
// the caller is responsible for choosing a base and count that stay within
// a valid subnet and avoid network/broadcast addresses.
//
//   base = "10.0.0.1", count = 3  →  10.0.0.1, 10.0.0.2, 10.0.0.3
//   base = "10.0.255.253", count = 4  →  .253, .254, .255, 10.0.1.0
//     (wraps naively -- no subnet boundary enforcement)
//
// Source port range
// -----------------
// Specified as a base port and a count.  Ports are assigned sequentially.
//
//   base = 1024, count = 64512  →  1024 .. 65535  (full ephemeral range)
//   base = 50000, count = 100   →  50000 .. 50099
//
// FlowKey
// -------
// A plain-data struct holding the five tuple.  Copyable and comparable.
// Protocol is stored as a uint8_t using IPPROTO_* constants (IPPROTO_TCP,
// IPPROTO_UDP).  The helper FlowKey::ToString() produces a human-readable
// representation for logging.
//
// Node factory
// ------------
// CreateNode() uses the current FlowKey to construct and Configure() a
// fresh EndpointNode for the "a" (client/initiator) role.  The returned
// shared_ptr is ready to be passed to VirtualInterface::Attach().
//
// Usage
// -----
//   // Pool of 3 source IPs × 100 source ports → 300 unique flows
//   ClientPool pool;
//   pool.SetSrcIP("10.0.0.1", 3);
//   pool.SetSrcPort(50000, 100);
//   pool.SetDstIP("10.0.20.1");
//   pool.SetDstPort(80);
//   pool.SetProtocol("tcp");
//
//   VirtualInterface vi;
//   // ... configure vi L2 identity ...
//
//   while (pool.Next()) {
//       auto node = pool.CreateNode();
//       vi.Attach(node);
//
//       auto syn = vi.Transmit("syn");
//       // ... route to server VI ...
//
//       vi.Detach();
//   }
//
// Thread safety
// -------------
// ClientPool is not thread-safe.  Use one pool per thread, or protect
// access with a mutex.
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <memory>
#include <string>

class EndpointNode;

//-------------------------------------------------------------------------
// FlowKey: the five-tuple identifying a unidirectional flow
//-------------------------------------------------------------------------
struct FlowKey {
    uint32_t src_ip   = 0;    // host byte order
    uint32_t dst_ip   = 0;
    uint8_t  proto    = 6;    // IPPROTO_TCP = 6, IPPROTO_UDP = 17
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    // Human-readable representation: "10.0.0.1:1024 -> 10.0.20.1:80 tcp"
    std::string ToString() const;

    // Equality: all five fields must match.
    bool operator==(const FlowKey& o) const;
    bool operator!=(const FlowKey& o) const { return !(*this == o); }

    // Total ordering for use in std::map / std::set.
    bool operator<(const FlowKey& o) const;
};

//-------------------------------------------------------------------------
// ClientPool
//-------------------------------------------------------------------------
class ClientPool {
public:
    ClientPool();
    ~ClientPool();

    ClientPool(const ClientPool&) = delete;
    ClientPool& operator=(const ClientPool&) = delete;

    // ------------------------------------------------------------------
    // Range configuration
    //
    // SetSrcIP(base, count):
    //   Source IP range.  base is dotted-decimal; count >= 1.
    //   IPs are base, base+1, base+2, ..., base+(count-1).
    //
    // SetSrcPort(base, count):
    //   Source port range.  base >= 1; base+count-1 <= 65535.
    //
    // SetDstIP(ip):
    //   Fixed destination IP (dotted-decimal).
    //
    // SetDstPort(port):
    //   Fixed destination port.
    //
    // SetProtocol(proto):
    //   "tcp" (IPPROTO_TCP, default) or "udp" (IPPROTO_UDP).
    //
    // All Set* calls must be made before the first Next().
    // ------------------------------------------------------------------
    void SetSrcIP  (const std::string& base, uint32_t count = 1);
    void SetSrcPort(uint16_t base, uint32_t count = 1);
    void SetDstIP  (const std::string& ip);
    void SetDstPort(uint16_t port);
    void SetProtocol(const std::string& proto);

    // ApplyDstPort(port):
    //   Set the destination port from an already-compiled program and, if a
    //   flow key has already been produced (Next() was called), patch the
    //   current key too.  This lets a FlowExecutor drive the pool's dst port
    //   from the script's c() command so callers never hardcode it.  A zero
    //   port is ignored (leaves any existing dst port untouched).
    void ApplyDstPort(uint16_t port);

    // ------------------------------------------------------------------
    // Wrap mode (default: off)
    //
    // When wrap=false (bounded): Next() returns false after the last
    //   (ip × port) combination; Exhausted() returns true.
    // When wrap=true:  Next() wraps port then IP and always returns true.
    // ------------------------------------------------------------------
    void SetWrap(bool wrap);

    // ------------------------------------------------------------------
    // Iteration
    //
    // Reset(): return to the very first combination.  Call this to replay
    //   the sequence from the beginning.  Clears Exhausted().
    //
    // Next(): advance to the next combination.
    //   First call: positions on combination (ip[0], port[0]) and returns
    //   true (unless the pool has zero capacity).
    //   Subsequent calls: advance port, then ip on wrap-around.
    //   Returns false (and sets Exhausted()) in bounded mode when all
    //   combinations have been emitted.
    //   In wrap mode always returns true.
    //
    // Current(): the FlowKey for the current position.  Undefined before
    //   the first successful Next() call.
    //
    // Exhausted(): true after Next() returns false in bounded mode.
    //
    // Total(): total number of unique combinations (ip_count × port_count).
    //
    // Index(): zero-based ordinal of the current combination, in range
    //   [0, Total()-1].  Useful for progress reporting.
    // ------------------------------------------------------------------
    void          Reset();
    bool          Next();
    const FlowKey& Current() const;
    bool          Exhausted() const;
    uint64_t      Total()    const;
    uint64_t      Index()    const;

    // ------------------------------------------------------------------
    // Node factory
    //
    // CreateNode(stk):
    //   Construct a new EndpointNode with the given stack (default
    //   "ip4:tcp") and role "a", configured for the current FlowKey.
    //   Returns a shared_ptr ready for VirtualInterface::Attach().
    //   Returns nullptr if the pool is not positioned (before first Next()
    //   or after Exhausted() in bounded mode).
    // ------------------------------------------------------------------
    std::shared_ptr<EndpointNode> CreateNode(
        const char* stk = "ip4:tcp") const;

    // CreateNodeAs(role, stk):
    //   Like CreateNode(), but builds the node for the given role ("a" or
    //   "b") rather than always "a".  Used when the connect side of a flow
    //   is the "b" role (server-initiated flows).
    //
    //   For role "a": ip4:a=src_ip, ip4:b=dst_ip, tcp:a=src_port, tcp:b=dst_port
    //   For role "b": the same flow key, but the node's own role is "b"
    //     (Configure() maps a->dst, b->src for a "b" node, so the effective
    //      source is still the flow key's src side).
    std::shared_ptr<EndpointNode> CreateNodeAs(
        const char* role,
        const char* stk = "ip4:tcp") const;

private:
    class ClientPoolImpl* my;
};
