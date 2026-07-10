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
// ClientPool implementation
//
// Iteration state
// ---------------
// ip_idx  : index into [0, ip_count)   -- slow axis
// port_idx: index into [0, port_count) -- fast axis
//
// Each call to Next():
//   If not yet started: position at (0, 0), mark started, return true.
//   Else: advance port_idx.
//     If port_idx == port_count:
//       port_idx = 0; advance ip_idx.
//       If ip_idx == ip_count:
//         In bounded mode: mark exhausted, return false.
//         In wrap mode:    ip_idx = 0, return true.
//
// Current FlowKey is recomputed from (ip_idx, port_idx) each time it is
// accessed, so there is no separate "current" struct to keep in sync.
//
// IP arithmetic
// -------------
// IPs are stored as uint32_t in host byte order.  Incrementing is simple
// addition.  Overflow (carry past 255.255.255.255) wraps to 0 -- the
// caller is responsible for staying within a sensible subnet.
//
// EndpointNode configuration string
// ----------------------------------
// For a FlowKey (src_ip=A, dst_ip=B, proto=tcp, src_port=S, dst_port=D):
//
//   "ip4:a=\"A\",ip4:b=\"B\",tcp:a=S,tcp:b=D"
//
// This uses the "a" role for the source side, which Configure() maps
// to src=A and src_port=S for a node with role "a".
//
// For UDP (proto=17), the stack would be "ip4:udp" and the configure
// string uses "udp:a=S,udp:b=D".  This is noted but full UDP support
// depends on the abcip UDP protocol layer -- the pool sets the proto
// field in FlowKey correctly regardless.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "client_pool.h"
#include "endpoint_node.h"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>

using namespace std;

//=========================================================================
// IP address helpers
//=========================================================================

// Parse dotted-decimal into uint32_t host byte order.
// Returns 0 on failure (caller must treat 0.0.0.0 as invalid).
static uint32_t ParseIP(const string& s)
{
    struct in_addr a;
    if (inet_aton(s.c_str(), &a) == 0) return 0;
    return ntohl(a.s_addr);   // host byte order
}

// Format uint32_t host byte order to dotted-decimal.
static string FormatIP(uint32_t ip)
{
    struct in_addr a;
    a.s_addr = htonl(ip);
    return inet_ntoa(a);
}

// Map IPPROTO_* to a short string for FlowKey::ToString().
static const char* ProtoName(uint8_t p)
{
    if (p == IPPROTO_TCP) return "tcp";
    if (p == IPPROTO_UDP) return "udp";
    return "?";
}

//=========================================================================
// FlowKey
//=========================================================================

string FlowKey::ToString() const
{
    char buf[64];
    snprintf(buf, sizeof(buf), "%s:%u -> %s:%u %s",
             FormatIP(src_ip).c_str(), src_port,
             FormatIP(dst_ip).c_str(), dst_port,
             ProtoName(proto));
    return buf;
}

bool FlowKey::operator==(const FlowKey& o) const
{
    return src_ip   == o.src_ip
        && dst_ip   == o.dst_ip
        && proto    == o.proto
        && src_port == o.src_port
        && dst_port == o.dst_port;
}

bool FlowKey::operator<(const FlowKey& o) const
{
    if (src_ip   != o.src_ip)   return src_ip   < o.src_ip;
    if (src_port != o.src_port) return src_port < o.src_port;
    if (dst_ip   != o.dst_ip)   return dst_ip   < o.dst_ip;
    if (dst_port != o.dst_port) return dst_port < o.dst_port;
    return proto < o.proto;
}

//=========================================================================
// ClientPoolImpl
//=========================================================================

class ClientPoolImpl {
public:
    ClientPoolImpl();

    // Configuration
    uint32_t  src_ip_base  = 0;
    uint32_t  src_ip_count = 1;
    uint16_t  src_port_base  = 1024;
    uint32_t  src_port_count = 1;
    uint32_t  dst_ip   = 0;
    uint16_t  dst_port = 80;
    uint8_t   proto    = IPPROTO_TCP;
    bool      wrap     = false;

    // Iteration state
    bool      started   = false;
    bool      exhausted = false;
    uint32_t  ip_idx    = 0;
    uint32_t  port_idx  = 0;

    // Compute the current FlowKey from ip_idx and port_idx.
    FlowKey CurrentKey() const;

    // The cached current key (updated by Next()).
    FlowKey current;
};

ClientPoolImpl::ClientPoolImpl() = default;

FlowKey ClientPoolImpl::CurrentKey() const
{
    FlowKey k;
    k.src_ip   = src_ip_base  + ip_idx;
    k.dst_ip   = dst_ip;
    k.proto    = proto;
    k.src_port = (uint16_t)(src_port_base + port_idx);
    k.dst_port = dst_port;
    return k;
}

//=========================================================================
// ClientPool public API
//=========================================================================

ClientPool::ClientPool()  { my = new ClientPoolImpl; }
ClientPool::~ClientPool() { delete my; }

void ClientPool::SetSrcIP(const string& base, uint32_t count)
{
    my->src_ip_base  = ParseIP(base);
    my->src_ip_count = (count == 0) ? 1 : count;
}

void ClientPool::SetSrcPort(uint16_t base, uint32_t count)
{
    my->src_port_base  = base;
    my->src_port_count = (count == 0) ? 1 : count;
    // Clamp so port never exceeds 65535
    uint32_t max_port = (uint32_t)base + count - 1;
    if (max_port > 65535)
        my->src_port_count = 65535 - base + 1;
}

void ClientPool::SetDstIP(const string& ip)
{
    my->dst_ip = ParseIP(ip);
}

void ClientPool::SetDstPort(uint16_t port)
{
    my->dst_port = port;
}

void ClientPool::ApplyDstPort(uint16_t port)
{
    if (port == 0) return;          // unset => leave existing dst port alone
    my->dst_port = port;
    // If a key has already been produced, patch it so the change takes
    // effect for the flow currently positioned (Next() already called).
    if (my->started)
        my->current.dst_port = port;
}

void ClientPool::SetProtocol(const string& proto)
{
    if (proto == "tcp" || proto == "TCP")
        my->proto = IPPROTO_TCP;
    else if (proto == "udp" || proto == "UDP")
        my->proto = IPPROTO_UDP;
    // else leave as-is
}

void ClientPool::SetWrap(bool wrap)
{
    my->wrap = wrap;
}

void ClientPool::Reset()
{
    my->started   = false;
    my->exhausted = false;
    my->ip_idx    = 0;
    my->port_idx  = 0;
}

bool ClientPool::Next()
{
    if (my->exhausted)
        return false;

    if (!my->started) {
        // First call: position at (0, 0).
        my->ip_idx   = 0;
        my->port_idx = 0;
        my->started  = true;
        my->current  = my->CurrentKey();
        return true;
    }

    // Advance port (fast axis).
    my->port_idx++;

    if (my->port_idx >= my->src_port_count) {
        // Port exhausted for this IP -- advance IP (slow axis).
        my->port_idx = 0;
        my->ip_idx++;

        if (my->ip_idx >= my->src_ip_count) {
            // All IPs exhausted.
            if (my->wrap) {
                my->ip_idx = 0;
                // fall through to update current
            } else {
                my->exhausted = true;
                return false;
            }
        }
    }

    my->current = my->CurrentKey();
    return true;
}

const FlowKey& ClientPool::Current() const
{
    return my->current;
}

bool ClientPool::Exhausted() const
{
    return my->exhausted;
}

uint64_t ClientPool::Total() const
{
    return (uint64_t)my->src_ip_count * my->src_port_count;
}

uint64_t ClientPool::Index() const
{
    return (uint64_t)my->ip_idx * my->src_port_count + my->port_idx;
}

//-------------------------------------------------------------------------
// CreateNode
//
// Build the Configure() option string for the current FlowKey and
// construct a ready-to-use EndpointNode.
//
// String format for TCP:
//   ip4:a="A.B.C.D",ip4:b="W.X.Y.Z",tcp:a=SPORT,tcp:b=DPORT
//
// The "a" and "b" keys map to src and dst for a node with role "a"
// (see endpoint_node.cc Configure()).
//-------------------------------------------------------------------------
shared_ptr<EndpointNode> ClientPool::CreateNode(const char* stk) const
{
    return CreateNodeAs("a", stk);
}

shared_ptr<EndpointNode> ClientPool::CreateNodeAs(
    const char* role, const char* stk) const
{
    if (!my->started || my->exhausted)
        return nullptr;

    const FlowKey& k = my->current;
    const char* l4 = (k.proto == IPPROTO_UDP) ? "udp" : "tcp";

    // The flow key is canonical: src = connecter, dst = listener.
    // This node represents ONE side; its own source address must be placed
    // under whichever a/b letter Configure() maps to "src" for this role:
    //
    //   role "a": Configure maps a->src, b->dst.
    //   role "b": Configure maps a->dst, b->src.
    //
    // CreateNodeAs always builds the CONNECTING node, whose own source is
    // the flow key's src side.  So:
    //
    //   role "a": ip4:a = key.src (my source), ip4:b = key.dst
    //   role "b": ip4:b = key.src (my source), ip4:a = key.dst  (swapped)
    //
    // The same swap applies to the L4 ports.
    string my_ip   = FormatIP(k.src_ip);   // connecter's own IP
    string peer_ip = FormatIP(k.dst_ip);   // listener's IP
    uint16_t my_port   = k.src_port;
    uint16_t peer_port = k.dst_port;

    bool role_b = (role[0] == 'b');
    // Letter that carries "my source" for this role:
    const char* my_letter   = role_b ? "b" : "a";
    const char* peer_letter = role_b ? "a" : "b";

    string cfg =
        string("ip4:") + my_letter   + "=\"" + my_ip   + "\","
              + "ip4:" + peer_letter + "=\"" + peer_ip + "\","
              + l4 + ":" + my_letter   + "=" + to_string(my_port) + ","
              + l4 + ":" + peer_letter + "=" + to_string(peer_port);

    auto node = make_shared<EndpointNode>(stk, role);
    node->Configure(cfg);
    return node;
}
