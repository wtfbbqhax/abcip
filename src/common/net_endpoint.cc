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
// NetworkEndpoint implementation
//
// Architecture (revised)
// ======================
//
// The original implementation held an AbcIp instance plus a raw
// CapturingWriter pointer shared between NetworkEndpointImpl and AbcIp.
// AbcIp does not document or guarantee writer ownership, which caused a
// platform-specific crash on macOS where the allocator detected a free()
// of a pointer it did not recognise.
//
// This revision replaces AbcIp with two EndpointNode instances -- one per
// direction. EndpointNode already manages its own CapturingWriter with
// clear ownership, and already integrates TcpReceiver for wire-separated
// TCP state tracking. NetworkEndpoint becomes a thin coordination layer:
//
//   NetworkEndpoint
//   ├── EndpointNode node_a  (role="a", owns sa Pile + writer_a)
//   └── EndpointNode node_b  (role="b", owns sb Pile + writer_b)
//
// AtoB()     -> node_a.Send(opts)         returns wire bytes
// DeliverToB -> node_b.Receive(bytes)     drives node_b TCP state
// BtoA()     -> node_b.Send(opts)         returns wire bytes
// DeliverToA -> node_a.Receive(bytes)     drives node_a TCP state
//
// Configure() is forwarded to both nodes with the same option string;
// each node maps "a"/"b" keys to src/dst according to its own role.
//
// No raw shared pointers. No cross-object writer ownership. No AbcIp.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "net_endpoint.h"
#include "endpoint_node.h"

using namespace std;

//=========================================================================
// NetworkEndpointImpl
//=========================================================================

class NetworkEndpointImpl {
public:
    NetworkEndpointImpl(const char* stk, const char* user_type);
    ~NetworkEndpointImpl() = default;

    vector<PacketBuf> Generate(bool a2b, const string& opts);
    bool Deliver(bool to_b, const uint8_t* pkt, uint32_t len);
    bool Configure(const string& opts);

private:
    EndpointNode node_a;
    EndpointNode node_b;
};

NetworkEndpointImpl::NetworkEndpointImpl(const char* stk, const char* user_type)
    : node_a(stk, "a", user_type)
    , node_b(stk, "b", user_type)
{ }

vector<PacketBuf> NetworkEndpointImpl::Generate(bool a2b, const string& opts)
{
    return a2b ? node_a.Send(opts) : node_b.Send(opts);
}

bool NetworkEndpointImpl::Deliver(bool to_b, const uint8_t* pkt, uint32_t len)
{
    return to_b ? node_b.Receive(pkt, len) : node_a.Receive(pkt, len);
}

bool NetworkEndpointImpl::Configure(const string& opts)
{
    // Both nodes share the same "a" and "b" address/port values;
    // each maps them to src/dst according to its own role.
    bool ok_a = node_a.Configure(opts);
    bool ok_b = node_b.Configure(opts);
    return ok_a && ok_b;
}

//=========================================================================
// NetworkEndpoint public API
//=========================================================================

NetworkEndpoint::NetworkEndpoint(const char* stk, const char* user)
{
    my = new NetworkEndpointImpl(stk, user);
}

NetworkEndpoint::~NetworkEndpoint()
{
    delete my;
}

vector<PacketBuf> NetworkEndpoint::AtoB(const string& opts)
{
    return my->Generate(true, opts);
}

vector<PacketBuf> NetworkEndpoint::BtoA(const string& opts)
{
    return my->Generate(false, opts);
}

bool NetworkEndpoint::DeliverToB(const uint8_t* pkt, uint32_t len)
{
    return my->Deliver(true, pkt, len);
}

bool NetworkEndpoint::DeliverToA(const uint8_t* pkt, uint32_t len)
{
    return my->Deliver(false, pkt, len);
}

bool NetworkEndpoint::Configure(const string& opts)
{
    return my->Configure(opts);
}
