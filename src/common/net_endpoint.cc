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
// Architecture
// ============
//
//  AbcIp builds sa and sb with TcpProtocol objects linked via SetPeer().
//  We use AbcIp::GetPile(a2b) -> Pile* -> GetProtocol(lyr) -> Protocol*
//  to obtain the raw TcpProtocol pointers.
//
//  We then sever the peer links (SetPeer(nullptr)) on both sides so that
//  TcpProtocol::GetHeader() no longer calls peer->Recv() in-process.
//
//  TcpReceiver objects are created to stand in place of the direct call:
//    rx_for_b: linked to tcp_a's ORIGINAL peer (tcp_b). When a sends,
//              we parse the wire packet and call tcp_b->Recv().  Wait --
//              that's backwards.  Let's think carefully:
//
//    When a sends a packet:
//      - tcp_a (sa-side) builds the header.
//      - Normally tcp_a->peer == tcp_b, so tcp_b->Recv() is called.
//      - tcp_b's Recv() updates tcp_b's ack/remoteIsn so that when b
//        later generates a packet it knows the right sequence numbers.
//    => rx_for_b receives the a->b packet and drives tcp_b->Recv().
//       (The receiver is "at b's NIC"; it delivers to the b-side state.)
//
//    When b sends a packet:
//      - tcp_b (sb-side) builds the header.
//      - Normally tcp_b->peer == tcp_a, so tcp_a->Recv() is called.
//    => rx_for_a receives the b->a packet and drives tcp_a->Recv().
//
//  CapturingWriter
//  ---------------
//  Intercepts AbcIp's writer calls and accumulates complete wire-format
//  packet bytes.  AbcIp owns the writer (deletes it in ~AbcIp()), so we
//  pass a raw pointer and never delete it here.
//
//  Command parsing
//  ---------------
//  NetworkEndpointImpl::Generate() builds a minimal .abc script
//  ("a ( <opts> )" or "b ( <opts> )"), parses it with CommandParser,
//  then applies the options to the Cake directly before calling
//  AbcIp::AtoB() / BtoA().  This mirrors what AbcIo::Load() does.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "net_endpoint.h"

#include <sstream>

#include "abc_ip.h"
#include "cake.h"
#include "cmd_parser.h"
#include "command.h"
#include "packet.h"
#include "pile.h"
#include "protocol.h"
#include "stream_reader.h"
#include "tcp.h"
#include "tcp_receiver.h"
#include "writer.h"

using namespace std;

//=========================================================================
// CapturingWriter
//=========================================================================

class CapturingWriter : public Writer {
public:
    vector<PacketBuf> captured;
    unsigned written = 0;

    void operator<<(const Packet& p) override {
        if (p.Length())
        {
            captured.emplace_back(p.Data(), p.Data() + p.Length());
            ++written;
        }
    }

    bool Ok() override { return true; }

    unsigned GetWrittenAmount() override { return written; }

    vector<PacketBuf> Drain() {
        vector<PacketBuf> out;
        out.swap(captured);
        return out;
    }
};

//=========================================================================
// Helpers
//=========================================================================

// Parse an .abc-style command string into a Command object.
// cmd_name is "a", "b", or "c"; opts is the body (e.g. "syn,ack").
static bool ParseCommand(
    const string& cmd_name,
    const string& opts,
    Command& out)
{
    string script = cmd_name + " ( " + opts + " )";
    istringstream ss(script);
    ss >> noskipws;
    StreamReader* sr = new StreamReader(&ss);
    CommandParser cp(sr,
        "a,b,c,d,atob,btoa,config,define,let,r,repeat", false);
    if (!cp.Load(out))
        return false;
    return cp.Good();
}

// Apply the options from a parsed Command to the given Cake.
// Resolves protocol names to layer numbers via the supplied AbcIp.
static void ApplyOptions(Command& cmd, AbcIp& abc, Cake& cake, bool a2b)
{
    cake.Reset();
    int i = 0;
    Option* opt = cmd[i++];
    while (opt)
    {
        unsigned lyr = opt->index;
        if (!lyr && !opt->proto.empty())
            lyr = abc.GetLayer(opt->proto, a2b);
        if (!lyr)
            lyr = cake.GetTopLayer();
        cake.SetLayer(lyr);
        cake.Set(opt->key, opt->value);
        opt = cmd[i++];
    }
}

//=========================================================================
// NetworkEndpointImpl
//=========================================================================

class NetworkEndpointImpl {
public:
    NetworkEndpointImpl(const char* stk, const char* user);
    ~NetworkEndpointImpl();

    vector<PacketBuf> Generate(bool a2b, const string& opts);
    bool Deliver(bool to_b, const uint8_t* pkt, uint32_t len);
    bool Configure(const string& opts);

private:
    AbcIp*           abc      = nullptr;
    CapturingWriter* writer   = nullptr;   // owned by abc after hand-off

    // Non-owning pointers into the Pile -- valid for the lifetime of abc.
    TcpProtocol* tcp_a = nullptr;  // sa-side TCP
    TcpProtocol* tcp_b = nullptr;  // sb-side TCP

    // Wire receivers -- owned here.
    TcpReceiver* rx_for_b = nullptr;  // a sends -> drives tcp_b->Recv()
    TcpReceiver* rx_for_a = nullptr;  // b sends -> drives tcp_a->Recv()
};

NetworkEndpointImpl::NetworkEndpointImpl(const char* stk, const char* user)
{
    // CapturingWriter: we allocate it here, then hand ownership to AbcIp.
    // Keep a non-owning pointer for use during the session.
    writer = new CapturingWriter;
    abc    = new AbcIp(stk, user, writer);

    // Locate the TCP layer in each direction.
    unsigned lyr_a = abc->GetLayer("tcp", true);   // index in sa Pile
    unsigned lyr_b = abc->GetLayer("tcp", false);  // index in sb Pile

    if (lyr_a && lyr_b)
    {
        // Retrieve the Protocol* objects.  GetPile() returns the Pile*;
        // Pile::GetProtocol() returns the Protocol* at that 1-based index.
        tcp_a = static_cast<TcpProtocol*>(abc->GetPile(true)->GetProtocol(lyr_a));
        tcp_b = static_cast<TcpProtocol*>(abc->GetPile(false)->GetProtocol(lyr_b));

        // Sever the in-process peer links.
        // After this, TcpProtocol::GetHeader() will not call peer->Recv()
        // because GetPeer() returns nullptr.
        tcp_a->SetPeer(nullptr);
        tcp_b->SetPeer(nullptr);

        // Create wire receivers.
        // rx_for_b: parses packets sent by a, drives tcp_b's state.
        // rx_for_a: parses packets sent by b, drives tcp_a's state.
        rx_for_b = new TcpReceiver(tcp_b);
        rx_for_a = new TcpReceiver(tcp_a);
    }
}

NetworkEndpointImpl::~NetworkEndpointImpl()
{
    delete rx_for_b;
    delete rx_for_a;
    delete abc;
    delete writer;  // AbcIp does NOT own writer; we do
}

vector<PacketBuf> NetworkEndpointImpl::Generate(bool a2b, const string& opts)
{
    writer->captured.clear();

    Command cmd;
    if (!opts.empty() && !ParseCommand(a2b ? "a" : "b", opts, cmd))
        return {};

    // Apply options to both cakes.  Config attributes (addresses, ports)
    // must be symmetric; per-packet attributes are top-layer only.
    Cake& cake_send = abc->GetCake(a2b);
    Cake& cake_recv = abc->GetCake(!a2b);

    if (!opts.empty())
    {
        ApplyOptions(cmd, *abc, cake_send, a2b);
        ApplyOptions(cmd, *abc, cake_recv, !a2b);
    }
    else
    {
        cake_send.Reset();
        cake_recv.Reset();
    }

    cmd.Clear();  // free Option* objects allocated by CommandParser

    if (a2b)
        abc->AtoB();
    else
        abc->BtoA();

    return writer->Drain();
}

bool NetworkEndpointImpl::Deliver(bool to_b, const uint8_t* pkt, uint32_t len)
{
    TcpReceiver* rx = to_b ? rx_for_b : rx_for_a;
    if (!rx)
        return false;
    return rx->Receive(pkt, len);
}

bool NetworkEndpointImpl::Configure(const string& opts)
{
    Command cmd;
    if (!ParseCommand("c", opts, cmd))
        return false;

    Cake& ca = abc->GetCake(true);
    Cake& cb = abc->GetCake(false);

    ApplyOptions(cmd, *abc, ca, true);
    ApplyOptions(cmd, *abc, cb, false);

    abc->Configure();
    cmd.Clear();
    return true;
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
