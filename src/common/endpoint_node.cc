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
// EndpointNode implementation
//
// Architecture
// ============
//
// EndpointNode owns exactly ONE protocol stack (Pile + User) -- the send
// direction. It knows its role ("a" or "b"), which controls:
//
//   - Which address/port is src and which is dst (mirrored for "b")
//   - Which DumbUser stream key is used (a.data vs b.data)
//   - Which direction flag (a2b) is passed to Pile::Store() and Pile::Configure()
//
// The a2b flag fed to the Pile determines how sticky defaults are written
// by each protocol's Store() method. For the "a" role, a2b=true means
// the default src address is TCP_A and dst is TCP_B. For "b", a2b=false
// reverses them.
//
// Stack Setup
// -----------
// We replicate AbcIpImpl::Setup() verbatim -- it is a pure function of
// (stk string, Pile*, User*, a2b flag) with no coupling to the other side.
//
// The only change from AbcIp: we own ONE Pile, not two.
//
// TCP Peer Link
// -------------
// After the stack is built, TcpProtocol::GetHeader() will try to call
// peer->Recv() on whichever Protocol* was set by AbcIpImpl::Link().
// Since we never call Link() (there is no second Pile), GetPeer() starts
// out returning nullptr -- so the base class call is already a no-op.
//
// We also reach into the Pile to find the TcpProtocol* and create a
// TcpReceiver that parses incoming wire packets and calls Recv() on it.
//
// Generation loop
// ---------------
// AbcIpImpl::Generate() does:
//   1. stack->Send()         -- build first packet from top-down
//   2. writer << pkt         -- emit packet
//   3. Respond(a2b)          -- flush opposite pile (auto-ACK)   <-- gone in split mode
//   4. while(writer->Ok()): stack->Flush() -- emit TCP segments
//   5. stack->SkipLeftover() -- discard any remaining data
//
// In EndpointNodeImpl we reproduce steps 1, 2, 4, 5. Step 3 is omitted:
// auto-ACKs from the other side are sent explicitly by the caller.
//
// Configure()
// -----------
// AbcIp::Configure() reads "a" and "b" keys from the cake and maps them
// to src/dst on BOTH cakes. We do the same for ONE cake, using the node's
// role to determine which key becomes src and which becomes dst:
//
//   role "a": src = cake["a"],  dst = cake["b"]
//   role "b": src = cake["b"],  dst = cake["a"]
//
// Then we call User::Setup(role) to configure the data stream, and
// Pile::Configure(cake, a2b) to propagate src/dst into each protocol.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "endpoint_node.h"

#include <cstring>
#include <iostream>
#include <sstream>

#include "cake.h"
#include "cmd_parser.h"
#include "command.h"
#include "packet.h"
#include "pile.h"
#include "protocol.h"
#include "prototool.h"
#include "pseudo_hdr.h"
#include "stream_reader.h"
#include "status.h"
#include "tcp.h"
#include "tcp_receiver.h"
#include "user.h"
#include "writer.h"

using namespace std;

//=========================================================================
// CapturingWriter (local copy -- same as in net_endpoint.cc)
//=========================================================================

class NodeCapturingWriter : public Writer {
public:
    vector<PacketBuf> captured;
    unsigned written = 0;

    void operator<<(const Packet& p) override {
        if (p.Length()) {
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
// Helpers: command parsing and cake option application
//=========================================================================

static bool ParseNodeCommand(
    const string& cmd_name,
    const string& opts,
    Command& out)
{
    string script = cmd_name + " ( " + opts + " )";
    istringstream ss(script);
    ss >> noskipws;
    StreamReader* sr = new StreamReader(&ss);  // Lexer takes ownership
    CommandParser cp(sr, "a,b,c,d,atob,btoa,config,define,let,r,repeat", false);
    if (!cp.Load(out))
        return false;
    return cp.Good();
}

// Apply parsed options to the cake, resolving proto:key layer prefixes.
static void ApplyNodeOptions(
    Command& cmd,
    Pile& pile,
    Cake& cake,
    bool /*a2b*/)
{
    cake.Reset();
    int i = 0;
    Option* opt = cmd[i++];
    while (opt) {
        unsigned lyr = opt->index;
        if (!lyr && !opt->proto.empty())
            lyr = pile.GetLayer(opt->proto);
        if (!lyr)
            lyr = cake.GetTopLayer();
        cake.SetLayer(lyr);
        cake.Set(opt->key, opt->value);
        opt = cmd[i++];
    }
}

//=========================================================================
// Stack builder: replicates AbcIpImpl::Setup() for a single Pile
//
// Returns true on success, false on unknown protocol or bind error.
//=========================================================================

#define SEP ':'

static bool BuildStack(
    const char* stk,
    Pile* pile,
    User* usr,
    bool a2b)
{
    string stks;
    if (strncasecmp(stk, "phy:", 4)) {
        stks = "phy:";
        stks += stk;
        stk = stks.c_str();
    }

    // Count layers to size the Cake correctly.
    int layers = 1;
    const char* tok = stk;
    while (*tok) if (*tok++ == SEP) layers++;
    usr->GetCake().Restart(layers);

    Protocol* prev = nullptr;
    tok = stk;

    while (*tok) {
        string s;
        while (*tok && *tok != SEP)
            s += (char)tolower(*tok++);

        PseudoHdr* ph = pile->GetPseudoHdr();
        Protocol* curr = ProtoTool::New(s, ph);

        if (!curr) {
            status.SetError("unknown proto");
            cerr << status << " (" << s << ")" << endl;
            return false;
        }
        pile->Push(curr, a2b);

        if (prev && !prev->Bind(curr->GetType())) {
            status.SetError();
            cerr << status << "can't bind " << curr->GetType()
                 << " to " << prev->GetType() << endl;
            return false;
        }
        prev = curr;
        if (*tok) tok++;
    }
    return true;
}

//=========================================================================
// EndpointNodeImpl
//=========================================================================

class EndpointNodeImpl {
public:
    EndpointNodeImpl(const char* stk, const char* role, const char* user_type);
    ~EndpointNodeImpl();

    vector<PacketBuf> Send(const string& opts);
    bool Receive(const uint8_t* pkt, uint32_t len);
    bool Configure(const string& opts);

    const char* Role() const { return role.c_str(); }
    unsigned GetLayer(const string& proto) const { return pile->GetLayer(proto); }

private:
    void GeneratePackets(Packet& pkt);

    string               role;     // "a" or "b"
    bool                 a2b;      // true when role == "a"
    Pile*                pile    = nullptr;
    User*                usr     = nullptr;
    NodeCapturingWriter* writer  = nullptr;
    TcpReceiver*         rx      = nullptr;  // parses inbound packets
    TcpProtocol*         tcp_own = nullptr;  // our TCP layer (rx drives Recv on this)
};

EndpointNodeImpl::EndpointNodeImpl(
    const char* stk, const char* role_str, const char* user_type)
    : role(role_str)
    , a2b(strcmp(role_str, "a") == 0)
{
    usr    = User::New(user_type);
    pile   = new Pile(*usr);
    writer = new NodeCapturingWriter;

    if (!BuildStack(stk, pile, usr, a2b)) {
        status.SetError();
        return;
    }

    // Locate the TCP layer.  GetPeer() on it starts as nullptr because
    // we never called Link() -- so the base TcpProtocol::GetHeader() will
    // not call peer->Recv().  The TcpReceiver will handle inbound packets.
    unsigned lyr = pile->GetLayer("tcp");
    if (lyr) {
        tcp_own = static_cast<TcpProtocol*>(pile->GetProtocol(lyr));
        // tcp_own->GetPeer() is already nullptr -- no need to sever.
        // TcpReceiver drives Recv() on tcp_own when we parse incoming bytes.
        rx = new TcpReceiver(tcp_own);
    }
}

EndpointNodeImpl::~EndpointNodeImpl()
{
    delete rx;
    pile->PopAll();
    delete pile;
    delete usr;
    delete writer;
}

//-------------------------------------------------------------------------
// GeneratePackets: the send loop (Steps 1, 2, 4, 5 of AbcIpImpl::Generate)
//-------------------------------------------------------------------------

void EndpointNodeImpl::GeneratePackets(Packet& pkt)
{
    // Step 1+2: build and emit the first packet.
    pile->Send(pkt);

    if (pkt.Length() && !pkt.drop)
        *writer << pkt;

    pkt.drop = false;

    // Step 4: flush any remaining TCP segments (tcp:max=N segmentation).
    while (writer->Ok()) {
        pile->Flush(pkt);
        if (!pkt.Length())
            break;
        if (!pkt.drop)
            *writer << pkt;
    }

    // Step 5: discard leftover data (matches AbcIpImpl::Generate).
    pile->SkipLeftover(pkt);
}

//-------------------------------------------------------------------------
// Send
//-------------------------------------------------------------------------

vector<PacketBuf> EndpointNodeImpl::Send(const string& opts)
{
    writer->captured.clear();

    Command cmd;
    if (!opts.empty() && !ParseNodeCommand(a2b ? "a" : "b", opts, cmd))
        return {};

    Cake& cake = usr->GetCake();

    if (!opts.empty())
        ApplyNodeOptions(cmd, *pile, cake, a2b);
    else
        cake.Reset();

    cmd.Clear();

    Packet pkt(cake);
    GeneratePackets(pkt);

    return writer->Drain();
}

//-------------------------------------------------------------------------
// Receive
//
// Parse an incoming wire packet and drive our TCP state machine.
// The TcpReceiver calls tcp_own->Recv(ctl, len, seq, 0) which updates
// remoteIsn, ack, and lack inside TcpImpl.
//-------------------------------------------------------------------------

bool EndpointNodeImpl::Receive(const uint8_t* pkt, uint32_t len)
{
    if (!rx)
        return false;
    return rx->Receive(pkt, len);
}

//-------------------------------------------------------------------------
// Configure
//
// Replicates AbcIp::Configure() for a single node.
//
// The user supplies "a" and "b" keys for each layer that has configurable
// addresses/ports. We map them to src/dst based on our role:
//
//   role "a": src = key["a"], dst = key["b"]
//   role "b": src = key["b"], dst = key["a"]
//
// Then we call usr->Setup(role) and pile->Configure(cake, a2b).
//
// This exactly mirrors what AbcIp::Configure() does for one side, since
// AbcIp reads the same "a"/"b" keys and applies them symmetrically to
// both cakes with the same src/dst mapping.
//-------------------------------------------------------------------------

bool EndpointNodeImpl::Configure(const string& opts)
{
    Command cmd;
    if (!ParseNodeCommand("c", opts, cmd))
        return false;

    Cake& cake = usr->GetCake();
    ApplyNodeOptions(cmd, *pile, cake, a2b);
    cmd.Clear();

    // Walk each layer and map "a"/"b" keys to src/dst for our role.
    // Mirrors AbcIp::Configure()'s loop over both cakes.
    unsigned top = cake.GetTopLayer();
    for (unsigned lyr = top; lyr > 1; --lyr) {
        cake.SetLayer(lyr);

        string addr_a = cake.GetValue("a");
        string addr_b = cake.GetValue("b");

        if (!addr_a.empty()) {
            if (a2b)
                cake.Set("src", addr_a);  // "a" node: "a" key is our source
            else
                cake.Set("dst", addr_a);  // "b" node: "a" key is the far end
        }
        if (!addr_b.empty()) {
            if (a2b)
                cake.Set("dst", addr_b);  // "a" node: "b" key is the far end
            else
                cake.Set("src", addr_b);  // "b" node: "b" key is our source
        }
    }

    cake.SetLayer();

    // Configure the data stream (reads a.data / b.data / a.file / b.file).
    usr->Setup(role.c_str());

    // Propagate src/dst into each protocol layer's sticky defaults.
    pile->Configure(cake, a2b);

    return true;
}

//=========================================================================
// EndpointNode public API
//=========================================================================

EndpointNode::EndpointNode(const char* stk, const char* role, const char* user)
{
    my = new EndpointNodeImpl(stk, role, user);
}

EndpointNode::~EndpointNode()
{
    delete my;
}

vector<PacketBuf> EndpointNode::Send(const string& opts)
{
    return my->Send(opts);
}

bool EndpointNode::Receive(const uint8_t* pkt, uint32_t len)
{
    return my->Receive(pkt, len);
}

bool EndpointNode::Configure(const string& opts)
{
    return my->Configure(opts);
}

const char* EndpointNode::Role() const
{
    return my->Role();
}

unsigned EndpointNode::GetLayer(const string& proto) const
{
    return my->GetLayer(proto);
}
