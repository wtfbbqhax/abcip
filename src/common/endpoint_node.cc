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
// Option string parsing
// --------------------
// The original implementation used CommandParser + StreamReader with an
// istringstream to parse option strings.  StreamReader(istream*) sets
// own=false to signal that it does not own the stream, but on macOS/Clang
// the in-class default initialiser `own = true` conflicts with the
// constructor assignment in certain ABI configurations, leaving `own` as
// true.  Lexer::~Lexer() then calls `delete sin` on the stack-allocated
// istringstream -- a crash.
//
// We avoid the entire Reader/Lexer/CommandParser chain by using a
// hand-rolled option body parser (ParseOpts, below) that operates
// directly on the string and produces Option* objects.  This covers the
// full grammar used in packet and config option strings:
//
//   body  ::= item ( (',' | ';') item )*
//   item  ::= [index ':'] [proto ':'] key ['=' value]
//   value ::= bare_token | '"' chars '"'
//
// Bare keys (flags like "syn", "ack") get value " " to match the
// single-space sentinel used by CommandParser (see cmd_parser.cc:254).
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "endpoint_node.h"

#include <cctype>
#include <cstring>
#include <iostream>

#include "cake.h"
#include "command.h"
#include "packet.h"
#include "pile.h"
#include "protocol.h"
#include "prototool.h"
#include "pseudo_hdr.h"
#include "status.h"
#include "tcp.h"
#include "tcp_receiver.h"
#include "user.h"
#include "writer.h"

using namespace std;

//=========================================================================
// CapturingWriter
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
    unsigned GetWrittenAmount() { return written; }

    vector<PacketBuf> Drain() {
        vector<PacketBuf> out;
        out.swap(captured);
        return out;
    }
};

//=========================================================================
// Hand-rolled option body parser
//
// Parses the body of an abcip a()/b()/c() statement -- the comma-separated
// list of key=value pairs -- without using StreamReader or CommandParser.
//
// Grammar supported:
//   body  ::= item ( (',' | ';') item )*  |  empty
//   item  ::= [index ':'] [proto ':'] key ['=' value]
//   index ::= digit+
//   proto ::= alpha alnum*
//   key   ::= alpha (alnum | '.')*
//   value ::= bare_token | '"' chars '"'
//
// Bare keys (flags like "syn", "ack") receive value " " (a single space),
// matching the sentinel value used by CommandParser for flag attributes
// (cmd_parser.cc line 254: `null = " "`).
//=========================================================================

static void ParseOpts(const string& s, Command& cmd)
{
    const char* p   = s.c_str();
    const char* end = p + s.size();

    auto skip_ws = [&]() {
        while (p < end && isspace((unsigned char)*p)) ++p;
    };

    auto read_alnum_dot = [&]() -> string {
        string t;
        while (p < end && (isalnum((unsigned char)*p) || *p == '.'))
            t += (char)tolower((unsigned char)*p++);
        return t;
    };

    auto read_value_token = [&]() -> string {
        // Bare value: alphanumeric, '.', '-', '_', '/', hex digits in |xx| blocks
        string t;
        while (p < end && (isalnum((unsigned char)*p)
               || *p == '.' || *p == '-' || *p == '_' || *p == '/'))
            t += *p++;
        return t;
    };

    auto read_quoted = [&]() -> string {
        // Called after the opening '"' has been consumed.
        // Returns the raw content (without surrounding quotes).
        // Attribute::Set() / Compress() handles hex escapes |xx| inside values.
        string t;
        while (p < end) {
            char c = *p++;
            if (c == '"') break;
            if (c == '\\' && p < end) { t += *p++; }
            else t += c;
        }
        return t;
    };

    while (p < end) {
        skip_ws();
        if (p >= end) break;

        unsigned index = 0;
        string   proto;
        string   key;
        string   value;

        // Optional numeric layer index followed by ':'
        if (isdigit((unsigned char)*p)) {
            while (p < end && isdigit((unsigned char)*p))
                index = index * 10 + (unsigned)(*p++ - '0');
            skip_ws();
            if (p < end && *p == ':') ++p;
            skip_ws();
        }

        // First identifier token: may be a proto prefix or the key itself
        string first = read_alnum_dot();
        if (first.empty()) break;

        skip_ws();

        if (p < end && *p == ':') {
            // first token was a proto prefix
            proto = first;
            ++p;  // consume ':'
            skip_ws();
            key = read_alnum_dot();
        } else {
            key = first;
        }

        if (key.empty()) break;

        skip_ws();

        if (p < end && *p == '=') {
            ++p;  // consume '='
            skip_ws();
            if (p < end && *p == '"') {
                ++p;  // consume opening '"'
                value = read_quoted();
            } else {
                value = read_value_token();
            }
        } else {
            // Bare flag -- single space sentinel matches CommandParser behaviour
            value = " ";
        }

        cmd.AddOption(new Option(index, key, value, proto));

        // Consume item separator
        skip_ws();
        if (p < end && (*p == ',' || *p == ';')) ++p;
    }
}

//=========================================================================
// Stack builder: replicates AbcIpImpl::Setup() for a single Pile
//=========================================================================

#define SEP ':'

static bool BuildStack(const char* stk, Pile* pile, User* usr, bool a2b)
{
    string stks;
    if (strncasecmp(stk, "phy:", 4)) {
        stks = "phy:";
        stks += stk;
        stk = stks.c_str();
    }

    int layers = 1;
    const char* tok = stk;
    while (*tok) if (*tok++ == SEP) layers++;
    usr->GetCake().Restart(layers);

    Protocol* prev = nullptr;
    tok = stk;

    while (*tok) {
        string s;
        while (*tok && *tok != SEP)
            s += (char)tolower((unsigned char)*tok++);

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
// Helper: apply options from a parsed Command to the cake
//=========================================================================

static void ApplyOptions(Command& cmd, Pile& pile, Cake& cake, bool sticky = false)
{
    cake.Reset();
    for (int i = 0; ; ++i) {
        Option* opt = cmd[i];
        if (!opt) break;

        unsigned lyr = opt->index;
        if (!lyr && !opt->proto.empty())
            lyr = pile.GetLayer(opt->proto);
        if (!lyr)
            lyr = cake.GetTopLayer();

        cake.SetLayer(lyr);
        if (sticky)
            cake.Store(opt->key, opt->value, true);
        else
            cake.Set(opt->key, opt->value);
    }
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
    bool ReceiveIP(const uint8_t* pkt, uint32_t len);
    bool Configure(const string& opts);

    const char* Role() const { return role.c_str(); }
    unsigned GetLayer(const string& proto) const { return pile->GetLayer(proto); }

private:
    void GeneratePackets(Packet& pkt);

    string               role;
    bool                 a2b;
    Pile*                pile   = nullptr;
    User*                usr    = nullptr;
    NodeCapturingWriter* writer = nullptr;
    TcpReceiver*         rx     = nullptr;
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

    // Walk every layer and explicitly null its peer link.
    // Protocol::peer has an in-class initialiser (= nullptr) that older
    // Apple Clang may leave uninitialised under -std=c++11. Since this
    // Pile is single-sided, no layer should ever call a peer.
    {
        unsigned top = pile->GetLayer("tcp");  // GetTopLayer equivalent via TCP
        if (!top) {
            // Fall back: walk from 1 upward until GetProtocol returns null
            top = 1;
            while (pile->GetProtocol(top)) top++;
            --top;
        }
        for (unsigned i = 1; i <= top; ++i) {
            Protocol* p = pile->GetProtocol(i);
            if (p) p->SetPeer(nullptr);
        }
    }

    unsigned lyr = pile->GetLayer("tcp");
    if (lyr) {
        TcpProtocol* tcp = static_cast<TcpProtocol*>(pile->GetProtocol(lyr));
        rx = new TcpReceiver(tcp);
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

void EndpointNodeImpl::GeneratePackets(Packet& pkt)
{
    pile->Send(pkt);

    if (pkt.Length() && !pkt.drop)
        *writer << pkt;

    pkt.drop = false;

    while (writer->Ok()) {
        pile->Flush(pkt);
        if (!pkt.Length()) break;
        if (!pkt.drop)
            *writer << pkt;
    }

    // Drain any remaining TCP segments (equivalent to Pile::SkipLeftover)
    while (pkt.Length()) pile->Flush(pkt);
}

vector<PacketBuf> EndpointNodeImpl::Send(const string& opts)
{
    writer->captured.clear();

    Command cmd;
    if (!opts.empty())
        ParseOpts(opts, cmd);

    Cake& cake = usr->GetCake();
    if (!opts.empty())
        ApplyOptions(cmd, *pile, cake);
    else
        cake.Reset();

    cmd.Clear();

    Packet pkt(cake);
    GeneratePackets(pkt);

    return writer->Drain();
}

bool EndpointNodeImpl::Receive(const uint8_t* pkt, uint32_t len)
{
    if (!rx) return false;
    return rx->Receive(pkt, len);
}

bool EndpointNodeImpl::ReceiveIP(const uint8_t* pkt, uint32_t len)
{
    if (!rx) return false;
    return rx->ReceiveIP(pkt, len);
}

bool EndpointNodeImpl::Configure(const string& opts)
{
    Command cmd;
    ParseOpts(opts, cmd);

    Cake& cake = usr->GetCake();
    ApplyOptions(cmd, *pile, cake, true);
    cmd.Clear();

    // Map "a"/"b" keys to src/dst according to this node's role.
    unsigned top = cake.GetTopLayer();
    for (unsigned lyr = top; lyr > 1; --lyr) {
        cake.SetLayer(lyr);

        string addr_a = cake.GetValue("a");
        string addr_b = cake.GetValue("b");

        if (!addr_a.empty())
            cake.Set(a2b ? "src" : "dst", addr_a);

        if (!addr_b.empty())
            cake.Set(a2b ? "dst" : "src", addr_b);
    }
    cake.SetLayer();

    usr->Setup(role.c_str());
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

bool EndpointNode::ReceiveIP(const uint8_t* pkt, uint32_t len)
{
    return my->ReceiveIP(pkt, len);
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
