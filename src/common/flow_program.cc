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
// FlowProgram / ProgramCompiler / FlowExecutor / ProgramRunner
//
// Compiler algorithm
// ------------------
// One pass over the parsed commands.  A single symmetric rule builds two
// independent programs that share no state:
//
//   a(X):  program A gets SEND(X)
//          program B gets RECEIVE(X)
//
//   b(Y):  program B gets SEND(Y)
//          program A gets RECEIVE(Y)
//
// Every SEND on one side has exactly one matching RECEIVE on the other, in
// the same order, regardless of adjacency.  The connecter is whichever role
// emits the first command; the other side is the listener and its first
// RECEIVE is marked as a LISTEN (proto + dst_port only, node instantiated
// from the wire when it fires).
//
// Execution
// ---------
// Each program runs in its own FlowExecutor with no reference to the other:
//
//   SEND    -> vi.Transmit(opts); resulting frames handed to the sink
//              (and to the VI's MbufPolicy, if bound).
//   RECEIVE -> pop from this executor's inbound buffer (filled by Feed());
//              strip L2; match 5-tuple; deliver to the node via vi.Receive.
//   LISTEN  -> as RECEIVE, but match proto+dst_port, then instantiate this
//              executor's node from the observed 5-tuple (NAT-safe) before
//              delivering the frame.
//
// The only coupling between two executors is whatever frames the caller
// pumps from one executor's sink into the other's Feed().  ProgramRunner
// does exactly that for the in-process a+b case; a standalone executor can
// instead be wired to a real transmit/receive path.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "flow_program.h"
#include "endpoint_node.h"
#include "virtual_interface.h"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <deque>
#include <map>
#include <sstream>

using namespace std;

//=========================================================================
// Wire parsing helpers (IP + TCP header field extraction)
//=========================================================================

static inline uint16_t get16(const uint8_t* p)
{ return (uint16_t)((p[0]<<8)|p[1]); }

static inline uint32_t get32(const uint8_t* p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|(uint32_t)p[3]; }

// Format a host-order IPv4 address as dotted-decimal.
static string FormatIP(uint32_t ip_hostorder)
{
    struct in_addr a;
    a.s_addr = htonl(ip_hostorder);
    return inet_ntoa(a);
}

struct ParsedFlow {
    uint32_t src_ip   = 0;
    uint32_t dst_ip   = 0;
    uint8_t  proto    = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    bool     valid    = false;
};

// Parse raw IP bytes (no L2) into a 5-tuple.
static ParsedFlow ParseIP(const uint8_t* ip, uint32_t len)
{
    ParsedFlow f;
    if (!ip || len < 20) return f;

    uint8_t ver = (ip[0] >> 4) & 0xF;

    if (ver == 4) {
        f.proto  = ip[9];
        f.src_ip = get32(ip + 12);
        f.dst_ip = get32(ip + 16);
        uint8_t ihl = (ip[0] & 0xF) * 4;
        if (len < ihl + 4u) return f;
        const uint8_t* l4 = ip + ihl;
        f.src_port = get16(l4);
        f.dst_port = get16(l4 + 2);
        f.valid = true;
    }
    else if (ver == 6) {
        if (len < 40 + 4u) return f;
        f.proto = ip[6];
        // IPv6 src/dst are 16 bytes; store only the lower 4 for matching
        // (sufficient for flow identity within a simulation scope)
        f.src_ip = get32(ip + 8  + 12);
        f.dst_ip = get32(ip + 24 + 12);
        const uint8_t* l4 = ip + 40;
        f.src_port = get16(l4);
        f.dst_port = get16(l4 + 2);
        f.valid = true;
    }
    return f;
}

// Strip Ethernet + VLAN tags from a wire frame; return pointer to IP payload.
static const uint8_t* StripL2(const uint8_t* frame, uint32_t len, uint32_t& ip_len)
{
    static constexpr uint16_t ET_IP4  = 0x0800;
    static constexpr uint16_t ET_IP6  = 0x86DD;
    static constexpr uint16_t ET_VLAN = 0x8100;

    // DLT_NULL / loopback style frames carry a 4-byte address-family
    // prefix before the IP header.  The exact family encoding is
    // platform-specific, so validate by looking for IPv4/IPv6 at offset 4.
    if (len >= 4 + 20) {
        uint8_t version = (frame[4] >> 4) & 0xF;
        if (version == 4 || version == 6) {
            ip_len = len - 4;
            return frame + 4;
        }
    }

    if (len < 14) return nullptr;
    const uint8_t* p   = frame + 12;
    uint32_t       rem = len   - 12;
    uint16_t et = get16(p); p += 2; rem -= 2;

    while (et == ET_VLAN) {
        if (rem < 4) return nullptr;
        et = get16(p + 2); p += 4; rem -= 4;
    }
    if (et != ET_IP4 && et != ET_IP6) return nullptr;
    ip_len = rem;
    return p;
}

//=========================================================================
// FlowMatch
//=========================================================================

bool FlowMatch::Matches(const uint8_t* ip, uint32_t len) const
{
    ParsedFlow f = ParseIP(ip, len);
    if (!f.valid) return false;

    if (listen) {
        // LISTEN: only proto and dst_port are checked.
        if (proto    && f.proto    != proto)    return false;
        if (dst_port && f.dst_port != dst_port) return false;
        return true;
    }

    // RECEIVE: full 5-tuple checked (non-zero fields only).
    if (proto    && f.proto    != proto)    return false;
    if (src_ip   && f.src_ip   != src_ip)   return false;
    if (dst_ip   && f.dst_ip   != dst_ip)   return false;
    if (src_port && f.src_port != src_port) return false;
    if (dst_port && f.dst_port != dst_port) return false;
    return true;
}

//=========================================================================
// FlowProgram
//=========================================================================

void FlowProgram::AddStep(FlowStep step) { steps.push_back(std::move(step)); }
void FlowProgram::Clear()               { steps.clear(); }

void FlowProgram::Dump() const
{
    const char* kinds[] = { "SEND", "RECEIVE", "LISTEN" };
    for (size_t i = 0; i < steps.size(); ++i) {
        const FlowStep& s = steps[i];
        printf("  [%zu] %-8s", i, kinds[(int)s.kind]);
        if (!s.opts.empty()) printf(" opts=\"%s\"", s.opts.c_str());
        if (s.kind != StepKind::Send)
            printf(" match{proto=%u dst=%u listen=%d}",
                   s.match.proto, s.match.dst_port, (int)s.match.listen);
        printf("\n");
    }
}

//=========================================================================
// ProgramCompiler
//
// Script parsing: we reuse ParseOpts from endpoint_node.cc's approach --
// a minimal hand-rolled parser for "cmd ( opts )" lines.
//=========================================================================

struct RawCmd {
    std::string context;  // session name; empty => "default"
    char        role;     // 'a', 'b', 'c', or 'd'
    std::string opts;     // for d(): the stack string; else option list
};

// Parse a script into RawCmds.  Each command may carry a context prefix:
//
//   a(syn)              -> context="",         role='a', opts="syn"
//   ftp-data:a(syn)     -> context="ftp-data", role='a', opts="syn"
//   d(eth:ip4:tcp)      -> context="",         role='d', opts="eth:ip4:tcp"
//   ftp-data:d(ip4:tcp) -> context="ftp-data", role='d', opts="ip4:tcp"
//
// A context name is any run of [A-Za-z0-9_-] followed by ':'.  It binds to
// the single command that follows it.
static vector<RawCmd> ParseScript(const string& script)
{
    vector<RawCmd> cmds;
    size_t i = 0, n = script.size();

    auto is_ctx_char = [](char c) {
        return isalnum((unsigned char)c) || c == '-' || c == '_';
    };

    while (i < n) {
        // Skip whitespace and comment lines.
        while (i < n && isspace((unsigned char)script[i])) ++i;
        if (i >= n) break;
        if (script[i] == '#') {
            while (i < n && script[i] != '\n') ++i;
            continue;
        }

        // Read a leading identifier (could be a role letter, or a context
        // name followed by ':').
        size_t id_start = i;
        while (i < n && is_ctx_char(script[i])) ++i;
        string ident = script.substr(id_start, i - id_start);

        string context;

        // If the identifier is immediately followed by ':', it is a context
        // prefix; the real command follows.
        if (i < n && script[i] == ':') {
            context = ident;
            ++i;  // consume ':'
            // Read the command identifier (role letter/word).
            id_start = i;
            while (i < n && is_ctx_char(script[i])) ++i;
            ident = script.substr(id_start, i - id_start);
        }

        if (ident.empty()) {
            // Malformed; skip to end of line.
            while (i < n && script[i] != '\n') ++i;
            continue;
        }

        // Map the command identifier to a role char.
        char role = 0;
        if (ident == "a" || ident == "atob")     role = 'a';
        else if (ident == "b" || ident == "btoa") role = 'b';
        else if (ident == "c" || ident == "config") role = 'c';
        else if (ident == "d" || ident == "define") role = 'd';
        else {
            // Unknown command; skip line.
            while (i < n && script[i] != '\n') ++i;
            continue;
        }

        // Skip optional whitespace then '('.
        while (i < n && isspace((unsigned char)script[i])) ++i;
        if (i >= n || script[i] != '(') {
            while (i < n && script[i] != '\n') ++i;
            continue;
        }
        ++i;  // consume '('

        // Read until ')'.
        size_t start = i;
        while (i < n && script[i] != ')') ++i;
        string opts = script.substr(start, i - start);
        while (!opts.empty() && isspace((unsigned char)opts.front())) opts.erase(opts.begin());
        while (!opts.empty() && isspace((unsigned char)opts.back()))  opts.pop_back();

        if (i < n) ++i;  // consume ')'

        cmds.push_back({context, role, opts});
    }
    return cmds;
}

//-------------------------------------------------------------------------
// Compile
//
// Two independent programs are produced by a single symmetric rule.
// Walking the script in order, for every command:
//
//   a(X):  append SEND(X)      to program A   (client sends X)
//          append RECEIVE(X)   to program B   (server must receive X)
//
//   b(Y):  append SEND(Y)      to program B   (server sends Y)
//          append RECEIVE(Y)   to program A   (client must receive Y)
//
// Each SEND on one side produces exactly one RECEIVE on the other side,
// in the same relative order, regardless of adjacency.  Consecutive
// a() sends therefore produce consecutive receives in program B, and vice
// versa.
//
// Connect vs listen
// -----------------
// The side that emits the FIRST command instantiates the flow -- it is the
// connect (client) side.  The OTHER side is the listener; its first step
// is necessarily a RECEIVE (the receive of the connect side's first send).
// That first receive on the listener is marked as a LISTEN step: it matches
// only proto + dst_port (it does not yet know the peer's src_ip/src_port),
// and when it fires it instantiates the listener's EndpointNode from the
// wire.
//
// Determination:
//   first command role == 'a'  ->  A connects, B listens.
//                                   B's first RECEIVE becomes LISTEN.
//   first command role == 'b'  ->  B connects, A listens.
//                                   A's first RECEIVE becomes LISTEN.
//
// The RECEIVE steps carry the opts string of the packet they expect
// (e.g. "syn", "syn,ack") for diagnostics; the actual wire match is by
// 5-tuple, computed at runtime, except the LISTEN step which matches by
// proto + dst_port only.
//-------------------------------------------------------------------------
// Compile a list of RawCmds (all belonging to one session) into an
// (a, b) FlowProgram pair.  This is the shared core used by both the
// single-session ProgramCompiler and the multi-session MultiCompiler.
//
// Only 'a' and 'b' commands produce steps; 'c' and 'd' are ignored here
// (config and define are handled by the caller).
static bool CompileCommands(
    const vector<RawCmd>& cmds,
    FlowProgram& a_out,
    FlowProgram& b_out,
    uint16_t listen_port,
    uint8_t  proto)
{
    a_out.Clear();
    b_out.Clear();

    // Determine which role connects (emits the first a()/b() command).
    char connect_role = 0;
    for (const RawCmd& c : cmds) {
        if (c.role == 'a' || c.role == 'b') { connect_role = c.role; break; }
    }
    if (connect_role == 0) return false;

    const char listen_role = (connect_role == 'a') ? 'b' : 'a';
    bool a_first_recv_pending = (listen_role == 'a');
    bool b_first_recv_pending = (listen_role == 'b');

    auto make_send = [&](const string& opts) {
        FlowStep s;
        s.kind = StepKind::Send;
        s.opts = opts;
        return s;
    };

    auto make_recv = [&](const string& opts, bool mark_listen) {
        FlowStep s;
        s.opts        = opts;
        s.match.proto = proto;
        if (mark_listen) {
            s.kind           = StepKind::Listen;
            s.match.listen   = true;
            s.match.dst_port = listen_port;
        } else {
            s.kind         = StepKind::Receive;
            s.match.listen = false;
        }
        return s;
    };

    for (const RawCmd& cmd : cmds) {
        if (cmd.role == 'a') {
            a_out.AddStep(make_send(cmd.opts));
            b_out.AddStep(make_recv(cmd.opts, b_first_recv_pending));
            b_first_recv_pending = false;
        }
        else if (cmd.role == 'b') {
            b_out.AddStep(make_send(cmd.opts));
            a_out.AddStep(make_recv(cmd.opts, a_first_recv_pending));
            a_first_recv_pending = false;
        }
        // 'c' and 'd' ignored here
    }
    return true;
}

bool ProgramCompiler::Compile(
    const string& script,
    FlowProgram& client_out,
    FlowProgram& server_out,
    uint16_t listen_port,
    uint8_t  proto)
{
    vector<RawCmd> cmds = ParseScript(script);
    if (cmds.empty()) return false;
    return CompileCommands(cmds, client_out, server_out, listen_port, proto);
}

//=========================================================================
// MultiProgram
//=========================================================================

SessionProgram* MultiProgram::Find(const string& name)
{
    for (auto& s : sessions)
        if (s.name == name) return &s;
    return nullptr;
}

const SessionProgram* MultiProgram::Find(const string& name) const
{
    for (auto& s : sessions)
        if (s.name == name) return &s;
    return nullptr;
}

void MultiProgram::Dump() const
{
    for (const auto& s : sessions) {
        printf("session \"%s\"  stack=\"%s\"  activation=%u\n",
               s.name.c_str(),
               s.stack.empty() ? "(default)" : s.stack.c_str(),
               s.activation);
        printf("  a-side (%zu steps):\n", s.a_prog.Size());
        s.a_prog.Dump();
        printf("  b-side (%zu steps):\n", s.b_prog.Size());
        s.b_prog.Dump();
    }
}

//=========================================================================
// MultiCompiler
//
// Groups commands by session context, records each session's stack (from
// d()) and activation ordinal (index of its first command), then compiles
// each session's command list independently via CompileCommands().
//=========================================================================

bool MultiCompiler::Compile(
    const string& script,
    MultiProgram& out,
    uint16_t listen_port,
    uint8_t  proto)
{
    out.sessions.clear();

    vector<RawCmd> cmds = ParseScript(script);
    if (cmds.empty()) return false;

    // Group commands by session name, preserving first-appearance order.
    // Also capture per-session stack (from d()) and activation ordinal.
    struct Group {
        string          name;
        string          stack;
        unsigned        activation;
        vector<RawCmd>  cmds;
    };
    vector<Group> groups;

    auto find_group = [&](const string& name) -> Group* {
        for (auto& g : groups) if (g.name == name) return &g;
        return nullptr;
    };

    unsigned ordinal = 0;
    for (const RawCmd& cmd : cmds) {
        string name = cmd.context.empty() ? string("default") : cmd.context;

        Group* g = find_group(name);
        if (!g) {
            groups.push_back(Group{name, "", ordinal, {}});
            g = &groups.back();
        }

        if (cmd.role == 'd') {
            // define: set/replace this session's stack.
            g->stack = cmd.opts;
        } else {
            g->cmds.push_back(cmd);
        }
        ++ordinal;
    }

    // Compile each group into a SessionProgram.
    for (const Group& g : groups) {
        SessionProgram sp;
        sp.name       = g.name;
        sp.stack      = g.stack;
        sp.activation = g.activation;

        // A session with a d() but no a()/b() commands is a stack-only
        // declaration; skip it (nothing to run).
        if (g.cmds.empty())
            continue;

        if (!CompileCommands(g.cmds, sp.a_prog, sp.b_prog, listen_port, proto))
            return false;

        out.sessions.push_back(std::move(sp));
    }

    return !out.sessions.empty();
}

//=========================================================================
// FlowExecutorImpl
//
// The standalone engine for one program.  Shared step logic (Send /
// Receive / Listen) operates against:
//   - a SINK for outbound frames (SEND)
//   - an INBOUND buffer for received frames (RECEIVE / LISTEN)
//
// This replaces the old paired-queue RunEndpoint.  The executor has no
// reference to any peer; the caller pumps frames in via Feed() and out via
// the sink.
//=========================================================================

class FlowExecutorImpl {
public:
    FlowExecutorImpl() = default;

    bool       Start();
    void       Feed(const uint8_t* frame, uint32_t len);
    ExecStatus Poll();

    StepResult StepOne();
    FlowMatch  InboundMatch() const;
    bool       InstantiateListener(const ParsedFlow& f);
    const FlowKey* CurrentKey() const;

    const FlowProgram* prog = nullptr;
    VirtualInterface*  vi   = nullptr;
    ClientPool*        pool = nullptr;
    char               role = 'a';
    string             listen_stk = "ip4:tcp";

    bool               have_key = false;
    FlowKey            key;                 // explicit key (if no pool)

    std::function<void(const PacketBuf&)> sink;

    shared_ptr<EndpointNode> node;
    bool   is_listener = false;
    size_t idx    = 0;
    bool   failed = false;
    bool   started = false;

    vector<PacketBuf> inbound;              // frames fed in, awaiting RECEIVE
};

const FlowKey* FlowExecutorImpl::CurrentKey() const
{
    if (pool) return &pool->Current();
    if (have_key) return &key;
    return nullptr;
}

//-------------------------------------------------------------------------
// InboundMatch: expected 5-tuple of frames arriving at this executor
//-------------------------------------------------------------------------
FlowMatch FlowExecutorImpl::InboundMatch() const
{
    FlowMatch m;
    const FlowKey* k = CurrentKey();
    if (!k) return m;
    m.proto  = k->proto;
    m.listen = false;

    if (is_listener) {
        // Listener receives canonical connecter->listener frames.
        m.src_ip   = k->src_ip;
        m.dst_ip   = k->dst_ip;
        m.src_port = k->src_port;
        m.dst_port = k->dst_port;
    } else {
        // Connecter receives reversed listener->connecter frames.
        m.src_ip   = k->dst_ip;
        m.dst_ip   = k->src_ip;
        m.src_port = k->dst_port;
        m.dst_port = k->src_port;
    }
    return m;
}

//-------------------------------------------------------------------------
// InstantiateListener: build this listener's node from a wire 5-tuple
//
// role-aware a/b assignment (Configure maps a->src,b->dst for "a";
// a->dst,b->src for "b").  This node's own source is the wire dst.
//-------------------------------------------------------------------------
bool FlowExecutorImpl::InstantiateListener(const ParsedFlow& f)
{
    string my_ip   = FormatIP(f.dst_ip);   // listener's own IP (wire dst)
    string peer_ip = FormatIP(f.src_ip);   // connecter's IP    (wire src)
    uint16_t my_port   = f.dst_port;
    uint16_t peer_port = f.src_port;

    const char* l4 = (f.proto == IPPROTO_UDP) ? "udp" : "tcp";

    bool role_b = (role == 'b');
    const char* my_letter   = role_b ? "b" : "a";
    const char* peer_letter = role_b ? "a" : "b";

    string cfg =
        string("ip4:") + my_letter   + "=\"" + my_ip   + "\","
              + "ip4:" + peer_letter + "=\"" + peer_ip + "\","
              + l4 + ":" + my_letter   + "=" + to_string(my_port) + ","
              + l4 + ":" + peer_letter + "=" + to_string(peer_port);

    node = make_shared<EndpointNode>(listen_stk.c_str(),
                                     string(1, role).c_str());
    node->Configure(cfg);
    vi->Attach(node);
    return true;
}

//-------------------------------------------------------------------------
// Start
//-------------------------------------------------------------------------
bool FlowExecutorImpl::Start()
{
    if (!prog || !vi) return false;

    idx     = 0;
    failed  = false;
    started = true;
    inbound.clear();

    is_listener = (prog->Size() > 0 &&
                   (*prog)[0].kind == StepKind::Listen);

    if (!is_listener) {
        // Connecter: eager-create the node from the pool.
        if (!pool) return false;
        node = pool->CreateNodeAs(string(1, role).c_str());
        if (!node) return false;
        vi->Attach(node);
    } else {
        // Listener: node is created lazily on LISTEN.
        node.reset();
    }
    return true;
}

//-------------------------------------------------------------------------
// Feed
//-------------------------------------------------------------------------
void FlowExecutorImpl::Feed(const uint8_t* frame, uint32_t len)
{
    inbound.emplace_back(frame, frame + len);
}

//-------------------------------------------------------------------------
// StepOne: execute the current step
//-------------------------------------------------------------------------
StepResult FlowExecutorImpl::StepOne()
{
    if (!prog || idx >= prog->Size()) return StepResult::Done;

    const FlowStep& step = (*prog)[idx];

    switch (step.kind) {
    case StepKind::Send: {
        auto frames = vi->Transmit(step.opts);
        // Hand each frame to the sink (the VI's MbufPolicy, if bound, has
        // already seen it inside Transmit()).
        if (sink)
            for (auto& fr : frames)
                sink(fr);
        return StepResult::Done;
    }

    case StepKind::Listen: {
        if (inbound.empty()) return StepResult::Pending;

        PacketBuf frame = std::move(inbound.front());
        inbound.erase(inbound.begin());

        uint32_t ip_len = 0;
        const uint8_t* ip = StripL2(frame.data(), (uint32_t)frame.size(), ip_len);
        if (!ip) return StepResult::Pending;

        // Build the listen match.  Prefer the runtime flow key (which knows
        // this session's actual destination port) over the compile-time
        // fallback in step.match, so multi-session scripts with different
        // listen ports per session match correctly.
        FlowMatch lm = step.match;
        if (const FlowKey* k = CurrentKey()) {
            lm.listen   = true;
            lm.proto    = k->proto;
            lm.dst_port = k->dst_port;
        }

        if (!lm.Matches(ip, ip_len)) {
            inbound.insert(inbound.begin(), std::move(frame));
            return StepResult::Pending;
        }

        ParsedFlow f = ParseIP(ip, ip_len);
        if (!f.valid) return StepResult::Error;

        if (!InstantiateListener(f)) return StepResult::Error;
        vi->Receive(frame);
        return StepResult::Done;
    }

    case StepKind::Receive: {
        if (inbound.empty()) return StepResult::Pending;

        PacketBuf frame = std::move(inbound.front());
        inbound.erase(inbound.begin());

        uint32_t ip_len = 0;
        const uint8_t* ip = StripL2(frame.data(), (uint32_t)frame.size(), ip_len);
        if (!ip) return StepResult::Pending;

        FlowMatch m = InboundMatch();
        if (!m.Matches(ip, ip_len)) {
            inbound.insert(inbound.begin(), std::move(frame));
            return StepResult::Pending;
        }
        vi->Receive(frame);
        return StepResult::Done;
    }
    }
    return StepResult::Error;
}

//-------------------------------------------------------------------------
// Poll: advance as far as possible
//-------------------------------------------------------------------------
ExecStatus FlowExecutorImpl::Poll()
{
    if (failed) return ExecStatus::Failed;
    if (!started) return ExecStatus::Failed;

    bool progressed = false;

    while (idx < prog->Size()) {
        StepResult r = StepOne();
        if (r == StepResult::Done) {
            ++idx;
            progressed = true;
            continue;
        }
        if (r == StepResult::Error) {
            failed = true;
            return ExecStatus::Failed;
        }
        // Pending: blocked on inbound frame.
        return progressed ? ExecStatus::Running : ExecStatus::Blocked;
    }
    return ExecStatus::Complete;
}

//=========================================================================
// FlowExecutor public API
//=========================================================================

FlowExecutor::FlowExecutor()  { my = new FlowExecutorImpl; }
FlowExecutor::~FlowExecutor() { delete my; }

void FlowExecutor::SetProgram(const FlowProgram& prog) { my->prog = &prog; }
void FlowExecutor::SetVI(VirtualInterface& vi)         { my->vi = &vi; }
void FlowExecutor::SetRole(char role)                  { my->role = role; }
void FlowExecutor::SetPool(ClientPool& pool)           { my->pool = &pool; }
void FlowExecutor::SetListenStack(const char* stk)     { my->listen_stk = stk; }

void FlowExecutor::SetFlowKey(const FlowKey& key)
{
    my->key = key;
    my->have_key = true;
}

void FlowExecutor::SetSink(std::function<void(const PacketBuf&)> sink)
{
    my->sink = std::move(sink);
}

bool FlowExecutor::Start()                       { return my->Start(); }
void FlowExecutor::Feed(const uint8_t* f, uint32_t n) { my->Feed(f, n); }
ExecStatus FlowExecutor::Poll()                  { return my->Poll(); }

bool   FlowExecutor::IsListener() const { return my->is_listener; }
bool   FlowExecutor::Done()       const { return my->prog && my->idx >= my->prog->Size(); }
bool   FlowExecutor::Failed()     const { return my->failed; }
size_t FlowExecutor::StepIndex()  const { return my->idx; }
shared_ptr<EndpointNode> FlowExecutor::Node() const { return my->node; }

//=========================================================================
// ProgramRunnerImpl -- now a thin coupler over two FlowExecutors
//
// The runner wires two executors together in one process: each executor's
// sink pushes into the OTHER executor's Feed().  This reproduces the old
// paired-queue behavior while sharing all step logic with the standalone
// FlowExecutor.
//
// The LISTEN-first ordering requirement is honored by polling the listener
// executor before the connecter each round.
//=========================================================================

class ProgramRunnerImpl {
public:
    ProgramRunnerImpl() = default;

    VirtualInterface* vi_a      = nullptr;
    VirtualInterface* vi_b      = nullptr;
    ClientPool*       pool      = nullptr;
    string            listen_stk = "ip4:tcp";
    unsigned          max_iter  = 1000;
};

//=========================================================================
// ProgramRunner public API
//=========================================================================

ProgramRunner::ProgramRunner()  { my = new ProgramRunnerImpl; }
ProgramRunner::~ProgramRunner() { delete my; }

void ProgramRunner::SetClientVI(VirtualInterface& vi) { my->vi_a = &vi; }
void ProgramRunner::SetServerVI(VirtualInterface& vi) { my->vi_b = &vi; }
void ProgramRunner::SetClientPool(ClientPool& pool)   { my->pool = &pool; }
void ProgramRunner::SetServerStack(const char* stk)   { my->listen_stk = stk; }
void ProgramRunner::SetMaxIter(unsigned n)            { my->max_iter = n; }

//-------------------------------------------------------------------------
// RunFlow: couple two standalone FlowExecutors
//
// Each executor's sink feeds the other executor.  We poll the listener
// first each round so it is primed before the connecter's frames arrive.
//-------------------------------------------------------------------------
bool ProgramRunner::RunFlow(
    const FlowProgram& a_prog,
    const FlowProgram& b_prog)
{
    ProgramRunnerImpl* m = my;
    if (!m->vi_a || !m->vi_b || !m->pool)
        return false;

    FlowExecutor ea, eb;

    ea.SetProgram(a_prog); ea.SetVI(*m->vi_a); ea.SetRole('a');
    eb.SetProgram(b_prog); eb.SetVI(*m->vi_b); eb.SetRole('b');

    ea.SetPool(*m->pool);  ea.SetListenStack(m->listen_stk.c_str());
    eb.SetPool(*m->pool);  eb.SetListenStack(m->listen_stk.c_str());

    // Wire the sinks: what a sends, b receives; what b sends, a receives.
    ea.SetSink([&eb](const PacketBuf& f){ eb.Feed(f); });
    eb.SetSink([&ea](const PacketBuf& f){ ea.Feed(f); });

    if (!ea.Start() || !eb.Start())
        return false;

    // Listener-first ordering.
    FlowExecutor* first  = &ea;
    FlowExecutor* second = &eb;
    if (eb.IsListener() && !ea.IsListener()) {
        first  = &eb;
        second = &ea;
    }

    unsigned iter = 0;
    while ((!ea.Done() || !eb.Done()) && iter < m->max_iter) {
        ++iter;

        ExecStatus s1 = first->Poll();
        ExecStatus s2 = second->Poll();

        if (s1 == ExecStatus::Failed || s2 == ExecStatus::Failed) {
            fprintf(stderr, "runner: executor failed (a=%zu b=%zu)\n",
                    ea.StepIndex(), eb.StepIndex());
            break;
        }

        // If both are blocked and nothing is in flight, we are stuck.
        if (s1 == ExecStatus::Blocked && s2 == ExecStatus::Blocked
            && !ea.Done() && !eb.Done())
        {
            if (iter >= m->max_iter - 1) {
                fprintf(stderr, "runner stuck: a=%zu b=%zu\n",
                        ea.StepIndex(), eb.StepIndex());
                break;
            }
        }
    }

    bool ok = ea.Done() && eb.Done();

    m->vi_a->Detach();
    m->vi_b->Detach();

    return ok;
}

//=========================================================================
// MultiRunnerImpl
//
// Runs every session of a MultiProgram as an independent pair of
// FlowExecutors, honoring per-session activation ordinals.
//
// A "global clock" counts rounds.  A session becomes active once the clock
// reaches its activation ordinal.  Active sessions are advanced round-robin
// each iteration; frames produced by one executor are pumped into its peer
// within the same session (sessions never exchange frames with each other).
//=========================================================================

struct SessionBinding {
    VirtualInterface* vi_a = nullptr;
    VirtualInterface* vi_b = nullptr;
    ClientPool*       pool = nullptr;
};

class MultiRunnerImpl {
public:
    std::map<string, SessionBinding> bindings;
    string   listen_stk = "ip4:tcp";
    unsigned max_iter   = 5000;
};

MultiRunner::MultiRunner()  { my = new MultiRunnerImpl; }
MultiRunner::~MultiRunner() { delete my; }

void MultiRunner::Bind(const string& session,
                       VirtualInterface& vi_a,
                       VirtualInterface& vi_b,
                       ClientPool& pool)
{
    SessionBinding b;
    b.vi_a = &vi_a; b.vi_b = &vi_b; b.pool = &pool;
    my->bindings[session] = b;
}

void MultiRunner::SetListenStack(const char* stk) { my->listen_stk = stk; }
void MultiRunner::SetMaxIter(unsigned n)          { my->max_iter = n; }

bool MultiRunner::Run(const MultiProgram& prog)
{
    // Per-session runtime state.
    struct Live {
        const SessionProgram* sp = nullptr;
        SessionBinding        bind;
        FlowExecutor          ea, eb;
        bool                  started = false;
        bool                  ok      = false;
    };

    // std::deque keeps FlowExecutor (non-movable) addresses stable.
    std::deque<Live> lives;
    for (const auto& sp : prog.sessions) {
        auto it = my->bindings.find(sp.name);
        if (it == my->bindings.end()) {
            fprintf(stderr, "MultiRunner: no binding for session \"%s\"\n",
                    sp.name.c_str());
            return false;
        }
        lives.emplace_back();
        Live& lv = lives.back();
        lv.sp   = &sp;
        lv.bind = it->second;
    }

    unsigned clock = 0;
    bool all_ok = true;

    while (clock < my->max_iter) {
        bool any_active = false;
        bool any_incomplete = false;

        for (Live& lv : lives) {
            // Activate when the clock reaches the session's ordinal.
            if (!lv.started && clock >= lv.sp->activation) {
                lv.ea.SetProgram(lv.sp->a_prog);
                lv.ea.SetVI(*lv.bind.vi_a);
                lv.ea.SetRole('a');
                lv.ea.SetPool(*lv.bind.pool);
                lv.ea.SetListenStack(my->listen_stk.c_str());

                lv.eb.SetProgram(lv.sp->b_prog);
                lv.eb.SetVI(*lv.bind.vi_b);
                lv.eb.SetRole('b');
                lv.eb.SetPool(*lv.bind.pool);
                lv.eb.SetListenStack(my->listen_stk.c_str());

                FlowExecutor* pa = &lv.ea;
                FlowExecutor* pb = &lv.eb;
                lv.ea.SetSink([pb](const PacketBuf& f){ pb->Feed(f); });
                lv.eb.SetSink([pa](const PacketBuf& f){ pa->Feed(f); });

                lv.ea.Start();
                lv.eb.Start();
                lv.started = true;
            }

            if (!lv.started) { any_incomplete = true; continue; }

            bool done = lv.ea.Done() && lv.eb.Done();
            if (done) {
                if (!lv.ok) lv.ok = true;   // mark complete once
                continue;
            }
            any_incomplete = true;
            any_active = true;

            // Advance this session: listener-first.
            FlowExecutor* first  = &lv.ea;
            FlowExecutor* second = &lv.eb;
            if (lv.eb.IsListener() && !lv.ea.IsListener()) {
                first = &lv.eb; second = &lv.ea;
            }
            first->Poll();
            second->Poll();
        }

        ++clock;

        if (!any_incomplete) break;   // all sessions complete
        (void)any_active;
    }

    // Final status + detach.
    for (Live& lv : lives) {
        bool done = lv.started && lv.ea.Done() && lv.eb.Done();
        if (!done) all_ok = false;
        if (lv.bind.vi_a) lv.bind.vi_a->Detach();
        if (lv.bind.vi_b) lv.bind.vi_b->Detach();
    }

    return all_ok;
}
