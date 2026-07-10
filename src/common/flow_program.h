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
// FlowProgram, ProgramCompiler, ProgramRunner
//
// Overview
// --------
// An abcip script describes a bidirectional exchange in terms of two
// logical endpoints: "a" (client/initiator) and "b" (server/responder).
// Each command names the sender:
//
//   a(syn)         -- a sends a SYN
//   b(syn,ack)     -- b responds with SYN-ACK
//   a(ack)         -- a sends ACK
//   a(ack,len=512) -- a sends data
//   b(ack)         -- b acknowledges
//   a(fin,ack)     -- a initiates close
//   b(fin,ack)     -- b responds
//   a(ack)         -- a completes close
//
// This module compiles such a script into two fully independent programs
// -- one for the "a" side and one for the "b" side.  The two programs
// share no state whatsoever: each is a standalone list of SEND / RECEIVE /
// LISTEN steps that a FlowExecutor can run on its own.
//
// Compilation
// -----------
// ProgramCompiler::Compile(script) walks the script once and applies a
// single symmetric rule.  For every command, the SEND goes into the
// sending side's program and a matching RECEIVE goes into the other
// side's program:
//
//   a(X):  program A gets SEND(X)      (a transmits X)
//          program B gets RECEIVE(X)   (b blocks until it receives X)
//
//   b(Y):  program B gets SEND(Y)      (b transmits Y)
//          program A gets RECEIVE(Y)   (a blocks until it receives Y)
//
// Thus on the B side, every "a()" in the script becomes a B:RECEIVE that
// blocks until the corresponding packet (or state change) arrives or the
// caller times out, and every "b()" becomes a B:SEND that produces and
// transmits packets.  The A side is the mirror image.  Each SEND on one
// side has exactly one matching RECEIVE on the other, in the same relative
// order, regardless of adjacency -- consecutive sends produce consecutive
// receives.
//
// Connect vs listen
// -----------------
// The side that emits the FIRST command instantiates the flow and is the
// connecter.  The other side is the listener; its first program step is a
// RECEIVE (the receive of the connecter's first send), which the compiler
// marks as a LISTEN step.  A LISTEN matches only proto + destination port
// (it does not know the peer's source IP/port in advance); when it fires,
// the listener's EndpointNode is instantiated from the 5-tuple observed on
// the wire.  Whether "a" or "b" is the connecter depends solely on which
// role emits the first command.
//
// NAT transparency
// ----------------
// The LISTEN step learns the peer's actual source IP and port from the
// arriving frame, not from any pre-shared configuration.  When the
// connecter is behind a NAT, the listener sees the post-NAT source address
// and responds to it correctly.
//
// Independence
// ------------
// Because the two programs share no state, you can run either one alone
// (see FlowExecutor): drive just "a" against a real server, just "b" as a
// standalone listener, or both together (see ProgramRunner, which simply
// pumps frames between two FlowExecutors).
//
// Yield / synchronization
// -----------------------
// Within a FlowExecutor, SEND steps are non-blocking.  RECEIVE and LISTEN
// steps block: Poll() returns ExecStatus::Blocked until a matching frame is
// delivered via Feed().  Nothing is shared between executors; the only
// coupling is whatever frames the caller chooses to pump from one side's
// sink into the other side's Feed().
//
// FlowMatch -- frame matching for RECEIVE / LISTEN steps
// ------------------------------------------------------
// A FlowMatch specifies which fields of the arriving frame must match.
// Fields set to "don't care" (zero / empty) are not checked.
//
//   LISTEN match:  proto and destination port must match.
//                  src_ip, src_port, dst_ip are don't-care.
//   RECEIVE match: the full 5-tuple must match, derived at run time from
//                  the executor's flow key and its connect/listen role
//                  (a connecter expects reversed src/dst; a listener
//                  expects the canonical direction).
//
// Usage
// -----
//   // Compile the script
//   FlowProgram a_prog, b_prog;
//   ProgramCompiler compiler;
//   compiler.Compile("a(syn)\nb(syn,ack)\na(ack)\n", a_prog, b_prog);
//
//   // Set up infrastructure
//   VirtualInterface vi_client, vi_server;
//   // ... configure VIs ...
//   ClientPool pool;
//   // ... configure pool ...
//
//   // Run one client flow against the server
//   ProgramRunner runner;
//   runner.SetClientVI(vi_client);
//   runner.SetServerVI(vi_server);
//   runner.SetClientPool(pool);
//   runner.RunFlow(client_prog, server_prog);
//
//   // Run all flows from the pool
//   while (pool.Next()) {
//       runner.RunFlow(client_prog, server_prog);
//   }
//-------------------------------------------------------------------------

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "client_pool.h"

using PacketBuf = std::vector<uint8_t>;

class VirtualInterface;

//=========================================================================
// FlowMatch: criteria for matching a wire frame to a RECEIVE or LISTEN step
//=========================================================================

struct FlowMatch {
    // Zero / empty means "don't care" for that field.
    uint32_t src_ip   = 0;
    uint32_t dst_ip   = 0;
    uint8_t  proto    = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    // True if this is a LISTEN match (only proto + dst_port are checked).
    bool listen = false;

    // Test whether a wire frame (raw IP bytes, no L2) matches this spec.
    // Parses the IP header (v4 or v6) and TCP/UDP header.
    // Returns true if all non-zero fields match.
    bool Matches(const uint8_t* ip, uint32_t len) const;
};

//=========================================================================
// StepKind, StepResult
//=========================================================================

enum class StepKind {
    Send,     // generate and transmit a packet
    Receive,  // wait for a packet matching a known 5-tuple
    Listen,   // wait for any packet matching proto+dst_port (server first step)
};

enum class StepResult {
    Done,     // step completed
    Pending,  // step not yet complete (blocking on receive)
    Error,    // unrecoverable error
};

//=========================================================================
// FlowStep: one step in a compiled FlowProgram
//=========================================================================

struct FlowStep {
    StepKind    kind;
    std::string opts;       // for Send: the abcip option string ("syn", "ack,len=64")
    FlowMatch   match;      // for Receive/Listen: the frame filter
};

//=========================================================================
// FlowProgram: a compiled sequence of steps for one side of the exchange
//=========================================================================

class FlowProgram {
public:
    void AddStep(FlowStep step);
    void Clear();

    const FlowStep& operator[](size_t i) const { return steps[i]; }
    size_t          Size()               const { return steps.size(); }

    // Stamp the given dst_port onto every LISTEN step.  Used to apply the
    // listen port derived from the script's c() config to the listener match.
    void SetListenPort(uint16_t port) {
        for (FlowStep& s : steps)
            if (s.kind == StepKind::Listen) s.match.dst_port = port;
    }

    // Ports for THIS side of the flow, derived from the script's c() command
    // by the compiler.  For the connecting side these are the source and
    // destination ports the connecter uses on the wire; the destination port
    // is what a ClientPool should assign so the pool never hardcodes it.
    // 0 means "unset" (the script gave no c() port for that role).
    uint16_t SrcPort() const { return src_port; }
    uint16_t DstPort() const { return dst_port; }
    void SetSrcPort(uint16_t p) { src_port = p; }
    void SetDstPort(uint16_t p) { dst_port = p; }

    // Human-readable dump for debugging.
    void Dump() const;

private:
    std::vector<FlowStep> steps;
    uint16_t src_port = 0;   // this side's source port (from c())
    uint16_t dst_port = 0;   // this side's destination port (from c())
};

//=========================================================================
// ProgramCompiler: parses an abcip script and produces two FlowPrograms
//=========================================================================

class ProgramCompiler {
public:
    // Parse script (newline-separated a()/b()/c()/d() commands) and fill
    // client_out and server_out with the corresponding steps.
    //
    // The listen port is NOT a parameter -- it comes ONLY from the script's
    // c() command.  c(b=N) sets role b's port; c(a=N) sets role a's port.
    // The listener matches on the LISTENING role's port:
    //   - if a connects, b listens  => listen port = c(b=...)
    //   - if b connects, a listens  => listen port = c(a=...)
    // With no c() port, the LISTEN step matches on proto only (wildcard).
    //
    // proto: IPPROTO_TCP (default) or IPPROTO_UDP.
    //
    // Returns true on success.
    bool Compile(const std::string& script,
                 FlowProgram& client_out,
                 FlowProgram& server_out,
                 uint8_t  proto = 6);
};

//=========================================================================
// ExecStatus: the state of a FlowExecutor after Poll()
//=========================================================================

enum class ExecStatus {
    Running,   // steps remain and progress was made
    Blocked,   // waiting for an inbound frame (Feed one, then Poll again)
    Complete,  // program finished successfully
    Failed,    // a step returned an error
};

//=========================================================================
// FlowExecutor: runs ONE FlowProgram standalone against an external
// frame source and sink
//=========================================================================
//
// A FlowExecutor drives a single side of a compiled exchange -- the "a"
// program OR the "b" program -- with no knowledge of, or dependency on,
// the other side.  This is what makes each program independently runnable:
// you can turn on just "a", just "b", or both.
//
//   SEND steps    -> frames are stamped by the VI and handed to the sink
//                    (a callback and/or the VI's bound MbufPolicy).
//   RECEIVE/LISTEN -> frames are consumed from an inbound buffer that the
//                    caller fills via Feed().
//
// The peer on the other end of the sink/feed may be another FlowExecutor
// in the same process (see ProgramRunner), another abcip process, or a
// real network stack -- possibly through a NAT.
//
// Lifecycle
// ---------
//   FlowExecutor ex;
//   ex.SetProgram(prog);
//   ex.SetVI(vi);
//   ex.SetRole('a');            // or 'b'
//   ex.SetPool(pool);           // connecter: node built from pool
//   ex.SetListenStack("ip4:tcp"); // listener: node built lazily from wire
//   ex.SetSink([&](const PacketBuf& f){ /* send f to the wire */ });
//
//   ex.Start();                 // classify connect/listen; eager-create
//                               //   the connecter's node
//   for (;;) {
//       ExecStatus s = ex.Poll();          // advance as far as possible
//       if (s == ExecStatus::Complete) break;
//       if (s == ExecStatus::Failed)   { ...; break; }
//       if (s == ExecStatus::Blocked) {
//           PacketBuf f = read_from_wire();  // blocking or polled
//           ex.Feed(f.data(), f.size());
//       }
//   }
//
// Connect vs listen
// -----------------
// Determined from the program's first step: a program that begins with
// LISTEN is the listener; otherwise it is the connecter.  The connecter's
// EndpointNode is created eagerly in Start() from the pool (using this
// executor's role).  The listener's node is created lazily when its LISTEN
// step fires, configured from the 5-tuple observed on the wire (NAT-safe).
//
// Inbound matching
// ----------------
// RECEIVE steps match arriving frames by 5-tuple.  The executor derives
// the expected inbound tuple from the flow key (SetFlowKey, or the pool's
// current key) and this side's connect/listen role.  Frames that do not
// match are left in the inbound buffer (they may belong to another flow).
//=========================================================================

class FlowExecutor {
public:
    FlowExecutor();
    ~FlowExecutor();

    FlowExecutor(const FlowExecutor&) = delete;
    FlowExecutor& operator=(const FlowExecutor&) = delete;

    // Program and interface (borrowed; must outlive the executor).
    void SetProgram(const FlowProgram& prog);
    void SetVI(VirtualInterface& vi);

    // This side's role: 'a' or 'b'.
    void SetRole(char role);

    // Connecter node source.  The pool's Current() key is used both to
    // build the connecter node and to derive inbound match tuples.
    void SetPool(ClientPool& pool);

    // Explicit flow key (alternative to SetPool for inbound matching when
    // this executor is a listener with no pool).  If SetPool was called,
    // the pool's Current() takes precedence.
    void SetFlowKey(const FlowKey& key);

    // Stack for lazily-created listener nodes (default "ip4:tcp").
    void SetListenStack(const char* stk);

    // Flow configuration from the script's c() commands (e.g. "b=21"),
    // applied to this executor's node(s) via EndpointNode::Configure().
    void SetConfig(const std::string& config);

    // Outbound sink: invoked once per frame this executor sends.
    // If not set, sends still go to the VI's bound MbufPolicy (if any).
    void SetSink(std::function<void(const PacketBuf&)> sink);

    // Prepare to run: classify connect/listen, eager-create the connecter
    // node, reset the step index.  Returns false on misconfiguration.
    bool Start();

    // Deliver one inbound wire frame (full Ethernet frame).  Buffered until
    // a RECEIVE/LISTEN step consumes it.
    void Feed(const uint8_t* frame, uint32_t len);
    void Feed(const PacketBuf& frame) { Feed(frame.data(), (uint32_t)frame.size()); }

    // Advance the program as far as possible without new input.
    // Returns the resulting status.
    ExecStatus Poll();

    // Advance until exactly one scripted SEND completes (satisfying any
    // preceding RECEIVE/LISTEN steps first).  Returns Running if a send was
    // emitted, Blocked if stalled on a receive, Complete if the program is
    // finished, Failed on error.  Used by TimelineRunner for fine-grained,
    // script-ordered cross-session scheduling.
    ExecStatus AdvanceOneSend();

    // Emit an unscripted keep-alive frame (e.g. "ack") on the current TCP
    // state without advancing the program.  Returns true if a frame was
    // produced.  Used to keep an idle session's peer from timing out.
    bool EmitKeepAlive(const std::string& opts);

    // Convenience queries.
    bool IsListener() const;
    bool Done()       const;
    bool Failed()     const;
    size_t StepIndex() const;

    // The lazily- or eagerly-created node (nullptr before Start / LISTEN).
    std::shared_ptr<EndpointNode> Node() const;

private:
    class FlowExecutorImpl* my;
};

//=========================================================================
// Multi-session compilation
//
// An abcip script may describe more than one connection.  Commands can be
// prefixed with a session context name, and the d() (define) command starts
// or resets a session's protocol stack:
//
//   d(eth:ip4:tcp)          -- define the default session's stack
//   a(syn) b(syn,ack) ...   -- default session commands
//   ftp-data:d(eth:ip4:tcp) -- define a second session named "ftp-data"
//   ftp-data:a(syn) ...     -- ftp-data session commands
//
// Unprefixed commands belong to the "default" session.  Each distinct
// session name compiles to its OWN independent (a, b) FlowProgram pair --
// exactly like a standalone single-session compile, with no state shared
// between sessions.
//
// Synchronous interleaving
// ------------------------
// Sessions run concurrently.  A session that first appears partway through
// the script (e.g. an ftp-data transfer opened in the middle of an ftp
// control session) does not begin executing until that point is reached.
// Each SessionProgram records its "activation ordinal" -- the global
// command index at which its first command appears -- so a runner can defer
// starting it until the enclosing session has progressed that far.
//=========================================================================

// A Barrier marks a point in a session's execution where it must pause and
// wait for a named sub-session to run to completion before proceeding.
//
// When a sub-session (e.g. "ftp-data") first appears partway through a
// parent session's command stream, the parent's execution splits: the
// commands before the sub-session, then a barrier, then the commands after.
//
// a_index / b_index are the step indices in the parent's a-side and b-side
// programs at which the barrier takes effect.  The parent may not advance
// its a-side past a_index (or b-side past b_index) until the sub-session
// named `child` reports Complete.
//
// Because the parent's a() and b() commands land in different programs, a
// single insertion point in the script corresponds to a boundary in each of
// the two programs -- hence separate a_index and b_index.
struct Barrier {
    std::string child;    // sub-session that must complete first
    size_t      a_index;  // parent a-side may not pass this step index
    size_t      b_index;  // parent b-side may not pass this step index
};

struct SessionProgram {
    std::string name;          // "default", "ftp-data", ...
    std::string stack;         // stack from d(); empty => runner default
    FlowProgram a_prog;        // "a"-side program for this session
    FlowProgram b_prog;        // "b"-side program for this session
    unsigned    activation = 0;// global command index of first command

    // Flow configuration from c() commands, e.g. "b=21" or "a=10.0.0.1,a=20".
    // Applied to this session's nodes via EndpointNode::Configure().  The
    // a=/b= keys map to src/dst per the node's role (see Configure()).
    std::string config;

    // TCP ports for each role, parsed from c() (0 => unset).  Used to derive
    // the LISTEN match port from the SCRIPT rather than a hardcoded default:
    // the listening role's port is what the connecter targets as dst_port.
    uint16_t a_port = 0;
    uint16_t b_port = 0;

    // Barriers where this (parent) session must wait for a sub-session.
    // Ordered by step index.
    std::vector<Barrier> barriers;

    // Convenience: does this session's a-side (or b-side) connect?
    bool AConnects() const
    { return a_prog.Size() && a_prog[0].kind != StepKind::Listen; }
    bool BConnects() const
    { return b_prog.Size() && b_prog[0].kind != StepKind::Listen; }

    // The port the listener must match on: the LISTENING role's port.
    // If a connects, b listens => b_port; if b connects, a listens => a_port.
    uint16_t ListenPort() const
    { return AConnects() ? b_port : a_port; }
};

// A TimelineEntry is one scripted a()/b() command, tagged with its session,
// in exact script order.  The global schedule is the ordered list of these
// entries -- it IS the execution order the runner must reproduce.
//
//   session: which session the command belongs to
//   role:    'a' if the command was a(...), 'b' if b(...)
//
// role indicates which SIDE of the session performs the scripted SEND for
// this entry: an a() command is an a-side send (and a b-side receive); a
// b() command is a b-side send (and an a-side receive).
struct TimelineEntry {
    std::string session;
    char        role;    // 'a' or 'b'
};

class MultiProgram {
public:
    // Sessions in order of first appearance.
    std::vector<SessionProgram> sessions;

    // Global execution schedule: every scripted a()/b() command, tagged
    // with its session, in exact script line order.  A TimelineRunner walks
    // this list to reproduce cross-session interleaving precisely.
    std::vector<TimelineEntry> timeline;

    // Find a session by name (nullptr if absent).
    SessionProgram*       Find(const std::string& name);
    const SessionProgram* Find(const std::string& name) const;

    // Number of distinct sessions.
    size_t Size() const { return sessions.size(); }

    // Human-readable dump of every session's programs and the timeline.
    void Dump() const;
};

class MultiCompiler {
public:
    // Compile a (possibly multi-session) script into a MultiProgram.
    //
    // Each session's listen port comes ONLY from its own c() command; there
    // is no listen_port parameter.  Per session: if a connects, the listen
    // port is c(b=...); if b connects, it is c(a=...).  Sessions without a
    // c() port compile their LISTEN step as a proto-only (wildcard) match.
    //
    // Session semantics:
    //   - A d()/define command sets that session's stack and (re)starts it.
    //   - A c()/config command sets that session's flow ports (and other
    //     per-role options applied to nodes via Configure()).
    //   - a()/b() commands are grouped by context and compiled with the
    //     same symmetric rule used by ProgramCompiler.
    //   - The first a()/b() in each session determines connect/listen for
    //     that session independently.
    //
    // Returns true on success.
    bool Compile(const std::string& script,
                 MultiProgram& out,
                 uint8_t  proto = 6);
};

//=========================================================================
// ProgramRunner: executes an "a"-side and "b"-side program pair
// co-operatively, with no assumption about which side connects or listens
//=========================================================================
//
// The runner treats the two programs symmetrically.  It inspects each
// program's first step to determine which side connects (first step is
// SEND) and which side listens (first step is LISTEN).  The LISTEN-first
// program is stepped FIRST in each iteration so the listener is primed
// before the connect side's frames are processed.
//
// The two VirtualInterfaces are still named "client" and "server" in the
// API for continuity, but they map to the "a" side and "b" side of the
// script respectively -- either one may be the connecter or the listener.
//
//   SetClientVI(vi)  ->  the "a"-side interface
//   SetServerVI(vi)  ->  the "b"-side interface
//
// Node creation:
//   - The connecting side's node is created eagerly from the ClientPool
//     (with the connecting side's role, "a" or "b").
//   - The listening side's node is created lazily when its LISTEN step
//     fires, configured from the 5-tuple learned off the wire (NAT-safe).
//=========================================================================

class ProgramRunner {
public:
    ProgramRunner();
    ~ProgramRunner();

    // Supply the long-lived VirtualInterfaces (borrowed, not owned).
    //   SetClientVI = the "a"-side interface
    //   SetServerVI = the "b"-side interface
    void SetClientVI(VirtualInterface& vi);
    void SetServerVI(VirtualInterface& vi);

    // Supply the ClientPool.  The runner calls pool.Current() and
    // pool.CreateNodeAs() to obtain the connecting side's EndpointNode.
    // The runner does NOT advance the pool; the caller does.
    void SetClientPool(ClientPool& pool);

    // Stack string for lazily-created listener nodes (default "ip4:tcp").
    void SetServerStack(const char* stk = "ip4:tcp");

    // Execute one complete flow using the current pool position.
    //
    // client_prog is the "a"-side program, server_prog the "b"-side.
    // The runner determines connect/listen roles from the programs
    // themselves, primes the listener first, and drives both to
    // completion.
    //
    // Returns true if both programs completed without error.
    bool RunFlow(const FlowProgram& client_prog,
                 const FlowProgram& server_prog);

    // Maximum iterations before declaring a stuck/timeout.  Default: 1000.
    void SetMaxIter(unsigned n);

private:
    class ProgramRunnerImpl* my;
};

//=========================================================================
// MultiRunner: executes all sessions of a MultiProgram
//=========================================================================
//
// Each session in the MultiProgram is run as an independent (a, b) pair of
// FlowExecutors, exactly as ProgramRunner does for a single session.  The
// sessions share no state.
//
// Activation ordering
// -------------------
// A session is not started until the global step clock reaches its
// activation ordinal.  This lets a session that appears partway through the
// script (an ftp-data transfer opened mid-control) begin only after the
// enclosing session has advanced to that point.  Once started, sessions run
// concurrently: the runner advances every active session each round until
// all are complete.
//
// Interfaces and pool
// -------------------
// The caller provides, per session, an "a"-side VI and a "b"-side VI and a
// flow key (via a ClientPool positioned at the session's flow).  For the
// demo/common case, a single shared pool and VI pair can be reused if the
// sessions do not overlap on the wire; distinct sessions that run truly
// concurrently need distinct VIs / flow keys.
//
// This runner focuses on correct compilation and activation semantics; the
// per-session wiring mirrors ProgramRunner::RunFlow.
//=========================================================================

class MultiRunner {
public:
    MultiRunner();
    ~MultiRunner();

    // Register the interfaces and pool to use for a given session name.
    // Must be called for every session in the MultiProgram before Run().
    // The VIs and pool are borrowed (not owned) and must outlive the run.
    void Bind(const std::string& session,
              VirtualInterface& vi_a,
              VirtualInterface& vi_b,
              ClientPool&       pool);

    // Stack for lazily-created listener nodes (default "ip4:tcp").
    void SetListenStack(const char* stk);

    // Maximum total iterations before declaring stuck.  Default: 5000.
    void SetMaxIter(unsigned n);

    // Run every session of prog, honoring activation ordinals.
    // Returns true if all sessions completed successfully.
    bool Run(const MultiProgram& prog);

private:
    class MultiRunnerImpl* my;
};

//=========================================================================
// TimelineRunner: script-ordered, fine-grained cross-session scheduling
//=========================================================================
//
// Where MultiRunner activates whole sessions and lets them run
// concurrently (with coarse barriers), TimelineRunner reproduces the EXACT
// script line order across sessions.  It walks the MultiProgram's global
// timeline -- one entry per scripted a()/b() command, in script order --
// and executes each command on its session before moving to the next.
//
// This is what lets a control session yield mid-stream to a data transfer
// and resume only after a specific data command, or interleave a single
// control command between two data commands, exactly as written:
//
//   ftp-data:a(syn)
//   ftp-data:b(syn,ack)
//   ftp-data:a(ack)
//   ftp-control:a(fin,ack)     <- one control command, mid-data
//   ftp-data:a(psh,len=1024)
//   ftp-data:b(fin,ack)
//   ftp-control:b(ack,pay=...)
//   ftp-data:a(fin,ack)
//   ftp-data:b(ack)
//
// Each session still runs as an independent pair of FlowExecutors with no
// shared state; the timeline only dictates the ORDER in which their
// scripted sends fire.
//
// Keep-alive
// ----------
// While the timeline is stalled waiting for a frame (e.g. a data RECEIVE
// that the peer has not sent yet), a session marked for keep-alive emits
// periodic unscripted ACKs so its peer does not time out during a long or
// stalled child transfer.  Enable per session with SetKeepAlive().
//=========================================================================

class TimelineRunner {
public:
    TimelineRunner();
    ~TimelineRunner();

    // Register interfaces + pool for a session (borrowed, must outlive Run).
    void Bind(const std::string& session,
              VirtualInterface& vi_a,
              VirtualInterface& vi_b,
              ClientPool&       pool);

    // Enable automatic keep-alive on a session.  While the timeline is
    // blocked, this session emits `opts` (default "ack") from the given
    // side every `idle_threshold` stalled rounds.
    //   side: 'a' or 'b' -- which side sends the keep-alive
    void SetKeepAlive(const std::string& session,
                      char side = 'a',
                      const std::string& opts = "ack",
                      unsigned idle_threshold = 4);

    void SetListenStack(const char* stk);
    void SetMaxIter(unsigned n);   // default 20000

    // Execute the global timeline.  Returns true if every scripted command
    // ran and all sessions completed.
    bool Run(const MultiProgram& prog);

private:
    class TimelineRunnerImpl* my;
};
