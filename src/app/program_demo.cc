//--------------------------------------------------------------------- SOL
// program_demo.cc -- demonstrates ProgramCompiler and ProgramRunner
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include "client_pool.h"
#include "flow_program.h"
#include "virtual_interface.h"

static void print_sep(const char* label) {
    printf("\n=== %s ===\n", label);
}

//=========================================================================
// Demo 1: Compile a script and show the two resulting programs
//=========================================================================
static void demo_compile()
{
    print_sep("Demo 1: Compile a(syn) b(syn,ack) a(ack) a(ack,len=64) b(ack) a(fin,ack) b(fin,ack) a(ack)");

    const char* script =
        "c(b=80)\n"
        "a(syn)\n"
        "b(syn,ack)\n"
        "a(ack)\n"
        "a(ack,len=64)\n"
        "b(ack)\n"
        "a(fin,ack)\n"
        "b(fin,ack)\n"
        "a(ack)\n";

    FlowProgram client_prog, server_prog;
    ProgramCompiler compiler;
    bool ok = compiler.Compile(script, client_prog, server_prog);
    printf("Compile: %s\n", ok ? "ok" : "FAILED");

    printf("\nClient program (%zu steps):\n", client_prog.Size());
    client_prog.Dump();

    printf("\nServer program (%zu steps):\n", server_prog.Size());
    server_prog.Dump();
}

//=========================================================================
// Demo 2: Run 3 flows from a ClientPool against a listening server
//=========================================================================
static void demo_run()
{
    print_sep("Demo 2: Run 3 TCP handshakes via ProgramRunner");

    const char* script =
        "c(b=80)\n"
        "a(syn)\n"
        "b(syn,ack)\n"
        "a(ack)\n"
        "a(ack,len=32)\n"
        "b(ack)\n"
        "a(fin,ack)\n"
        "b(fin,ack)\n"
        "a(ack)\n";

    FlowProgram client_prog, server_prog;
    ProgramCompiler compiler;
    compiler.Compile(script, client_prog, server_prog);

    // Long-lived VirtualInterfaces
    VirtualInterface vi_client, vi_server;
    vi_client.SetSrcMac("aa:bb:cc:11:11:11");
    vi_client.SetRouterMac("00:de:ad:be:ef:00");
    vi_client.SetVlan(10);
    vi_client.SetIP("10.0.10.1");

    vi_server.SetSrcMac("aa:bb:cc:22:22:22");
    vi_server.SetRouterMac("00:de:ad:be:ef:00");
    vi_server.SetVlan(20);
    vi_server.SetIP("10.0.20.1");

    // ClientPool: 1 IP × 3 ports
    ClientPool pool;
    pool.SetSrcIP("10.0.10.1", 1);
    pool.SetSrcPort(55000, 3);
    pool.SetDstIP("10.0.20.1");
    // dst port now comes from the compiled program (c() command)

    // Runner
    ProgramRunner runner;
    runner.SetClientVI(vi_client);
    runner.SetServerVI(vi_server);
    runner.SetClientPool(pool);
    runner.SetServerStack("ip4:tcp");

    int flow_num = 0;
    while (pool.Next()) {
        ++flow_num;
        printf("\nFlow %d: %s\n", flow_num, pool.Current().ToString().c_str());
        bool ok = runner.RunFlow(client_prog, server_prog);
        printf("  Result: %s\n", ok ? "complete" : "FAILED");
    }
}

//=========================================================================
// Demo 3: Script with only a handshake (no data) -- shortest session
//=========================================================================
static void demo_handshake_only()
{
    print_sep("Demo 3: Handshake only -- compile + run");

    const char* script = "c(b=443)\na(syn)\nb(syn,ack)\na(ack)\n";

    FlowProgram cp, sp;
    ProgramCompiler compiler;
    compiler.Compile(script, cp, sp);

    printf("Client steps:\n"); cp.Dump();
    printf("Server steps:\n"); sp.Dump();

    VirtualInterface vi_c, vi_s;
    vi_c.SetSrcMac("ca:fe:00:00:00:01"); vi_c.SetRouterMac("ca:fe:ff:ff:ff:01");
    vi_c.SetVlan(1); vi_c.SetIP("192.168.1.1");
    vi_s.SetSrcMac("ca:fe:00:00:00:02"); vi_s.SetRouterMac("ca:fe:ff:ff:ff:02");
    vi_s.SetVlan(2); vi_s.SetIP("192.168.1.2");

    ClientPool pool;
    pool.SetSrcIP("192.168.1.1", 1);
    pool.SetSrcPort(60000, 1);
    pool.SetDstIP("192.168.1.2");
    // dst port now comes from the compiled program (c() command)

    ProgramRunner runner;
    runner.SetClientVI(vi_c);
    runner.SetServerVI(vi_s);
    runner.SetClientPool(pool);

    pool.Next();
    bool ok = runner.RunFlow(cp, sp);
    printf("\nHandshake: %s\n", ok ? "complete" : "FAILED");
}


//=========================================================================
// Demo 4: SERVER-INITIATED flow -- b connects, a listens
//
// Script starts with b(syn), so the b-side is the connecter and the
// a-side is the listener. The generalized runner must prime the a-side
// (listener) first, create the b-side node from the pool, and complete
// the handshake -- all without any code change from the a-connects case.
//=========================================================================
static void demo_b_connects()
{
    print_sep("Demo 4: Server-initiated flow (b connects, a listens)");

    const char* script = "c(a=80)\nb(syn)\na(syn,ack)\nb(ack)\n";

    FlowProgram a_prog, b_prog;
    ProgramCompiler compiler;
    compiler.Compile(script, a_prog, b_prog);

    printf("A-side program (listener):\n"); a_prog.Dump();
    printf("B-side program (connecter):\n"); b_prog.Dump();

    VirtualInterface vi_a, vi_b;
    vi_a.SetSrcMac("aa:bb:cc:11:11:11");
    vi_a.SetRouterMac("00:de:ad:be:ef:00");
    vi_a.SetVlan(10); vi_a.SetIP("10.0.10.1");

    vi_b.SetSrcMac("aa:bb:cc:22:22:22");
    vi_b.SetRouterMac("00:de:ad:be:ef:00");
    vi_b.SetVlan(20); vi_b.SetIP("10.0.20.1");

    // Pool represents the connecting side (b). Canonical key is still
    // src=connecter, dst=listener.
    ClientPool pool;
    pool.SetSrcIP("10.0.20.1", 1);   // b connects from here
    pool.SetSrcPort(40000, 2);
    pool.SetDstIP("10.0.10.1");       // a listens here
    // dst port now comes from the compiled program (c() command)

    ProgramRunner runner;
    runner.SetClientVI(vi_a);   // a-side
    runner.SetServerVI(vi_b);   // b-side
    runner.SetClientPool(pool);

    int n = 0;
    while (pool.Next()) {
        ++n;
        printf("\nFlow %d: %s\n", n, pool.Current().ToString().c_str());
        bool ok = runner.RunFlow(a_prog, b_prog);
        printf("  Result: %s\n", ok ? "complete" : "FAILED");
    }
}


//=========================================================================
// Demo 5: STANDALONE executors -- run "a" and "b" independently
//
// Each side is a separate FlowExecutor.  Neither knows about the other.
// The caller pumps frames between them by hand -- exactly what you would
// do if "a" ran in one process (or on real hardware) and "b" in another.
//
// This demonstrates "turn on a, b, or a and b": here we instantiate both
// but drive them through the standalone API with no ProgramRunner.
//=========================================================================
static void demo_standalone()
{
    print_sep("Demo 5: Standalone executors (manual frame pump)");

    const char* script = "c(b=80)\na(syn)\nb(syn,ack)\na(ack)\n";
    FlowProgram a_prog, b_prog;
    ProgramCompiler compiler;
    compiler.Compile(script, a_prog, b_prog);

    VirtualInterface vi_a, vi_b;
    vi_a.SetSrcMac("aa:bb:cc:11:11:11"); vi_a.SetRouterMac("00:de:ad:be:ef:00");
    vi_a.SetVlan(10); vi_a.SetIP("10.0.10.1");
    vi_b.SetSrcMac("aa:bb:cc:22:22:22"); vi_b.SetRouterMac("00:de:ad:be:ef:00");
    vi_b.SetVlan(20); vi_b.SetIP("10.0.20.1");

    ClientPool pool;
    pool.SetSrcIP("10.0.10.1", 1);
    pool.SetSrcPort(55000, 1);
    pool.SetDstIP("10.0.20.1");
    // dst port now comes from the compiled program (c() command)
    pool.Next();

    // Two independent executors.  Their sinks push into simple queues that
    // the caller drains -- no direct coupling between the executors.
    std::vector<PacketBuf> a_out, b_out;

    FlowExecutor ex_a, ex_b;
    ex_a.SetProgram(a_prog); ex_a.SetVI(vi_a); ex_a.SetRole('a');
    ex_a.SetPool(pool);      ex_a.SetListenStack("ip4:tcp");
    ex_a.SetSink([&](const PacketBuf& f){ a_out.push_back(f); });

    ex_b.SetProgram(b_prog); ex_b.SetVI(vi_b); ex_b.SetRole('b');
    ex_b.SetPool(pool);      ex_b.SetListenStack("ip4:tcp");
    ex_b.SetSink([&](const PacketBuf& f){ b_out.push_back(f); });

    ex_a.Start();
    ex_b.Start();

    printf("  a is %s, b is %s\n",
           ex_a.IsListener() ? "listener" : "connecter",
           ex_b.IsListener() ? "listener" : "connecter");

    int round = 0;
    while ((!ex_a.Done() || !ex_b.Done()) && round < 50) {
        ++round;

        // Poll listener (b) first, then connecter (a).
        ex_b.Poll();
        ex_a.Poll();

        // Manually pump frames between the two independent executors.
        for (auto& f : a_out) { printf("  a -> b (%zu bytes)\n", f.size()); ex_b.Feed(f); }
        a_out.clear();
        for (auto& f : b_out) { printf("  b -> a (%zu bytes)\n", f.size()); ex_a.Feed(f); }
        b_out.clear();
    }

    printf("  a done=%d b done=%d  => %s\n",
           (int)ex_a.Done(), (int)ex_b.Done(),
           (ex_a.Done() && ex_b.Done()) ? "complete" : "FAILED");
}

int main()
{
    demo_compile();
    demo_run();
    demo_handshake_only();
    demo_b_connects();
    demo_standalone();
    printf("\nAll program demos complete.\n");
    return 0;
}
