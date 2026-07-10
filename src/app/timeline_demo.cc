//--------------------------------------------------------------------- SOL
// timeline_demo.cc -- fine-grained script-ordered cross-session scheduling
//
// Demonstrates TimelineRunner reproducing exact script line order across
// an ftp-control and ftp-data session, including a control command yielded
// to a data transfer, and interleaved single commands, plus keep-alive.
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include "client_pool.h"
#include "flow_program.h"
#include "virtual_interface.h"

static void sep(const char* s) { printf("\n=== %s ===\n", s); }

static void setup_vi(VirtualInterface& vi, const char* mac, const char* ip,
                     uint16_t vlan)
{
    vi.SetSrcMac(mac);
    vi.SetRouterMac("00:de:ad:be:ef:00");
    vi.SetVlan(vlan);
    vi.SetIP(ip);
}

//=========================================================================
// Ordering 1: data transfer completes, THEN control resumes with 226
//=========================================================================
static void demo_yield_then_resume()
{
    sep("Ordering 1: ftp-data completes, then ftp-control resumes (226)");

    const char* script =
        "ftp-control:d(ip4:tcp)\n"
        "ftp-control:c(b=20)\n"
        "ftp-control:a(syn)\n"
        "ftp-control:b(syn,ack)\n"
        "ftp-control:a(ack)\n"
        "ftp-control:a(ack,len=16)\n"       // PASV
        "ftp-control:b(ack,len=48)\n"       // 227 Entering Passive Mode
        "ftp-data:d(ip4:tcp)\n"
        "ftp-data:c(b=21)\n"
        "ftp-data:a(syn)\n"                  // data transfer
        "ftp-data:b(syn,ack)\n"
        "ftp-data:a(ack)\n"
        "ftp-data:a(psh,len=1024)\n"
        "ftp-data:b(ack)\n"
        "ftp-data:b(fin,ack)\n"
        "ftp-data:a(ack)\n"                  // final ack of b's fin
        "ftp-control:a(ack,pay=\"226 Transfer complete|0D 0A|\")\n"  // RESUME
        "ftp-control:a(fin,ack)\n"
        "ftp-control:b(fin,ack)\n"
        "ftp-control:a(ack)\n";

    MultiProgram mp;
    MultiCompiler mc;
    if (!mc.Compile(script, mp, /*listen_port=*/0)) { printf("compile FAILED\n"); return; }

    printf("Timeline (%zu entries):\n", mp.timeline.size());
    for (size_t i = 0; i < mp.timeline.size(); ++i)
        printf("  [%2zu] %s:%c\n", i, mp.timeline[i].session.c_str(),
               mp.timeline[i].role);

    VirtualInterface c_a, c_b, d_a, d_b;
    setup_vi(c_a, "aa:bb:cc:00:00:01", "10.0.10.1", 10);
    setup_vi(c_b, "aa:bb:cc:00:00:02", "10.0.20.1", 20);
    setup_vi(d_a, "aa:bb:cc:00:00:01", "10.0.10.1", 10);
    setup_vi(d_b, "aa:bb:cc:00:00:02", "10.0.20.1", 20);

    ClientPool c_pool, d_pool;
    c_pool.SetSrcIP("10.0.10.1",1); c_pool.SetSrcPort(50000,1);
    c_pool.SetDstIP("10.0.20.1");   c_pool.SetDstPort(21); c_pool.Next();
    d_pool.SetSrcIP("10.0.10.1",1); d_pool.SetSrcPort(50001,1);
    d_pool.SetDstIP("10.0.20.1");   d_pool.SetDstPort(20); d_pool.Next();

    TimelineRunner tr;
    tr.Bind("ftp-control", c_a, c_b, c_pool);
    tr.Bind("ftp-data",    d_a, d_b, d_pool);

    bool ok = tr.Run(mp);
    printf("Result: %s\n", ok ? "complete in script order" : "FAILED");
}

//=========================================================================
// Ordering 2: interleaved single control commands mid-data + keep-alive
//=========================================================================
static void demo_interleaved()
{
    sep("Ordering 2: interleaved control commands mid-data, with keep-alive");

    const char* script =
        "ftp-data:d(ip4:tcp)\n"
        "ftp-control:d(ip4:tcp)\n"
        "ftp-data:a(syn)\n"
        "ftp-data:b(syn,ack)\n"
        "ftp-data:a(ack)\n"
        "ftp-control:a(syn)\n"               // control handshake interleaved
        "ftp-control:b(syn,ack)\n"
        "ftp-control:a(ack)\n"
        "ftp-control:a(fin,ack)\n"           // one control command mid-data
        "ftp-data:a(psh,len=1024)\n"         // back to data
        "ftp-data:b(fin,ack)\n"
        "ftp-control:b(ack,pay=\"226 Transfer Complete|0d 0a|\")\n"  // control notify
        "ftp-data:a(fin,ack)\n"              // back to data
        "ftp-data:b(ack)\n";

    MultiProgram mp;
    MultiCompiler mc;
    if (!mc.Compile(script, mp, 0)) { printf("compile FAILED\n"); return; }

    printf("Timeline (%zu entries):\n", mp.timeline.size());
    for (size_t i = 0; i < mp.timeline.size(); ++i)
        printf("  [%2zu] %s:%c\n", i, mp.timeline[i].session.c_str(),
               mp.timeline[i].role);

    VirtualInterface c_a, c_b, d_a, d_b;
    setup_vi(c_a, "aa:bb:cc:00:00:01", "10.0.10.1", 10);
    setup_vi(c_b, "aa:bb:cc:00:00:02", "10.0.20.1", 20);
    setup_vi(d_a, "aa:bb:cc:00:00:01", "10.0.10.1", 10);
    setup_vi(d_b, "aa:bb:cc:00:00:02", "10.0.20.1", 20);

    ClientPool c_pool, d_pool;
    c_pool.SetSrcIP("10.0.10.1",1); c_pool.SetSrcPort(50000,1);
    c_pool.SetDstIP("10.0.20.1");   c_pool.SetDstPort(21); c_pool.Next();
    d_pool.SetSrcIP("10.0.10.1",1); d_pool.SetSrcPort(50001,1);
    d_pool.SetDstIP("10.0.20.1");   d_pool.SetDstPort(20); d_pool.Next();

    TimelineRunner tr;
    tr.Bind("ftp-control", c_a, c_b, c_pool);
    tr.Bind("ftp-data",    d_a, d_b, d_pool);
    // Keep control alive while data is busy.
    tr.SetKeepAlive("ftp-control", 'a', "ack", 4);

    bool ok = tr.Run(mp);
    printf("Result: %s\n", ok ? "complete in script order" : "FAILED");
}

int main()
{
    demo_yield_then_resume();
    demo_interleaved();
    printf("\nAll timeline demos complete.\n");
    return 0;
}
