//--------------------------------------------------------------------- SOL
// multi_demo.cc -- demonstrates multi-session (multi-connection) compilation
//
// Models an FTP control session with an ftp-data transfer opened in the
// middle of it, using session-context prefixes and the d() define command.
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include "client_pool.h"
#include "flow_program.h"
#include "virtual_interface.h"

static void sep(const char* s) { printf("\n=== %s ===\n", s); }

//=========================================================================
// Demo 1: Compile a two-session FTP script and show both programs
//=========================================================================
static void demo_compile_multi()
{
    sep("Demo 1: Compile FTP control + ftp-data (mid-session)");

    const char* script =
        "d(eth:ip4:tcp)\n"          // default session = ftp control
        "a(syn)\n"                   // control handshake
        "b(syn,ack)\n"
        "a(ack)\n"
        "a(ack,len=16)\n"            // client: PASV
        "b(ack,len=48)\n"           // server: 227 Entering Passive Mode
        "ftp-data:d(eth:ip4:tcp)\n"  // OPEN ftp-data session mid-control
        "ftp-data:a(syn)\n"          // data connection handshake
        "ftp-data:b(syn,ack)\n"
        "ftp-data:a(ack)\n"
        "ftp-data:a(ack,len=1024)\n" // data transfer
        "ftp-data:b(ack)\n"
        "ftp-data:a(fin,ack)\n"      // data connection close
        "ftp-data:b(fin,ack)\n"
        "ftp-data:a(ack)\n"
        "a(ack,len=24)\n"            // control: 226 Transfer complete
        "a(fin,ack)\n"               // control close
        "b(fin,ack)\n"
        "a(ack)\n";

    MultiProgram mp;
    MultiCompiler mc;
    bool ok = mc.Compile(script, mp, /*listen_port=*/21);
    printf("Compile: %s   (%zu sessions)\n", ok ? "ok" : "FAILED", mp.Size());

    mp.Dump();
}

//=========================================================================
// Demo 2: Run both sessions with a MultiRunner
//=========================================================================
static void demo_run_multi()
{
    sep("Demo 2: Run FTP control + ftp-data via MultiRunner");

    const char* script =
        "d(ip4:tcp)\n"
        "a(syn)\n"
        "b(syn,ack)\n"
        "a(ack)\n"
        "a(ack,len=16)\n"
        "b(ack)\n"
        "ftp-data:d(ip4:tcp)\n"
        "ftp-data:a(syn)\n"
        "ftp-data:b(syn,ack)\n"
        "ftp-data:a(ack)\n"
        "ftp-data:a(ack,len=512)\n"
        "ftp-data:b(ack)\n"
        "ftp-data:a(fin,ack)\n"
        "ftp-data:b(fin,ack)\n"
        "ftp-data:a(ack)\n"
        "a(fin,ack)\n"
        "b(fin,ack)\n"
        "a(ack)\n";

    MultiProgram mp;
    MultiCompiler mc;
    if (!mc.Compile(script, mp, /*listen_port=*/21)) {
        printf("compile failed\n");
        return;
    }

    printf("Sessions: ");
    for (auto& s : mp.sessions)
        printf("\"%s\"(activation=%u) ", s.name.c_str(), s.activation);
    printf("\n");

    // Control session infrastructure.
    VirtualInterface ctl_a, ctl_b;
    ctl_a.SetSrcMac("aa:bb:cc:00:00:01"); ctl_a.SetRouterMac("00:de:ad:be:ef:00");
    ctl_a.SetVlan(10); ctl_a.SetIP("10.0.10.1");
    ctl_b.SetSrcMac("aa:bb:cc:00:00:02"); ctl_b.SetRouterMac("00:de:ad:be:ef:00");
    ctl_b.SetVlan(20); ctl_b.SetIP("10.0.20.1");

    ClientPool ctl_pool;
    ctl_pool.SetSrcIP("10.0.10.1", 1); ctl_pool.SetSrcPort(50000, 1);
    ctl_pool.SetDstIP("10.0.20.1");    ctl_pool.SetDstPort(21);
    ctl_pool.Next();

    // ftp-data session infrastructure (distinct ports).
    VirtualInterface dat_a, dat_b;
    dat_a.SetSrcMac("aa:bb:cc:00:00:01"); dat_a.SetRouterMac("00:de:ad:be:ef:00");
    dat_a.SetVlan(10); dat_a.SetIP("10.0.10.1");
    dat_b.SetSrcMac("aa:bb:cc:00:00:02"); dat_b.SetRouterMac("00:de:ad:be:ef:00");
    dat_b.SetVlan(20); dat_b.SetIP("10.0.20.1");

    ClientPool dat_pool;
    dat_pool.SetSrcIP("10.0.10.1", 1); dat_pool.SetSrcPort(50001, 1);
    dat_pool.SetDstIP("10.0.20.1");    dat_pool.SetDstPort(20);  // ftp-data port
    dat_pool.Next();

    MultiRunner runner;
    runner.Bind("default",  ctl_a, ctl_b, ctl_pool);
    runner.Bind("ftp-data", dat_a, dat_b, dat_pool);

    bool ok = runner.Run(mp);
    printf("\nMultiRunner result: %s\n", ok ? "all sessions complete" : "FAILED");
}

int main()
{
    demo_compile_multi();
    demo_run_multi();
    printf("\nAll multi-session demos complete.\n");
    return 0;
}
