//--------------------------------------------------------------------- SOL
// pool_demo.cc -- demonstrates ClientPool flow key iteration and node factory
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include <cstring>

#include "client_pool.h"
#include "endpoint_node.h"
#include "virtual_interface.h"

static uint16_t r16(const uint8_t* p) { return (uint16_t)((p[0]<<8)|p[1]); }
static uint32_t r32(const uint8_t* p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|(uint32_t)p[3];
}

static void print_ip_tcp(const char* label, const PacketBuf& frame)
{
    // frame is raw ip+tcp (no L2 -- VI stripped it, or we inspect node output directly)
    if (frame.size() < 20+20) { printf("  [%s] too short\n", label); return; }
    const uint8_t* ip = frame.data();
    uint8_t ihl = (ip[0]&0xF)*4;
    if (frame.size() < ihl+20u) return;
    const uint8_t* tcp = ip+ihl;
    uint32_t sip = r32(ip+12), dip = r32(ip+16);
    uint16_t sp=r16(tcp), dp=r16(tcp+2);
    uint32_t seq=r32(tcp+4), ack=r32(tcp+8);
    uint8_t fl=tcp[13];
    char f[6]; f[0]=(fl&2)?'S':'.';f[1]=(fl&16)?'A':'.';
    f[2]=(fl&1)?'F':'.';f[3]=(fl&4)?'R':'.';f[4]=(fl&8)?'P':'.';f[5]=0;
    printf("  [%-26s] %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u  seq=%-8u ack=%-8u %s\n",
           label,
           (sip>>24)&0xFF,(sip>>16)&0xFF,(sip>>8)&0xFF,sip&0xFF, sp,
           (dip>>24)&0xFF,(dip>>16)&0xFF,(dip>>8)&0xFF,dip&0xFF, dp,
           seq, ack, f);
}

static void print_vi_frame(const char* label, const PacketBuf& frame)
{
    // Skip eth(14) + vlan(4) to reach IP
    if (frame.size() < 14+4+20+20u) { printf("  [%s] too short\n", label); return; }
    const uint8_t* p = frame.data()+12;
    uint16_t et = r16(p); p+=2;
    while (et == 0x8100 && (size_t)(p-frame.data()+4) <= frame.size()) {
        et = r16(p+2); p+=4;
    }
    PacketBuf ip_only(p, frame.data()+frame.size());
    print_ip_tcp(label, ip_only);
}

//=========================================================================
// Demo 1: FlowKey iteration -- print first 8 keys, show total
//=========================================================================
static void demo_iteration()
{
    printf("\n=== Demo 1: Flow key iteration (3 IPs × 5 ports = 15 flows) ===\n");

    ClientPool pool;
    pool.SetSrcIP("10.0.0.1", 3);
    pool.SetSrcPort(50000, 5);
    pool.SetDstIP("10.0.20.1");
    pool.SetDstPort(80);

    printf("  Total combinations: %llu\n", (unsigned long long)pool.Total());

    int n = 0;
    while (pool.Next()) {
        printf("  [%2llu/%2llu] %s\n",
               (unsigned long long)pool.Index()+1,
               (unsigned long long)pool.Total(),
               pool.Current().ToString().c_str());
        if (++n == 15) break;
    }
    printf("  Exhausted: %s\n", pool.Exhausted() ? "yes" : "no");
}

//=========================================================================
// Demo 2: Reset and replay
//=========================================================================
static void demo_reset()
{
    printf("\n=== Demo 2: Reset and replay ===\n");

    ClientPool pool;
    pool.SetSrcIP("192.168.1.10", 2);
    pool.SetSrcPort(60000, 3);
    pool.SetDstIP("10.10.10.1");
    pool.SetDstPort(443);

    printf("  First pass:\n");
    while (pool.Next())
        printf("    %s\n", pool.Current().ToString().c_str());

    pool.Reset();
    printf("  After Reset(), second pass:\n");
    while (pool.Next())
        printf("    %s\n", pool.Current().ToString().c_str());
}

//=========================================================================
// Demo 3: Wrap mode
//=========================================================================
static void demo_wrap()
{
    printf("\n=== Demo 3: Wrap mode (2 IPs × 2 ports, 8 iterations) ===\n");

    ClientPool pool;
    pool.SetSrcIP("172.16.0.1", 2);
    pool.SetSrcPort(8000, 2);
    pool.SetDstIP("10.0.0.1");
    pool.SetDstPort(8080);
    pool.SetWrap(true);

    for (int i = 0; i < 8; ++i) {
        pool.Next();
        printf("  iter %d  idx=%llu  %s\n", i,
               (unsigned long long)pool.Index(),
               pool.Current().ToString().c_str());
    }
}

//=========================================================================
// Demo 4: CreateNode + VirtualInterface -- 3 sequential SYN flows
//=========================================================================
static void demo_sessions()
{
    printf("\n=== Demo 4: 3 sequential TCP sessions via ClientPool + VI ===\n");

    // Long-lived virtual interfaces
    VirtualInterface vi_client, vi_server;
    vi_client.SetSrcMac("aa:bb:cc:11:11:11");
    vi_client.SetRouterMac("00:de:ad:be:ef:00");
    vi_client.SetVlan(10);
    vi_client.SetIP("10.0.10.1");

    vi_server.SetSrcMac("aa:bb:cc:22:22:22");
    vi_server.SetRouterMac("00:de:ad:be:ef:00");
    vi_server.SetVlan(20);
    vi_server.SetIP("10.0.20.1");

    // Client pool: 1 IP × 3 ports  →  3 unique flows
    ClientPool pool;
    pool.SetSrcIP("10.0.10.1", 1);
    pool.SetSrcPort(51000, 3);
    pool.SetDstIP("10.0.20.1");
    pool.SetDstPort(80);

    // Server side uses a single persistent node for simplicity here.
    // (In a real deployment each server-side flow would also come from a pool.)
    auto server_node = std::make_shared<EndpointNode>("ip4:tcp", "b");
    server_node->Configure("ip4:a=\"10.0.10.1\",ip4:b=\"10.0.20.1\",tcp:b=80");
    vi_server.Attach(server_node);

    while (pool.Next()) {
        printf("\n  Flow %llu: %s\n",
               (unsigned long long)pool.Index()+1,
               pool.Current().ToString().c_str());

        // Factory: create a new client node for this flow key
        auto client_node = pool.CreateNode();
        vi_client.Attach(client_node);

        // SYN
        auto syn = vi_client.Transmit("syn");
        print_vi_frame("client->server SYN", syn[0]);
        vi_server.Receive(syn[0]);

        // SYN-ACK
        auto synack = vi_server.Transmit("syn,ack");
        print_vi_frame("server->client SYN-ACK", synack[0]);
        vi_client.Receive(synack[0]);

        // ACK
        auto ack = vi_client.Transmit("ack");
        print_vi_frame("client->server ACK", ack[0]);
        vi_server.Receive(ack[0]);

        // Detach client -- server node persists for next client
        vi_client.Detach();
    }

    printf("\n  All %llu flows complete.\n",
           (unsigned long long)pool.Total());
}

int main()
{
    demo_iteration();
    demo_reset();
    demo_wrap();
    demo_sessions();

    printf("\nAll pool demos complete.\n");
    return 0;
}
