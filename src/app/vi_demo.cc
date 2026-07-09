//--------------------------------------------------------------------- SOL
// vi_demo.cc -- demonstrates VirtualInterface with EndpointNode
//
// Key design points demonstrated:
//   1. VirtualInterface has LONGER lifetime than EndpointNode.
//      VI is configured once; nodes are attached per-session.
//   2. VI owns L2 (Ethernet + VLAN). Node owns L3+ (IP + TCP).
//      Node uses "ip4:tcp" -- no eth or vlan in the stack.
//   3. VI prepends eth+vlan on egress; strips them on ingress.
//   4. VI generates gratuitous ARP from its own MAC+IP.
//   5. VI responds to ARP requests targeting its IP.
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>

#include "endpoint_node.h"
#include "virtual_interface.h"

//=========================================================================
// Frame printing
//=========================================================================

static uint16_t r16(const uint8_t* p)
{ return (uint16_t)((p[0]<<8)|p[1]); }

static uint32_t r32(const uint8_t* p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|(uint32_t)p[3]; }

static void print_mac(const uint8_t* m)
{ printf("%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]); }

static void print_frame(const char* label, const PacketBuf& frame)
{
    if (frame.size() < 14) { printf("  [%-34s] too short\n", label); return; }
    const uint8_t* d = frame.data();

    printf("  [%-34s]", label);
    printf(" dst="); print_mac(d);
    printf(" src="); print_mac(d+6);

    uint16_t et = r16(d+12);
    const uint8_t* p = d + 14;

    while (et == 0x8100 && (size_t)(p - d + 4) <= frame.size()) {
        uint16_t tci = r16(p);
        printf(" vlan=%u(pcp=%u)", tci&0x0FFF, (tci>>13)&0x7);
        et = r16(p+2); p += 4;
    }

    if (et == 0x0806 && (size_t)(p - d + 28) <= frame.size()) {
        // ARP
        uint16_t op = r16(p+6);
        printf(" ARP(%s)", op==1?"req":"reply");
        printf(" sender="); print_mac(p+8);
        printf("/%u.%u.%u.%u", p[14],p[15],p[16],p[17]);
        printf(" target="); print_mac(p+18);
        printf("/%u.%u.%u.%u", p[24],p[25],p[26],p[27]);
    } else if (et == 0x0800 && (size_t)(p - d + 20 + 20) <= frame.size()) {
        // IPv4+TCP
        uint8_t ihl = (p[0]&0xF)*4;
        const uint8_t* tcp = p+ihl;
        printf(" %u->%u seq=%u ack=%u",
               r16(tcp),r16(tcp+2),r32(tcp+4),r32(tcp+8));
        uint8_t fl=tcp[13];
        char f[6];
        f[0]=(fl&0x02)?'S':'.';f[1]=(fl&0x10)?'A':'.';
        f[2]=(fl&0x01)?'F':'.';f[3]=(fl&0x04)?'R':'.';
        f[4]=(fl&0x08)?'P':'.';f[5]=0;
        printf(" %s",f);
    }
    printf("\n");
}

static void route(const char* dir,
                  const std::vector<PacketBuf>& frames,
                  VirtualInterface& dest)
{
    for (size_t i = 0; i < frames.size(); ++i) {
        char lbl[64];
        if (frames.size()==1) snprintf(lbl,sizeof(lbl),"%s",dir);
        else snprintf(lbl,sizeof(lbl),"%s [%zu/%zu]",dir,i+1,frames.size());
        print_frame(lbl, frames[i]);
        dest.Receive(frames[i]);
    }
}

//=========================================================================
// Shared VI setup -- these persist across all demos
//=========================================================================

static VirtualInterface vi_client, vi_server;

static void setup_interfaces()
{
    // VIs are configured once and persist.
    vi_client.SetSrcMac("aa:bb:cc:11:11:11");
    vi_client.SetRouterMac("00:de:ad:be:ef:00");
    vi_client.SetVlan(10);
    vi_client.SetIP("10.0.10.1");

    vi_server.SetSrcMac("aa:bb:cc:22:22:22");
    vi_server.SetRouterMac("00:de:ad:be:ef:00");
    vi_server.SetVlan(20);
    vi_server.SetIP("10.0.20.1");
}

//=========================================================================
// Demo 1: Gratuitous ARP
//=========================================================================
static void demo_garp()
{
    printf("\n=== Demo 1: Gratuitous ARP ===\n");
    printf("  (VIs announce themselves on startup -- no node needed)\n");

    auto garp_c = vi_client.GratuitousArp();
    auto garp_s = vi_server.GratuitousArp();

    print_frame("vi_client GARP", garp_c);
    print_frame("vi_server GARP", garp_s);
}

//=========================================================================
// Demo 2: ARP request + reply
//=========================================================================
static void demo_arp_reply()
{
    printf("\n=== Demo 2: ARP request / reply ===\n");

    // Simulate a router querying vi_client's MAC for 10.0.10.1
    // Router sends: who has 10.0.10.1? tell 00:de:ad:be:ef:00
    uint8_t arp_req[42] = {};
    // eth dst = broadcast
    memset(arp_req, 0xff, 6);
    // eth src = router MAC
    uint8_t router_mac[] = {0x00,0xde,0xad,0xbe,0xef,0x00};
    memcpy(arp_req+6, router_mac, 6);
    arp_req[12]=0x08; arp_req[13]=0x06;     // ethertype = ARP
    arp_req[14]=0x00; arp_req[15]=0x01;     // hw_type = Ethernet
    arp_req[16]=0x08; arp_req[17]=0x00;     // ip_type = IPv4
    arp_req[18]=6; arp_req[19]=4;           // hw_len, ip_len
    arp_req[20]=0x00; arp_req[21]=0x01;     // op = request
    memcpy(arp_req+22, router_mac, 6);      // sender MAC = router
    arp_req[28]=10; arp_req[29]=0; arp_req[30]=0; arp_req[31]=1; // sender IP = 10.0.0.1
    memset(arp_req+32, 0, 6);               // target MAC = 0
    arp_req[38]=10; arp_req[39]=0; arp_req[40]=10; arp_req[41]=1; // target IP = 10.0.10.1

    print_frame("router->vi_client ARP req", PacketBuf(arp_req, arp_req+42));

    auto reply = vi_client.HandleArp(arp_req, 42);
    if (!reply.empty())
        print_frame("vi_client->router ARP reply", reply);
    else
        printf("  (no reply -- IP mismatch or not configured)\n");

    // ARP for a different IP should produce no reply
    arp_req[41] = 99;   // target IP = 10.0.10.99 -- not our IP
    auto no_reply = vi_client.HandleArp(arp_req, 42);
    printf("  ARP for 10.0.10.99: reply=%s (expected: none)\n",
           no_reply.empty() ? "none" : "unexpected!");
}

//=========================================================================
// Demo 3: Full TCP session -- VI persists, nodes are transient
//=========================================================================
static void demo_policy_mode();
static void demo_session(const char* label,
                         const char* src_ip, const char* dst_ip,
                         uint16_t dst_port)
{
    printf("\n=== %s ===\n", label);
    printf("  VIs reused; fresh nodes created per session.\n");

    // Create nodes for this session -- short-lived, L3+ only
    const char* cfg_template =
        "ip4:a=\"%s\",ip4:b=\"%s\",tcp:b=%u";

    char cfg[128];
    snprintf(cfg, sizeof(cfg), cfg_template, src_ip, dst_ip, dst_port);

    auto node_c = std::make_shared<EndpointNode>("ip4:tcp", "a");
    auto node_s = std::make_shared<EndpointNode>("ip4:tcp", "b");
    node_c->Configure(cfg);
    node_s->Configure(cfg);

    // Attach to long-lived VIs
    vi_client.Attach(node_c);
    vi_server.Attach(node_s);

    // Handshake
    route("client->server SYN",     vi_client.Transmit("syn"),      vi_server);
    route("server->client SYN-ACK", vi_server.Transmit("syn,ack"),  vi_client);
    route("client->server ACK",     vi_client.Transmit("ack"),       vi_server);
    printf("  --- handshake complete ---\n");

    route("client->server DATA(64)", vi_client.Transmit("ack,len=64"), vi_server);
    route("server->client ACK",      vi_server.Transmit("ack"),         vi_client);

    // Teardown
    route("client->server FIN",      vi_client.Transmit("fin,ack"),     vi_server);
    route("server->client FIN-ACK",  vi_server.Transmit("fin,ack"),     vi_client);
    route("client->server ACK",      vi_client.Transmit("ack"),          vi_server);

    // Detach nodes -- VIs remain configured for the next session
    vi_client.Detach();
    vi_server.Detach();

    printf("  --- session complete, VIs retain L2 config ---\n");
}

//=========================================================================
// Demo 4: Second session on same VIs, different flow
//=========================================================================

//=========================================================================
// main
//=========================================================================
int main()
{
    setup_interfaces();

    demo_garp();
    demo_arp_reply();
    demo_session("Demo 3: Session 1 (HTTP, port 80)",
                 "10.0.10.1", "10.0.20.1", 80);
    demo_session("Demo 4: Session 2 on same VIs (HTTPS, port 443)",
                 "10.0.10.1", "10.0.20.1", 443);

    demo_policy_mode();
    printf("\nAll VI demos complete.\n");
    return 0;
}

//=========================================================================
// Demo 5: Policy mode -- two VIs share one CaptureMbufPolicy
//=========================================================================
static void demo_policy_mode()
{
    printf("\n=== Demo 5: Policy mode (shared CaptureMbufPolicy) ===\n");
    printf("  Transmit goes to policy.tx_frames; ReceivePending() drains them.\n\n");

    CaptureMbufPolicy policy;

    EndpointNode client("ip4:tcp", "a");
    EndpointNode server("ip4:tcp", "b");
    const char* cfg = "ip4:a=\"10.1.1.1\",ip4:b=\"10.2.2.2\",tcp:b=9000";
    client.Configure(cfg);
    server.Configure(cfg);

    VirtualInterface vi_c, vi_s;
    vi_c.SetSrcMac("ca:fe:00:00:00:01"); vi_c.SetRouterMac("de:ad:00:00:00:01");
    vi_c.SetVlan(100); vi_c.SetIP("10.1.1.1");
    vi_s.SetSrcMac("ca:fe:00:00:00:02"); vi_s.SetRouterMac("de:ad:00:00:00:02");
    vi_s.SetVlan(200); vi_s.SetIP("10.2.2.2");

    // Bind both VIs to the same policy
    vi_c.BindPolicy(&policy);
    vi_s.BindPolicy(&policy);

    auto nc = std::make_shared<EndpointNode>("ip4:tcp","a");
    auto ns = std::make_shared<EndpointNode>("ip4:tcp","b");
    nc->Configure(cfg); ns->Configure(cfg);
    vi_c.Attach(nc); vi_s.Attach(ns);

    // SYN: vi_c.Transmit writes to policy; drain, enqueue for server, deliver
    vi_c.Transmit("syn");
    printf("  tx after SYN: %zu frame(s) in policy\n", policy.tx_frames.size());
    for (auto& f : policy.Drain()) policy.Enqueue(f);
    unsigned n = vi_s.ReceivePending();
    printf("  ReceivePending delivered %u frame(s) to server node\n", n);

    // SYN-ACK
    vi_s.Transmit("syn,ack");
    for (auto& f : policy.Drain()) policy.Enqueue(f);
    n = vi_c.ReceivePending();
    printf("  ReceivePending delivered %u frame(s) to client node\n", n);

    // ACK
    vi_c.Transmit("ack");
    for (auto& f : policy.Drain()) policy.Enqueue(f);
    vi_s.ReceivePending();
    printf("  Handshake complete via policy.\n");
}
