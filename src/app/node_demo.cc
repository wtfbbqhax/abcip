//--------------------------------------------------------------------- SOL
// node_demo.cc -- demonstrates two independent EndpointNode instances
//
// Each node owns exactly one protocol stack and knows nothing about the
// other node's internals. The caller routes raw bytes between them.
//
// This is the correct model for:
//   - Separate processes (serialize PacketBuf to socket/pipe)
//   - Testing a real network stack against an abcip-generated peer
//   - Injecting packets into a running system via raw sockets
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cassert>
#include <cstdio>
#include <cstring>

#include "endpoint_node.h"

static const char* DEMO_STACK = "raw:ip4:tcp";
static const char* RAW_HEAD = "raw:head=\"|02 00 00 00|\"";
static constexpr size_t RAW_HEAD_LEN = 4;

//-------------------------------------------------------------------------
// Packet summary helper
//-------------------------------------------------------------------------

static uint16_t r16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}
static uint32_t r32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static void print_pkt(const char* label, const PacketBuf& pkt)
{
    size_t ip_off = RAW_HEAD_LEN;

    if (pkt.size() <= ip_off || ((pkt[ip_off] >> 4) & 0xF) != 4) {
        for (size_t i = 0; i < pkt.size() && i <= 8; ++i) {
            if (((pkt[i] >> 4) & 0xF) == 4) {
                ip_off = i;
                break;
            }
        }
    }

    if (pkt.size() < ip_off + 20 + 20) {
        printf("  [%-28s] too short (%zu bytes)\n", label, pkt.size());
        return;
    }
    const uint8_t* ip4 = pkt.data() + ip_off;
    uint8_t ihl = (ip4[0] & 0xF) * 4;
    const uint8_t* tcp = ip4 + ihl;

    uint16_t sp  = r16(tcp + 0);
    uint16_t dp  = r16(tcp + 2);
    uint32_t seq = r32(tcp + 4);
    uint32_t ack = r32(tcp + 8);
    uint8_t  off = (tcp[12] >> 4) * 4;
    uint8_t  flg = tcp[13];
    uint32_t pay = (uint32_t)pkt.size() - (uint32_t)ip_off - ihl - off;

    char f[7];
    f[0] = (flg & 0x02) ? 'S' : '.';
    f[1] = (flg & 0x10) ? 'A' : '.';
    f[2] = (flg & 0x01) ? 'F' : '.';
    f[3] = (flg & 0x04) ? 'R' : '.';
    f[4] = (flg & 0x08) ? 'P' : '.';
    f[5] = '\0';

    printf("  [%-28s] %5u->%-5u seq=%-10u ack=%-10u %s pay=%-4u total=%zu\n",
           label, sp, dp, seq, ack, f, pay, pkt.size());
}

static void configure_raw(EndpointNode& node)
{
    node.Configure(RAW_HEAD);
}

// Route a batch of packets from sender to receiver, printing each one.
static void route(
    const char* dir,
    const std::vector<PacketBuf>& pkts,
    EndpointNode& receiver)
{
    for (size_t i = 0; i < pkts.size(); ++i) {
        char label[64];
        if (pkts.size() == 1)
            snprintf(label, sizeof(label), "%s", dir);
        else
            snprintf(label, sizeof(label), "%s [%zu/%zu]", dir, i+1, pkts.size());
        print_pkt(label, pkts[i]);
        receiver.Receive(pkts[i]);
    }
}

//=========================================================================
// Demo 1: Default addresses, full handshake + data + close
//=========================================================================
static void demo_handshake()
{
    printf("\n=== Demo 1: Handshake with default addresses ===\n");

    EndpointNode alice(DEMO_STACK, "a");
    EndpointNode bob  (DEMO_STACK, "b");
    configure_raw(alice);
    configure_raw(bob);

    route("alice->bob  SYN",     alice.Send("tcp:syn"),          bob);
    route("bob->alice  SYN-ACK", bob.Send("tcp:syn,tcp:ack"),    alice);
    route("alice->bob  ACK",     alice.Send("tcp:ack"),          bob);

    printf("  --- handshake complete ---\n");

    route("alice->bob  DATA(64)", alice.Send("tcp:ack,tcp:len=64"), bob);
    route("bob->alice  ACK",      bob.Send("tcp:ack"),              alice);

    route("alice->bob  FIN",      alice.Send("tcp:fin,tcp:ack"), bob);
    route("bob->alice  FIN-ACK",  bob.Send("tcp:fin,tcp:ack"),   alice);
    route("alice->bob  ACK",      alice.Send("tcp:ack"),         bob);

    printf("  --- session closed ---\n");
}

//=========================================================================
// Demo 2: Custom addresses and ports
//=========================================================================
static void demo_configured()
{
    printf("\n=== Demo 2: Custom addresses and ports ===\n");

    const char* cfg = "ip4:a=\"192.168.1.10\",ip4:b=\"10.0.0.1\",tcp:b=443";

    EndpointNode client(DEMO_STACK, "a");
    EndpointNode server(DEMO_STACK, "b");

    client.Configure(cfg);
    server.Configure(cfg);
    configure_raw(client);
    configure_raw(server);

    route("client->server SYN",     client.Send("tcp:syn"),          server);
    route("server->client SYN-ACK", server.Send("tcp:syn,tcp:ack"),  client);
    route("client->server ACK",     client.Send("tcp:ack"),          server);

    route("client->server GET(128)",  client.Send("tcp:ack,tcp:len=128"), server);
    route("server->client DATA(512)", server.Send("tcp:ack,tcp:len=512"), client);
    route("client->server ACK",       client.Send("tcp:ack"),             server);

    printf("  --- exchange complete ---\n");
}

//=========================================================================
// Demo 3: TCP segmentation -- one send produces multiple wire packets
//=========================================================================
static void demo_segmentation()
{
    printf("\n=== Demo 3: TCP segmentation (max=100, len=350) ===\n");

    EndpointNode tx(DEMO_STACK, "a");
    EndpointNode rx(DEMO_STACK, "b");
    configure_raw(tx);
    configure_raw(rx);

    route("tx->rx SYN",     tx.Send("tcp:syn"),          rx);
    route("rx->tx SYN-ACK", rx.Send("tcp:syn,tcp:ack"),  tx);
    route("tx->rx ACK",     tx.Send("tcp:ack"),          rx);

    printf("  --- sending 350 bytes in max=100 segments ---\n");

    // max=100 causes TCP layer to segment into 4 packets: 100,100,100,50
    auto segs = tx.Send("tcp:ack,tcp:len=350,tcp:max=100");
    printf("  tx produced %zu segments:\n", segs.size());
    for (size_t i = 0; i < segs.size(); ++i) {
        char label[64];
        snprintf(label, sizeof(label), "tx->rx seg[%zu]", i);
        route(label, {segs[i]}, rx);
    }

    route("rx->tx ACK", rx.Send("tcp:ack"), tx);
}

//=========================================================================
// Demo 4: Out-of-order delivery -- give packets to receiver in wrong order
//=========================================================================
static void demo_out_of_order()
{
    printf("\n=== Demo 4: Out-of-order delivery ===\n");

    EndpointNode sender(DEMO_STACK, "a");
    EndpointNode recvr (DEMO_STACK, "b");
    configure_raw(sender);
    configure_raw(recvr);

    route("sender->recvr SYN",     sender.Send("tcp:syn"),          recvr);
    route("recvr->sender SYN-ACK", recvr.Send("tcp:syn,tcp:ack"),   sender);
    route("sender->recvr ACK",     sender.Send("tcp:ack"),          recvr);

    // Generate 3 segments.
    auto segs = sender.Send("tcp:ack,tcp:len=300,tcp:max=100");
    assert(segs.size() == 3);

    printf("  --- delivering segment 2 before segment 1 ---\n");

    // Deliver out of order: 2, 0, 1
    // TCP state in recvr is updated by each Receive() call.
    // Note: TCP does not buffer/reorder here -- each Recv() updates
    // the expected ack regardless of order. This demonstrates that
    // wire separation enables scenarios impossible in in-process mode.
    print_pkt("recvr<-sender seg[1] (ooo)", segs[1]);
    recvr.Receive(segs[1]);

    print_pkt("recvr<-sender seg[0]",       segs[0]);
    recvr.Receive(segs[0]);

    print_pkt("recvr<-sender seg[2]",       segs[2]);
    recvr.Receive(segs[2]);

    route("recvr->sender ACK", recvr.Send("tcp:ack"), sender);
}

//=========================================================================
// Demo 5: Drop a packet -- sender retransmit scenario setup
//=========================================================================
static void demo_drop()
{
    printf("\n=== Demo 5: Dropped packet -- receiver never updates ISN from SYN-ACK ===\n");

    EndpointNode c(DEMO_STACK, "a");
    EndpointNode s(DEMO_STACK, "b");
    configure_raw(c);
    configure_raw(s);

    route("c->s SYN", c.Send("tcp:syn"), s);

    auto synack = s.Send("tcp:syn,tcp:ack");
    print_pkt("s->c SYN-ACK (DROPPED)", synack[0]);
    // Do NOT call c.Receive(synack[0]) -- simulate a packet drop.

    // c sends ACK without ever learning s's ISN.
    // The ack field will be 0 (or whatever c's initial ack was), not s's ISN+1.
    auto bad_ack = c.Send("tcp:ack");
    print_pkt("c->s ACK (ack=0, missing s's ISN)", bad_ack[0]);
    s.Receive(bad_ack[0]);

    // Now deliver the SYN-ACK late (retransmit scenario).
    printf("  --- delivering SYN-ACK late (retransmit) ---\n");
    print_pkt("s->c SYN-ACK (late delivery)", synack[0]);
    c.Receive(synack[0]);

    // c's TCP state is now correct. Next packet will have the right ack.
    auto good_ack = c.Send("tcp:ack");
    print_pkt("c->s ACK (now correct)", good_ack[0]);
}

//=========================================================================
// main
//=========================================================================
int main()
{
    demo_handshake();
    demo_configured();
    demo_segmentation();
    demo_out_of_order();
    demo_drop();

    printf("\nAll demos complete.\n");
    return 0;
}
