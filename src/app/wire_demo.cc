//--------------------------------------------------------------------- SOL
// wire_demo.cc -- demonstrates wire-separated TCP simulation
//
// This program shows the difference between the original in-process model
// and the new wire-separated model.
//
// In the original model:
//   AbcIp::AtoB() -> TcpProtocol::GetHeader() -> peer->Recv()
//   The peer's TCP state is updated in the same call frame as generation.
//
// In the wire-separated model:
//   NetworkEndpoint::AtoB()  -> generates bytes, returns them
//   NetworkEndpoint::DeliverToB(bytes) -> TcpReceiver::Receive()
//                            -> parses wire bytes -> peer->Recv()
//   The peer's state is only updated when you explicitly deliver.
//
// This means you can:
//   - Insert a real socket between AtoB() and DeliverToB()
//   - Corrupt or delay the bytes before delivery
//   - Route packets through two separate NetworkEndpoints
//   - Drop packets and observe the state divergence
//--------------------------------------------------------------------- EOL

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include <cstring>
#include <cassert>

#include "net_endpoint.h"

//-------------------------------------------------------------------------
// Helpers for examining wire packets
//-------------------------------------------------------------------------

static uint16_t read16be(const uint8_t* p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t read32be(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

// Print a brief summary of an Ethernet/IPv4/TCP wire packet.
static void print_packet(const char* label, const PacketBuf& pkt)
{
    if (pkt.size() < 14 + 20 + 20)
    {
        printf("  [%s] too short (%zu bytes)\n", label, pkt.size());
        return;
    }

    const uint8_t* eth = pkt.data();
    const uint8_t* ip4 = eth + 14;

    uint8_t ihl = (ip4[0] & 0x0F) * 4;
    const uint8_t* tcp = ip4 + ihl;

    uint16_t sport  = read16be(tcp + 0);
    uint16_t dport  = read16be(tcp + 2);
    uint32_t seq    = read32be(tcp + 4);
    uint32_t ack    = read32be(tcp + 8);
    uint8_t  off    = (tcp[12] >> 4) * 4;
    uint8_t  flags  = tcp[13];
    uint16_t win    = read16be(tcp + 14);
    uint32_t pay    = (uint32_t)(pkt.size()) - 14 - ihl - off;

    char fbuf[8];
    fbuf[0] = (flags & 0x02) ? 'S' : '.';  // SYN
    fbuf[1] = (flags & 0x10) ? 'A' : '.';  // ACK
    fbuf[2] = (flags & 0x01) ? 'F' : '.';  // FIN
    fbuf[3] = (flags & 0x04) ? 'R' : '.';  // RST
    fbuf[4] = (flags & 0x08) ? 'P' : '.';  // PSH
    fbuf[5] = '\0';

    printf("  [%s] %u -> %u  seq=%-10u ack=%-10u  flags=%s  win=%u  pay=%u  total=%zu\n",
           label, sport, dport, seq, ack, fbuf, win, pay, pkt.size());
}

//-------------------------------------------------------------------------
// Demo 1: Normal loopback handshake
//
// We perform a full TCP three-way handshake, deliver each packet to the
// far side through TcpReceiver, then exchange data and close.
//-------------------------------------------------------------------------
static void demo_handshake()
{
    printf("\n=== Demo 1: Wire-separated three-way handshake ===\n");

    NetworkEndpoint ep("eth:ip4:tcp");

    // SYN: a -> b
    auto pkts = ep.AtoB("syn");
    assert(pkts.size() == 1);
    print_packet("a->b SYN", pkts[0]);

    // Deliver SYN to b side (updates tcp_b's remoteIsn from wire bytes)
    ep.DeliverToB(pkts[0]);

    // SYN-ACK: b -> a
    pkts = ep.BtoA("syn,ack");
    assert(pkts.size() == 1);
    print_packet("b->a SYN-ACK", pkts[0]);

    // Deliver SYN-ACK to a side
    ep.DeliverToA(pkts[0]);

    // ACK: a -> b
    pkts = ep.AtoB("ack");
    assert(pkts.size() == 1);
    print_packet("a->b ACK", pkts[0]);
    ep.DeliverToB(pkts[0]);

    printf("  Handshake complete.\n");

    // Data: a -> b, 64 bytes
    pkts = ep.AtoB("ack,len=64");
    assert(pkts.size() == 1);
    print_packet("a->b DATA(64)", pkts[0]);
    ep.DeliverToB(pkts[0]);

    // ACK from b
    pkts = ep.BtoA("ack");
    assert(pkts.size() == 1);
    print_packet("b->a ACK", pkts[0]);
    ep.DeliverToA(pkts[0]);

    // FIN from a
    pkts = ep.AtoB("fin,ack");
    assert(pkts.size() == 1);
    print_packet("a->b FIN", pkts[0]);
    ep.DeliverToB(pkts[0]);

    // FIN-ACK from b
    pkts = ep.BtoA("fin,ack");
    assert(pkts.size() == 1);
    print_packet("b->a FIN-ACK", pkts[0]);
    ep.DeliverToA(pkts[0]);

    // Final ACK from a
    pkts = ep.AtoB("ack");
    assert(pkts.size() == 1);
    print_packet("a->b ACK", pkts[0]);

    printf("  Session closed.\n");
}

//-------------------------------------------------------------------------
// Demo 2: Drop the SYN-ACK -- show state divergence
//
// We send a SYN but do NOT deliver the SYN-ACK to the a-side.
// The a-side tcp_a never learns the remote ISN, so the next packet from
// a will carry ack=0 (or whatever it was initialised to) rather than the
// correct peer ISN+1.
//
// With the original in-process model this scenario is impossible to
// express -- peer->Recv() is always called inside GetHeader().
//-------------------------------------------------------------------------
static void demo_drop()
{
    printf("\n=== Demo 2: Drop the SYN-ACK, observe ack=0 in next packet ===\n");

    NetworkEndpoint ep("eth:ip4:tcp");

    // SYN from a
    auto pkts = ep.AtoB("syn");
    ep.DeliverToB(pkts[0]);
    print_packet("a->b SYN (delivered)", pkts[0]);

    // SYN-ACK from b -- we receive but do NOT deliver to a
    pkts = ep.BtoA("syn,ack");
    print_packet("b->a SYN-ACK (DROPPED, not delivered to a)", pkts[0]);

    // a tries to send an ACK -- it never received the SYN-ACK, so its
    // ack field reflects the uninitialized / zero remote ISN.
    pkts = ep.AtoB("ack");
    print_packet("a->b ACK (note: ack reflects no knowledge of b's ISN)", pkts[0]);

    printf("  Compare ack above with ack in SYN-ACK: they should differ\n"
           "  because a never saw b's sequence number.\n");
}

//-------------------------------------------------------------------------
// Demo 3: Two separate NetworkEndpoints bridged by raw bytes
//
// ep_left  represents system A (client)
// ep_right represents system B (server)
//
// Packets travel as raw byte arrays between them, as they would over a
// real socket or pipe.  This shows that the two endpoints are truly
// independent -- they share no internal state.
//-------------------------------------------------------------------------
static void demo_two_endpoints()
{
    printf("\n=== Demo 3: Two independent endpoints, packets passed as bytes ===\n");

    // Both endpoints use the same stack and default addresses.
    // In a real deployment you would configure distinct addresses/ports.
    NetworkEndpoint client("eth:ip4:tcp");
    NetworkEndpoint server("eth:ip4:tcp");

    // CLIENT sends SYN
    auto pkt = client.AtoB("syn");
    print_packet("client->server SYN", pkt[0]);

    // SERVER receives SYN -- we deliver the raw bytes to the server's b-side
    server.DeliverToB(pkt[0]);

    // SERVER sends SYN-ACK
    pkt = server.BtoA("syn,ack");
    print_packet("server->client SYN-ACK", pkt[0]);

    // CLIENT receives SYN-ACK
    client.DeliverToA(pkt[0]);

    // CLIENT sends ACK
    pkt = client.AtoB("ack");
    print_packet("client->server ACK", pkt[0]);
    server.DeliverToB(pkt[0]);

    printf("  Two-endpoint handshake complete.\n"
           "  Sequence numbers are consistent across the wire boundary.\n");
}

//-------------------------------------------------------------------------
// main
//-------------------------------------------------------------------------
int main()
{
    demo_handshake();
    demo_drop();
    demo_two_endpoints();

    printf("\nAll demos complete.\n");
    return 0;
}
