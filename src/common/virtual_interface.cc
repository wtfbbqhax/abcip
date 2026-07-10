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
// VirtualInterface implementation
//
// MbufPolicy integration
// ----------------------
// The policy pointer is a non-owning raw pointer set by BindPolicy().
// VI is NOT responsible for the policy's lifetime.
//
// On Transmit(): after BuildFrame() each frame is optionally forwarded
// to policy->Transmit(frame) if a policy is bound.  The frame is always
// also returned to the caller (both modes work simultaneously).
//
// On ReceivePending(): policy->Receive() is called in a loop until it
// returns false.  Each frame is passed through StripL2() then to
// node->ReceiveIP().
//
// GratuitousArp() and HandleArp() transmit via policy if bound, in
// addition to returning the frame to the caller.
//
// GratuitousArp() changed from const to non-const because it now
// optionally writes to the policy (side effect).  HandleArp() likewise.
//-------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "virtual_interface.h"
#include "endpoint_node.h"

#include <cstring>
#include <cstdio>
#include <utility>   // std::move

using namespace std;

//=========================================================================
// Wire format constants
//=========================================================================

static constexpr uint16_t ETHERTYPE_IP4  = 0x0800;
static constexpr uint16_t ETHERTYPE_IP6  = 0x86DD;
static constexpr uint16_t ETHERTYPE_ARP  = 0x0806;
static constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
static constexpr uint32_t ETH_HDR_LEN    = 14;
static constexpr uint32_t VLAN_TAG_LEN   = 4;
static constexpr uint32_t ARP_HDR_LEN    = 8;
static constexpr uint32_t ARP_ETH_IP_LEN = 20;

static const uint8_t BCAST_MAC[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
static const uint8_t ZERO_MAC[6]  = {0x00,0x00,0x00,0x00,0x00,0x00};

//=========================================================================
// MAC / IP utilities
//=========================================================================

static bool ParseMac(const string& s, uint8_t out[6])
{
    if (s.empty()) return false;
    unsigned v[6] = {};
    if (sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x",
               &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6)
        return false;
    for (int i=0;i<6;++i) out[i]=(uint8_t)v[i];
    return true;
}

static string FormatMac(const uint8_t mac[6])
{
    char buf[18];
    snprintf(buf,sizeof(buf),"%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
    return buf;
}

static bool ParseIP4(const string& s, uint8_t out[4])
{
    if (s.empty()) return false;
    unsigned a,b,c,d;
    if (sscanf(s.c_str(),"%u.%u.%u.%u",&a,&b,&c,&d)!=4) return false;
    if (a>255||b>255||c>255||d>255) return false;
    out[0]=(uint8_t)a;out[1]=(uint8_t)b;out[2]=(uint8_t)c;out[3]=(uint8_t)d;
    return true;
}

static string FormatIP4(const uint8_t ip[4])
{
    char buf[16];
    snprintf(buf,sizeof(buf),"%u.%u.%u.%u",ip[0],ip[1],ip[2],ip[3]);
    return buf;
}

static inline void Put16(uint8_t* p, uint16_t v)
{ p[0]=(uint8_t)(v>>8); p[1]=(uint8_t)(v&0xFF); }

static inline uint16_t Get16(const uint8_t* p)
{ return (uint16_t)((p[0]<<8)|p[1]); }

static uint16_t EthertypeFromIP(const uint8_t* ip, uint32_t len)
{
    if (!ip || len < 1) return ETHERTYPE_IP4;
    return ((ip[0]>>4)==6) ? ETHERTYPE_IP6 : ETHERTYPE_IP4;
}

//=========================================================================
// Frame construction
//=========================================================================

static PacketBuf BuildFrame(
    const uint8_t  dst_mac[6],
    const uint8_t  src_mac[6],
    uint16_t vlan_vid, uint8_t vlan_pcp,
    const uint8_t* ip_bytes, uint32_t ip_len)
{
    bool has_vlan = (vlan_vid > 0);
    uint32_t l2_len = ETH_HDR_LEN + (has_vlan ? VLAN_TAG_LEN : 0);
    PacketBuf frame(l2_len + ip_len);
    uint8_t* p = frame.data();

    memcpy(p, dst_mac, 6); p += 6;
    memcpy(p, src_mac, 6); p += 6;

    if (has_vlan) {
        Put16(p, ETHERTYPE_VLAN); p += 2;
        Put16(p, (uint16_t)(((vlan_pcp&0x7u)<<13)|(vlan_vid&0x0FFFu))); p += 2;
    }

    uint16_t inner_et = EthertypeFromIP(ip_bytes, ip_len);
    Put16(p, inner_et); p += 2;

    if (ip_bytes && ip_len)
        memcpy(p, ip_bytes, ip_len);

    return frame;
}

static PacketBuf BuildArp(
    const uint8_t  eth_dst[6], const uint8_t eth_src[6],
    uint16_t vlan_vid, uint8_t vlan_pcp,
    uint16_t op,
    const uint8_t  sender_mac[6], const uint8_t sender_ip[4],
    const uint8_t  target_mac[6], const uint8_t target_ip[4])
{
    bool has_vlan = (vlan_vid > 0);
    uint32_t l2_len  = ETH_HDR_LEN + (has_vlan ? VLAN_TAG_LEN : 0);
    PacketBuf frame(l2_len + ARP_HDR_LEN + ARP_ETH_IP_LEN);
    uint8_t* p = frame.data();

    memcpy(p, eth_dst, 6); p += 6;
    memcpy(p, eth_src, 6); p += 6;

    if (has_vlan) {
        Put16(p, ETHERTYPE_VLAN); p += 2;
        Put16(p, (uint16_t)(((vlan_pcp&0x7u)<<13)|(vlan_vid&0x0FFFu))); p += 2;
    }
    Put16(p, ETHERTYPE_ARP); p += 2;

    Put16(p, 0x0001); p += 2;
    Put16(p, 0x0800); p += 2;
    *p++ = 6; *p++ = 4;
    Put16(p, op);     p += 2;

    memcpy(p, sender_mac, 6); p += 6;
    memcpy(p, sender_ip,  4); p += 4;
    memcpy(p, target_mac, 6); p += 6;
    memcpy(p, target_ip,  4); p += 4;

    return frame;
}

//=========================================================================
// VirtualInterfaceImpl
//=========================================================================

class VirtualInterfaceImpl {
public:
    VirtualInterfaceImpl();

    // Strip eth + VLAN tags from frame; return pointer to IP payload and
    // its length.  Returns nullptr if frame is too short or not IP.
    const uint8_t* StripL2(const uint8_t* pkt, uint32_t len,
                            uint32_t& ip_len) const;

    shared_ptr<EndpointNode> node;
    MbufPolicy*              policy    = nullptr;   // non-owning

    bool     has_src    = false;
    bool     has_router = false;
    bool     has_ip     = false;

    uint8_t  src_mac[6]    = {};
    uint8_t  router_mac[6] = {};
    uint8_t  our_ip[4]     = {};
    uint16_t vlan_vid      = 0;
    uint8_t  vlan_pcp      = 0;
};

VirtualInterfaceImpl::VirtualInterfaceImpl()
{
    memset(src_mac,    0, sizeof(src_mac));
    memset(router_mac, 0, sizeof(router_mac));
    memset(our_ip,     0, sizeof(our_ip));
}

const uint8_t* VirtualInterfaceImpl::StripL2(
    const uint8_t* pkt, uint32_t len, uint32_t& ip_len) const
{
    if (len < ETH_HDR_LEN) return nullptr;
    const uint8_t* p   = pkt + 12;
    uint32_t       rem = len  - 12;
    uint16_t et = Get16(p); p += 2; rem -= 2;

    while (et == ETHERTYPE_VLAN) {
        if (rem < 4) return nullptr;
        et = Get16(p + 2);
        p += 4; rem -= 4;
    }

    if (et != ETHERTYPE_IP4 && et != ETHERTYPE_IP6)
        return nullptr;

    ip_len = rem;
    return p;
}

//=========================================================================
// VirtualInterface public API
//=========================================================================

VirtualInterface::VirtualInterface()  { my = new VirtualInterfaceImpl; }
VirtualInterface::~VirtualInterface() { delete my; }

void VirtualInterface::Attach(shared_ptr<EndpointNode> node)
{ my->node = std::move(node); }

void VirtualInterface::Detach()
{ my->node.reset(); }

shared_ptr<EndpointNode> VirtualInterface::Node() const
{ return my->node; }

void VirtualInterface::BindPolicy(MbufPolicy* policy)
{ my->policy = policy; }

MbufPolicy* VirtualInterface::Policy() const
{ return my->policy; }

void VirtualInterface::SetSrcMac(const string& mac)
{ my->has_src = ParseMac(mac, my->src_mac); }

void VirtualInterface::SetRouterMac(const string& mac)
{ my->has_router = ParseMac(mac, my->router_mac); }

void VirtualInterface::SetVlan(uint16_t vid, uint8_t pcp)
{ my->vlan_vid = vid & 0x0FFF; my->vlan_pcp = pcp & 0x7; }

void VirtualInterface::SetIP(const string& ipv4)
{ my->has_ip = ParseIP4(ipv4, my->our_ip); }

//-------------------------------------------------------------------------
// Transmit
//-------------------------------------------------------------------------
vector<PacketBuf> VirtualInterface::Transmit(const string& opts)
{
    if (!my->node) return {};

    vector<PacketBuf> ip_frames = my->node->Send(opts);
    vector<PacketBuf> out;
    out.reserve(ip_frames.size());

    const uint8_t* dst = my->has_router ? my->router_mac : BCAST_MAC;
    const uint8_t* src = my->has_src    ? my->src_mac    : ZERO_MAC;

    for (const PacketBuf& ip : ip_frames) {
        if (ip.empty()) continue;
        PacketBuf frame = BuildFrame(
            dst, src, my->vlan_vid, my->vlan_pcp,
            ip.data(), (uint32_t)ip.size());

        // Forward to physical layer if a policy is bound.
        if (my->policy)
            my->policy->Transmit(frame);

        out.push_back(std::move(frame));
    }
    return out;
}

//-------------------------------------------------------------------------
// Receive (direct)
//-------------------------------------------------------------------------
bool VirtualInterface::Receive(const uint8_t* pkt, uint32_t len)
{
    if (!my->node) return false;
    uint32_t ip_len = 0;
    const uint8_t* ip = my->StripL2(pkt, len, ip_len);
    if (!ip) return false;
    return my->node->ReceiveIP(ip, ip_len);
}

//-------------------------------------------------------------------------
// ReceivePending (policy mode)
//-------------------------------------------------------------------------
unsigned VirtualInterface::ReceivePending()
{
    if (!my->policy || !my->node) return 0;

    unsigned count = 0;
    PacketBuf buf;
    while (my->policy->Receive(buf)) {
        uint32_t ip_len = 0;
        const uint8_t* ip = my->StripL2(buf.data(), (uint32_t)buf.size(), ip_len);
        if (ip && my->node->ReceiveIP(ip, ip_len))
            ++count;
    }
    return count;
}

//-------------------------------------------------------------------------
// GratuitousArp
//-------------------------------------------------------------------------
PacketBuf VirtualInterface::GratuitousArp()
{
    if (!my->has_src || !my->has_ip) return {};

    PacketBuf frame = BuildArp(
        BCAST_MAC, my->src_mac,
        my->vlan_vid, my->vlan_pcp,
        1,
        my->src_mac, my->our_ip,
        ZERO_MAC,    my->our_ip);

    if (my->policy)
        my->policy->Transmit(frame);

    return frame;
}

//-------------------------------------------------------------------------
// HandleArp
//-------------------------------------------------------------------------
PacketBuf VirtualInterface::HandleArp(const uint8_t* pkt, uint32_t len)
{
    if (!my->has_src || !my->has_ip) return {};
    if (len < ETH_HDR_LEN) return {};

    const uint8_t* p   = pkt + 12;
    uint32_t       rem = len  - 12;
    uint16_t et = Get16(p); p += 2; rem -= 2;

    while (et == ETHERTYPE_VLAN) {
        if (rem < 4) return {};
        et = Get16(p + 2); p += 4; rem -= 4;
    }
    if (et != ETHERTYPE_ARP) return {};
    if (rem < ARP_HDR_LEN + ARP_ETH_IP_LEN) return {};

    if (Get16(p)   != 0x0001) return {};
    if (Get16(p+2) != 0x0800) return {};
    if (p[4] != 6)            return {};
    if (p[5] != 4)            return {};
    if (Get16(p+6) != 1)      return {};

    const uint8_t* sender_mac = p +  8;
    const uint8_t* sender_ip  = p + 14;
    const uint8_t* target_ip  = p + 24;

    if (memcmp(target_ip, my->our_ip, 4) != 0) return {};

    PacketBuf reply = BuildArp(
        sender_mac,  my->src_mac,
        my->vlan_vid, my->vlan_pcp,
        2,
        my->src_mac, my->our_ip,
        sender_mac,  sender_ip);

    if (my->policy)
        my->policy->Transmit(reply);

    return reply;
}

//-------------------------------------------------------------------------
// Accessors
//-------------------------------------------------------------------------

const string& VirtualInterface::SrcMac() const
{ static string s; s = my->has_src    ? FormatMac(my->src_mac)    : string(); return s; }

const string& VirtualInterface::RouterMac() const
{ static string s; s = my->has_router ? FormatMac(my->router_mac) : string(); return s; }

const string& VirtualInterface::IP() const
{ static string s; s = my->has_ip     ? FormatIP4(my->our_ip)     : string(); return s; }

uint16_t VirtualInterface::Vlan() const { return my->vlan_vid; }
uint8_t  VirtualInterface::Pcp()  const { return my->vlan_pcp; }
