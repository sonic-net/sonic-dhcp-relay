#include <algorithm>
#include <iostream>
#include <iterator>
#include <signal.h>
#include <event2/event.h>
#include <event2/bufferevent.h>
#include <experimental/filesystem>
#include <chrono>
#include <thread>
#include <unistd.h>
#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "mock_relay.h"
#include "mock_table.h"
#include "../src/dhcp4_sender.h"
#include "../src/dhcp4relay_stats.h"
#include <sys/syscall.h>

#include <pcapplusplus/DhcpLayer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/EthLayer.h>
#include <pcapplusplus/UdpLayer.h>
#include <pcapplusplus/PayloadLayer.h>
#include <fcntl.h>
#include <poll.h>
#include <cerrno>
#include <cstring>

using namespace ::testing;
using namespace swss;

extern DHCPCounter_table dhcp_cntr_table;

MOCK_GLOBAL_FUNC1(getifaddrs, int(struct ifaddrs **));
MOCK_GLOBAL_FUNC1(freeifaddrs, void(struct ifaddrs *));
MOCK_GLOBAL_FUNC3(write, ssize_t(int, const void*, size_t));
MOCK_GLOBAL_FUNC7(send_udp, bool(int, uint8_t *, struct sockaddr_in, uint32_t, in_addr, bool, bool));

bool encode_relay_option82(pcpp::DhcpLayer *dhcp_pkt, relay_config *config);
void to_client(pcpp::DhcpLayer* dhcp_pkt, std::unordered_map<std::string, relay_config > *vlans,
                std::string src_ip);
void from_client(pcpp::DhcpLayer *dhcp_pkt, relay_config &config);
extern DHCPCounter_table dhcp_cntr_table;

ssize_t RealWrite(int fd, const void *buf, size_t count) {
    return syscall(SYS_write, fd, buf, count);
}

bool InitConfigPipeForTest() {
    if (config_pipe[0] > 0) {
        if (close(config_pipe[0]) != 0) {
            ADD_FAILURE() << "close config_pipe[0]: " << strerror(errno);
            return false;
        }
        config_pipe[0] = -1;
    }
    if (config_pipe[1] > 0) {
        if (close(config_pipe[1]) != 0) {
            ADD_FAILURE() << "close config_pipe[1]: " << strerror(errno);
            return false;
        }
        config_pipe[1] = -1;
    }
    if (pipe(config_pipe) != 0) {
        ADD_FAILURE() << "pipe config_pipe: " << strerror(errno);
        return false;
    }
    if (fcntl(config_pipe[0], F_SETFL, O_NONBLOCK) == -1) {
        ADD_FAILURE() << "fcntl O_NONBLOCK on config_pipe[0]: " << strerror(errno);
        return false;
    }
    return true;
}

// DHCP options start after the 236-byte BOOTP header and 4-byte magic cookie.
static constexpr size_t kDhcpOptionsOffset = 240;

static const uint8_t *dhcp_buffer_find_option(const uint8_t *dhcp_hdr, uint32_t pkt_len,
                                               uint8_t option_code, uint8_t *option_len) {
    *option_len = 0;
    if (pkt_len <= kDhcpOptionsOffset) {
        return nullptr;
    }
    const uint8_t *opt = dhcp_hdr + kDhcpOptionsOffset;
    const uint8_t *end = dhcp_hdr + pkt_len;
    while (opt < end) {
        if (*opt == pcpp::DHCPOPT_PAD) {
            ++opt;
            continue;
        }
        if (*opt == pcpp::DHCPOPT_END) {
            break;
        }
        if (opt + 1 >= end) {
            break;
        }
        const uint8_t len = opt[1];
        if (*opt == option_code) {
            *option_len = len;
            return opt + 2;
        }
        if (opt + 2 + len > end) {
            break;
        }
        opt += 2 + len;
    }
    return nullptr;
}

static bool dhcp_buffer_has_option82(const uint8_t *dhcp_hdr, uint32_t len) {
    uint8_t opt_len = 0;
    return dhcp_buffer_find_option(dhcp_hdr, len, pcpp::DHCPOPT_DHCP_AGENT_OPTIONS, &opt_len) != nullptr;
}

struct ifaddrs *CreateMockIfaddrs(const std::string &vlan_ip, const std::string &vlan_mask, const std::string &vlan_name,
                                  const std::string &src_ip, const std::string &src_name) {
    struct ifaddrs *mock_ifaddrs = new ifaddrs;
    memset(mock_ifaddrs, 0, sizeof(ifaddrs));

    struct sockaddr_in *addr = new sockaddr_in;
    struct sockaddr_in *mask = new sockaddr_in;
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = inet_addr(vlan_ip.c_str());
    mask->sin_family = AF_INET;
    mask->sin_addr.s_addr = inet_addr(vlan_mask.c_str());

    mock_ifaddrs->ifa_addr = reinterpret_cast<struct sockaddr *>(addr);
    mock_ifaddrs->ifa_netmask = reinterpret_cast<struct sockaddr *>(mask);
    mock_ifaddrs->ifa_name = strdup(vlan_name.c_str());

    struct ifaddrs *mock_ifaddrs_src = new ifaddrs;
    memset(mock_ifaddrs_src, 0, sizeof(ifaddrs));

    struct sockaddr_in *src_addr = new sockaddr_in;
    src_addr->sin_family = AF_INET;
    src_addr->sin_addr.s_addr = inet_addr(src_ip.c_str());

    mock_ifaddrs_src->ifa_addr = reinterpret_cast<struct sockaddr *>(src_addr);
    mock_ifaddrs_src->ifa_name = strdup(src_name.c_str());

    mock_ifaddrs->ifa_next = mock_ifaddrs_src;
    return mock_ifaddrs;
}

void FreeMockIfaddrs(struct ifaddrs *mock_ifaddrs) {
    if (mock_ifaddrs) {
        delete reinterpret_cast<sockaddr_in *>(mock_ifaddrs->ifa_addr);
        delete reinterpret_cast<sockaddr_in *>(mock_ifaddrs->ifa_netmask);
        if (mock_ifaddrs->ifa_next) {
            delete reinterpret_cast<sockaddr_in *>(mock_ifaddrs->ifa_next->ifa_addr);
            free(mock_ifaddrs->ifa_next->ifa_name);
            delete mock_ifaddrs->ifa_next;
        }
        free(mock_ifaddrs->ifa_name);
        delete mock_ifaddrs;
    }
}


TEST(EncodeDecodeTLV, EncodeAndDecode) {
    uint8_t buffer[10] = {};
    uint8_t value[3] = {0x11, 0x22, 0x33};
    uint8_t length = 0;

    size_t encoded_length = encode_tlv(buffer, 1, 3, value, sizeof(buffer));
    EXPECT_EQ(encoded_length, 5);
    EXPECT_EQ(buffer[0], 1);
    EXPECT_EQ(buffer[1], 3);
    EXPECT_EQ(buffer[2], 0x11);
    EXPECT_EQ(buffer[3], 0x22);
    EXPECT_EQ(buffer[4], 0x33);

    uint8_t *decoded_value = decode_tlv(buffer, 1, length, 5);
    ASSERT_NE(decoded_value, nullptr);
    EXPECT_EQ(length, 3);
    EXPECT_EQ(decoded_value[0], 0x11);
    EXPECT_EQ(decoded_value[1], 0x22);
    EXPECT_EQ(decoded_value[2], 0x33);

    uint8_t empty_buffer[2] = {};
    encoded_length = encode_tlv(empty_buffer, OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                                0, nullptr, sizeof(empty_buffer));
    EXPECT_EQ(encoded_length, 2);
    EXPECT_EQ(empty_buffer[0], OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL);
    EXPECT_EQ(empty_buffer[1], 0);

    decoded_value = decode_tlv(empty_buffer, OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                               length, sizeof(empty_buffer));
    ASSERT_NE(decoded_value, nullptr);
    EXPECT_EQ(length, 0);

    uint8_t truncated_buffer[2] = {OPTION82_SUBOPT_VIRTUAL_SUBNET, 1};
    decoded_value = decode_tlv(truncated_buffer, OPTION82_SUBOPT_VIRTUAL_SUBNET,
                               length, sizeof(truncated_buffer));
    EXPECT_EQ(decoded_value, nullptr);
    EXPECT_EQ(length, 0);
}

/* A sub-option whose length runs one byte past options_total_size must be
   rejected. The value spans offset+2 .. offset+2+len-1, so the last byte needs
   options_total_size to be at least offset + TLV_HEADER + len. Here type+len
   occupy 2 bytes and len=3, so 5 value+header bytes need size 5; declaring the
   buffer as size 4 makes the final value byte (index 4) out of bounds. */
TEST(EncodeDecodeTLV, DecodeRejectsTruncatedSubOption) {
    uint8_t buffer[5] = {1, 3, 0x11, 0x22, 0x33};
    uint8_t length = 7;

    /* options_total_size deliberately one byte short of the full TLV. */
    uint8_t *decoded_value = decode_tlv(buffer, 1, length, 4);
    EXPECT_EQ(decoded_value, nullptr);
    EXPECT_EQ(length, 0);
}

/* Boundary: a sub-option that exactly fills options_total_size is valid. */
TEST(EncodeDecodeTLV, DecodeAcceptsExactFit) {
    uint8_t buffer[5] = {1, 3, 0x11, 0x22, 0x33};
    uint8_t length = 0;

    uint8_t *decoded_value = decode_tlv(buffer, 1, length, 5);
    ASSERT_NE(decoded_value, nullptr);
    EXPECT_EQ(length, 3);
}

TEST(sock, sock_open) {
  struct sock_filter ether_relay_filter[] = {
      { 0x6, 0, 0, 0x00040000 },
  };
  const struct sock_fprog ether_relay_fprog = {
      lengthof(ether_relay_filter),
      ether_relay_filter
  };
  EXPECT_GE(sock_open(&ether_relay_fprog), 0);
}

TEST(sock, sock_open_invalid_filter) {
  const struct sock_fprog ether_relay_fprog = {0,{}};
  EXPECT_EQ(sock_open(&ether_relay_fprog), -1);
}

TEST(prepareConfig, prepare_relay_server_config) {
    struct relay_config config{};
    config.servers.push_back("192.168.1.1");
    config.servers.push_back("10.0.0.1");

    prepare_relay_server_config(config);

    ASSERT_EQ(config.servers_sock.size(), 2); 

    EXPECT_EQ(config.servers_sock[0].sin_family, AF_INET);
    EXPECT_EQ(config.servers_sock[0].sin_port, htons(67)); 
    EXPECT_EQ(config.servers_sock[0].sin_addr.s_addr, inet_addr("192.168.1.1"));

    EXPECT_EQ(config.servers_sock[1].sin_family, AF_INET);
    EXPECT_EQ(config.servers_sock[1].sin_port, htons(67));
    EXPECT_EQ(config.servers_sock[1].sin_addr.s_addr, inet_addr("10.0.0.1"));
}

TEST(MuxState, explicit_standby_only) {
    set_dual_tor_enabled(true);
    update_mux_port_state({"Ethernet4", "standby", true});
    EXPECT_TRUE(intf_is_standby("Ethernet4"));
    EXPECT_FALSE(intf_is_standby("Ethernet8"));

    update_mux_port_state({"Ethernet4", "active", true});
    EXPECT_FALSE(intf_is_standby("Ethernet4"));

    update_mux_port_state({"Ethernet4", "unknown", true});
    EXPECT_FALSE(intf_is_standby("Ethernet4"));
    EXPECT_FALSE(intf_is_standby("Ethernet8"));

    update_mux_port_state({"Ethernet4", "", false});
    EXPECT_FALSE(intf_is_standby("Ethernet4"));
    set_dual_tor_enabled(false);
}

TEST(MuxState, standby_filter_requires_dualtor) {
    update_mux_port_state({"Ethernet4", "standby", true});
    set_dual_tor_enabled(false);
    EXPECT_FALSE(intf_is_standby("Ethernet4"));

    set_dual_tor_enabled(true);
    EXPECT_TRUE(intf_is_standby("Ethernet4"));

    set_dual_tor_enabled(false);
    update_mux_port_state({"Ethernet4", "", false});
}

TEST(MuxState, manager_updates_main_thread_cache) {
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
        .Times(3)
        .WillRepeatedly(Invoke(RealWrite));

    set_dual_tor_enabled(true);
    DHCPMgr dhcp_mgr;
    std::unordered_map<std::string, relay_config> vlans;
    std::deque<swss::KeyOpFieldsValuesTuple> entries;

    entries.emplace_back("Ethernet12", "SET",
                         std::vector<swss::FieldValueTuple>{{"state", "standby"}});
    dhcp_mgr.process_mux_cable_notification(entries);
    config_event_callback(config_pipe[0], 0, &vlans);
    EXPECT_TRUE(intf_is_standby("Ethernet12"));

    entries.clear();
    entries.emplace_back("Ethernet12", "SET",
                         std::vector<swss::FieldValueTuple>{{"state", "active"}});
    dhcp_mgr.process_mux_cable_notification(entries);
    config_event_callback(config_pipe[0], 0, &vlans);
    EXPECT_FALSE(intf_is_standby("Ethernet12"));

    entries.clear();
    entries.emplace_back("Ethernet12", "DEL", std::vector<swss::FieldValueTuple>{});
    dhcp_mgr.process_mux_cable_notification(entries);
    config_event_callback(config_pipe[0], 0, &vlans);
    EXPECT_FALSE(intf_is_standby("Ethernet12"));
    set_dual_tor_enabled(false);
}

TEST(MuxState, manager_ignores_set_without_state) {
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
        .Times(0);

    set_dual_tor_enabled(true);
    DHCPMgr dhcp_mgr;
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    update_mux_port_state({"Ethernet16", "standby", true});
    entries.emplace_back("Ethernet16", "SET",
                         std::vector<swss::FieldValueTuple>{{"health", "healthy"}});
    dhcp_mgr.process_mux_cable_notification(entries);
    EXPECT_TRUE(intf_is_standby("Ethernet16"));
    set_dual_tor_enabled(false);
    update_mux_port_state({"Ethernet16", "", false});
}

TEST(MuxState, dual_tor_reenable_refreshes_cleared_cache) {
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(RealWrite));

    auto mux_state_db = std::make_shared<swss::DBConnector>("STATE_DB", 0);
    swss::Table mux_table(mux_state_db.get(), "HW_MUX_CABLE_TABLE");
    mux_table.set("Ethernet24", {{"state", "standby"}});
    update_mux_port_state({"Ethernet24", "standby", true});
    std::unordered_map<std::string, relay_config> vlans;

    event_config disable_event{
        DHCPv4_RELAY_DUAL_TOR_UPDATE, new relay_config{}};
    static_cast<relay_config *>(disable_event.msg)->is_add = false;
    ASSERT_EQ(write(config_pipe[1], &disable_event, sizeof(disable_event)),
              static_cast<ssize_t>(sizeof(disable_event)));
    config_event_callback(config_pipe[0], 0, &vlans);
    EXPECT_FALSE(intf_is_standby("Ethernet24"));

    event_config enable_event{
        DHCPv4_RELAY_DUAL_TOR_UPDATE, new relay_config{}};
    static_cast<relay_config *>(enable_event.msg)->is_add = true;
    ASSERT_EQ(write(config_pipe[1], &enable_event, sizeof(enable_event)),
              static_cast<ssize_t>(sizeof(enable_event)));
    config_event_callback(config_pipe[0], 0, &vlans);
    EXPECT_TRUE(intf_is_standby("Ethernet24"));

    set_dual_tor_enabled(false);
    testing_db::reset();
    refresh_mux_port_state();
}

TEST(MuxState, standby_request_has_no_forwarding_or_counter_side_effects) {
    const std::string vlan = "VlanStandbyTest";
    dhcp_cntr_table.initialize_interface(vlan);
    auto counters_before = dhcp_cntr_table.get_counters_data().at(vlan);

    pcpp::MacAddress client_mac("00:0e:86:11:c0:75");
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    std::unordered_map<std::string, relay_config> vlans = {{vlan, relay_config{}}};
    set_dual_tor_enabled(true);
    update_mux_port_state({"Ethernet20", "standby", true});

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    process_client_packet(&dhcp_layer, "Ethernet20", vlan, 0, &vlans);

    auto counters_after = dhcp_cntr_table.get_counters_data().at(vlan);
    EXPECT_EQ(counters_after.RX, counters_before.RX);
    EXPECT_EQ(counters_after.TX, counters_before.TX);

    set_dual_tor_enabled(false);
    update_mux_port_state({"Ethernet20", "", false});
    dhcp_cntr_table.remove_interface(vlan);
}

TEST(prepareConfig, prepare_vlan_sockets) {
  struct relay_config config{};
  config.link_address.sin_addr.s_addr = htonl(0x01010101);
  struct iphdr ip_hdr;
  std::string s_addr = "1.1.1.1";
  inet_pton(AF_INET, s_addr.c_str(), &ip_hdr.saddr);

  config.servers.push_back("3.3.3.3");
  config.servers.push_back("4.4.4.4");

  config.vlan = "Vlan200";
  EXPECT_EQ(prepare_vlan_sockets(config), 0);
  EXPECT_GE(config.client_sock, 0);
}

TEST(prepareConfig, prepare_vrf_sockets) {
    struct relay_config config{};
    config.vrf = "default";

    EXPECT_EQ(prepare_vrf_sockets(config), 0);
    EXPECT_GE(config.vrf_sock, 0);
    EXPECT_GE(vrf_sock_map["default"].sock, 0);
    EXPECT_EQ(vrf_sock_map["default"].ref_count, 1);
    vrf_sock_map.clear();
}

static void expect_mapping(
        const std::unordered_map<std::string, std::string> &mappings,
        const std::string &key,
        const std::string &value) {
    auto mapping = mappings.find(key);
    ASSERT_NE(mapping, mappings.end());
    EXPECT_EQ(mapping->second, value);
}

TEST(prepareConfig, update_vlan_mapping) {
    swss::Table vlan_member_table(config_db.get(), "VLAN_MEMBER");
    swss::Table portchannel_member_table(config_db.get(), "PORTCHANNEL_MEMBER");
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");
    vlan_map.clear();
    portchannel_map.clear();

    std::string key = "Vlan200|Ethernet8";
    std::string portchannel_key = "Vlan200|PortChannel1005";
    std::string member_key = "PortChannel1005|Ethernet12";
    std::string invalid_member_key = "PortChannel1005|";
    std::string unrelated_member_key = "PortChannel1006|Ethernet16";
    std::vector<std::pair<std::string, std::string>> values = {
            {"tagging_mode", "untagged"},
    };

    std::string vlan_key = "Vlan200";
    std::vector<std::pair<std::string, std::string>> vlan_values = {
         {"vrf_name", "VrfRed"},
    };
        
    vlan_member_table.set(key, values);
    vlan_member_table.set(portchannel_key, values);
    portchannel_member_table.set(member_key, values);
    portchannel_member_table.set(invalid_member_key, values);
    portchannel_member_table.set(unrelated_member_key, values);
    vlan_interface_table.set(vlan_key, vlan_values);
    
    // add case 
    update_vlan_mapping(vlan_key, true);
    
    auto direct_vlan = vlan_map.find("Ethernet8");
    ASSERT_NE(direct_vlan, vlan_map.end());
    EXPECT_EQ(direct_vlan->second, vlan_key);
    auto portchannel_vlan = vlan_map.find("PortChannel1005");
    ASSERT_NE(portchannel_vlan, vlan_map.end());
    EXPECT_EQ(portchannel_vlan->second, vlan_key);
    auto member = portchannel_map.find("Ethernet12");
    ASSERT_NE(member, portchannel_map.end());
    EXPECT_EQ(member->second, "PortChannel1005");
    EXPECT_EQ(portchannel_map.find(""), portchannel_map.end());
    EXPECT_EQ(portchannel_map.find("Ethernet16"), portchannel_map.end());
    auto vlan_vrf = vlan_vrf_map.find(vlan_key);
    ASSERT_NE(vlan_vrf, vlan_vrf_map.end());
    EXPECT_EQ(vlan_vrf->second, "VrfRed");
    EXPECT_EQ(get_vlan_from_interface("Ethernet8"), vlan_key);
    EXPECT_EQ(get_vlan_from_interface("Ethernet12"), vlan_key);

    vlan_map["Ethernet12"] = "Vlan300";
    EXPECT_EQ(get_vlan_from_interface("Ethernet12"), "Vlan300");
    vlan_map.erase("Ethernet12");

    //delete case
    update_vlan_mapping(vlan_key, false);
    
    EXPECT_EQ(vlan_map.find("Ethernet8"), vlan_map.end());
    EXPECT_EQ(vlan_map.find("PortChannel1005"), vlan_map.end());
    EXPECT_EQ(portchannel_map.find("Ethernet12"), portchannel_map.end());
    EXPECT_EQ(vlan_vrf_map.find(vlan_key), vlan_vrf_map.end());

    vlan_member_table.del(key);
    vlan_member_table.del(portchannel_key);
    portchannel_member_table.del(member_key);
    portchannel_member_table.del(invalid_member_key);
    portchannel_member_table.del(unrelated_member_key);
    vlan_interface_table.del(vlan_key);
    vlan_map.clear();
    portchannel_map.clear();
}

struct VlanRoutingContextCase {
    std::vector<swss::FieldValueTuple> fields;
    std::string expected_vrf;
};

static const VlanRoutingContextCase vlan_routing_context_cases[] = {
    {{}, "default"},
    {{{"vrf_name", "VrfRed"}}, "VrfRed"},
    {{{"vnet_name", "VnetBlue"}}, "VnetBlue"},
    {{{"vnet_name", "VnetBlue"}, {"vrf_name", "VrfRed"}}, "VrfRed"},
    {{{"vrf_name", ""}, {"vnet_name", "VnetBlue"}}, "VnetBlue"},
    {{{"vnet_name", ""}}, "default"},
    {{{"vrf_name", ""}, {"vnet_name", ""}}, "default"},
};

TEST(prepareConfig, update_vlan_mapping_vnet_fallback) {
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");
    const std::string vlan = "Vlan4090";
    for (const auto &test_case : vlan_routing_context_cases) {
        SCOPED_TRACE(test_case.expected_vrf);
        vlan_interface_table.del(vlan);
        vlan_interface_table.set(vlan, test_case.fields);
        update_vlan_mapping(vlan, true);
        expect_mapping(vlan_vrf_map, vlan, test_case.expected_vrf);
    }
    vlan_interface_table.del(vlan);
    update_vlan_mapping(vlan, false);
}

TEST(prepareConfig, update_vlan_mapping_stale_delete) {
    swss::Table vlan_member_table(config_db.get(), "VLAN_MEMBER");
    swss::Table portchannel_member_table(config_db.get(), "PORTCHANNEL_MEMBER");
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");
    std::vector<std::pair<std::string, std::string>> values = {
            {"tagging_mode", "untagged"},
    };
    std::vector<std::pair<std::string, std::string>> vlan_values = {
            {"vrf_name", "default"},
    };

    vlan_map.clear();
    portchannel_map.clear();
    vlan_member_table.set("Vlan100|PortChannel1005", values);
    vlan_member_table.set("Vlan200|PortChannel1005", values);
    portchannel_member_table.set("PortChannel1005|Ethernet12", values);
    vlan_interface_table.set("Vlan100", vlan_values);
    vlan_interface_table.set("Vlan200", vlan_values);

    update_vlan_mapping("Vlan100", true);
    update_vlan_mapping("Vlan200", true);
    dhcp_cntr_table.increment_counter("Vlan200", "RX", DHCPv4_MESSAGE_TYPE_DISCOVER);

    vlan_member_table.del("Vlan100|PortChannel1005");
    update_vlan_mapping("Vlan100", false);
    expect_mapping(vlan_map, "PortChannel1005", "Vlan200");
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1005");
    auto counters = dhcp_cntr_table.get_counters_data();
    ASSERT_EQ(counters.count("Vlan200"), 1);
    EXPECT_EQ(counters.at("Vlan200").RX.at(counter_map.at(DHCPv4_MESSAGE_TYPE_DISCOVER)), 1);

    vlan_member_table.del("Vlan200|PortChannel1005");
    portchannel_member_table.del("PortChannel1005|Ethernet12");
    update_vlan_mapping("Vlan200", false);
    EXPECT_EQ(vlan_map.find("PortChannel1005"), vlan_map.end());
    EXPECT_EQ(portchannel_map.find("Ethernet12"), portchannel_map.end());
    EXPECT_EQ(dhcp_cntr_table.get_counters_data().count("Vlan200"), 0);

    vlan_interface_table.del("Vlan100");
    vlan_interface_table.del("Vlan200");
    vlan_map.clear();
    portchannel_map.clear();
}

TEST(relayConfig, handle_vlan_events) {
    event_config event;
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1)) 
                     .WillRepeatedly(Invoke(RealWrite));
    std::unordered_map<std::string, relay_config> vlans;
    
    swss::Table vlan_member_table(config_db.get(), "VLAN_MEMBER");
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");

    std::string key = "Vlan200|Ethernet8";
    std::vector<std::pair<std::string, std::string>> values = {
            {"tagging_mode", "untagged"},
    };

    std::string vlan_key = "Vlan200";
    std::vector<std::pair<std::string, std::string>> vlan_values = {
         {"vrf_name", "VrfRed"},
    };

    vlan_member_table.set(key, values);
    vlan_interface_table.set(vlan_key, vlan_values);
  
    // Both addresses come from the config message; the kernel is not consulted.
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).Times(0);
    relay_config *config = new relay_config();
    config->vlan = "Vlan200";
    config->is_add = true;
    config->link_address.sin_family = AF_INET;
    config->link_address.sin_addr.s_addr = inet_addr("1.1.1.1");
    config->link_address_netmask.sin_family = AF_INET;
    config->link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    config->source_interface = "Ethernet8";
    config->src_intf_sel_addr.sin_family = AF_INET;
    config->src_intf_sel_addr.sin_addr.s_addr = inet_addr("2.2.2.2");
    config->servers = {"192.168.1.1","10.0.0.1"};
    config->vrf = "default";
    config->max_hop_count = 2;
    event.type = DHCPv4_RELAY_CONFIG_UPDATE;
    event.msg = static_cast<void *>(config);
    
    int pipe_fds[2];
    ASSERT_NE(pipe(pipe_fds), -1);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    ASSERT_TRUE(vlans.find("Vlan200") != vlans.end());
    EXPECT_EQ(vlans["Vlan200"].max_hop_count, 2);

    ASSERT_EQ(vlans["Vlan200"].servers_sock.size(), 2);

    EXPECT_EQ(vlans["Vlan200"].servers_sock[0].sin_family, AF_INET);
    EXPECT_EQ(vlans["Vlan200"].servers_sock[0].sin_port, htons(67));
    EXPECT_EQ(vlans["Vlan200"].servers_sock[0].sin_addr.s_addr, inet_addr("192.168.1.1"));

    EXPECT_EQ(vlans["Vlan200"].servers_sock[1].sin_family, AF_INET);
    EXPECT_EQ(vlans["Vlan200"].servers_sock[1].sin_port, htons(67));
    EXPECT_EQ(vlans["Vlan200"].servers_sock[1].sin_addr.s_addr, inet_addr("10.0.0.1"));

    EXPECT_EQ(vlans["Vlan200"].link_address.sin_addr.s_addr, inet_addr("1.1.1.1"));
    EXPECT_EQ(vlans["Vlan200"].link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.0"));
    EXPECT_EQ(vlans["Vlan200"].source_interface, "Ethernet8");
    EXPECT_EQ(vlans["Vlan200"].src_intf_sel_addr.sin_addr.s_addr, inet_addr("2.2.2.2"));
    
    EXPECT_GE(vlans["Vlan200"].vrf_sock, 0);
    EXPECT_GE(vrf_sock_map["default"].sock, 0);
    EXPECT_EQ(vrf_sock_map["default"].ref_count, 1);

    EXPECT_GE(vlans["Vlan200"].client_sock, 0);

    /*Vlan deletion.*/
    relay_config *config_del = new relay_config();
    config_del->vlan = "Vlan200";
    config_del->is_add = false;
   
    vlans["Vlan200"].client_sock = -1; 
    vlans["Vlan200"].vrf_sock = -1; 
    event.msg = static_cast<void *>(config_del);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    
    config_event_callback(pipe_fds[0], 0, &vlans);
    ASSERT_TRUE(vlans.find("Vlan200") == vlans.end());
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, max_hop_count_config_event_propagates_updates) {
    EXPECT_EQ(relay_config{}.max_hop_count, MAX_HOP_COUNT);
    EXPECT_EQ(MAX_HOP_COUNT, 16);

    int pipe_fds[2];
    ASSERT_NE(pipe(pipe_fds), -1);
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(RealWrite));

    std::unordered_map<std::string, relay_config> vlans;
    vlans["Vlan100"].vlan = "Vlan100";

    event_config event;
    event.type = DHCPv4_RELAY_CONFIG_UPDATE;

    relay_config *config = new relay_config();
    config->vlan = "Vlan100";
    config->is_add = true;
    config->max_hop_count = 2;
    event.msg = static_cast<void *>(config);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);
    EXPECT_EQ(vlans["Vlan100"].max_hop_count, 2);

    config = new relay_config();
    config->vlan = "Vlan100";
    config->is_add = true;
    config->max_hop_count = 8;
    event.msg = static_cast<void *>(config);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);
    EXPECT_EQ(vlans["Vlan100"].max_hop_count, 8);

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_interface_events) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;
    vlans["Vlan100"].vlan = "Vlan100";

    relay_config *config = new relay_config();
    config->vlan = "Vlan100";
    config->is_add = true;
    config->source_interface = "Loopback0";
    config->src_intf_sel_addr.sin_family = AF_INET;
    config->src_intf_sel_addr.sin_addr.s_addr = inet_addr("192.168.1.1");
    
    event_config event;
    event.type = DHCPv4_RELAY_INTERFACE_UPDATE;
    event.msg = static_cast<void *>(config);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    ASSERT_TRUE(vlans.find("Vlan100") != vlans.end());
    EXPECT_EQ(vlans["Vlan100"].source_interface, "Loopback0");
    EXPECT_EQ(vlans["Vlan100"].src_intf_sel_addr.sin_family, AF_INET);
    EXPECT_EQ(vlans["Vlan100"].src_intf_sel_addr.sin_addr.s_addr, inet_addr("192.168.1.1"));

    event.type = DHCPv4_SERVER_IP_UPDATE;
    global_dhcp_server_ip = "192.168.1.1";
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_EQ(vlans["Vlan100"].servers_sock[0].sin_family, AF_INET);
    EXPECT_EQ(vlans["Vlan100"].servers_sock[0].sin_port, htons(67));
    EXPECT_EQ(vlans["Vlan100"].servers_sock[0].sin_addr.s_addr, inet_addr("192.168.1.1"));

    event.type = DHCPv4_SERVER_FEATURE_UPDATE;
    event.msg = NULL;
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_interface_events_unknown_vlan) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;

    relay_config *config = new relay_config();
    config->vlan = "Vlan999";
    config->is_add = true;
    config->src_intf_sel_addr.sin_family = AF_INET;
    config->src_intf_sel_addr.sin_addr.s_addr = inet_addr("10.0.0.1");

    event_config event;
    event.type = DHCPv4_RELAY_INTERFACE_UPDATE;
    event.msg = static_cast<void *>(config);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_TRUE(vlans.find("Vlan999") == vlans.end());

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, vlan_address_binds_and_retries) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;
    vlans["Vlan300"].vlan = "Vlan300";
    auto &config = vlans["Vlan300"];
    auto send_address = [&](const char *address, const char *netmask) {
        relay_config *update = new relay_config();
        update->vlan = "Vlan300";
        update->link_address.sin_family = AF_INET;
        update->link_address.sin_addr.s_addr = inet_addr(address);
        update->link_address_netmask.sin_family = AF_INET;
        update->link_address_netmask.sin_addr.s_addr = inet_addr(netmask);
        event_config event{DHCPv4_RELAY_INTERFACE_UPDATE, update};
        ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
        config_event_callback(pipe_fds[0], 0, &vlans);
    };

    send_address("192.0.2.1", "255.255.255.0");
    EXPECT_GT(config.client_sock, 0);
    const int bound_sock = config.client_sock;

    // The same address keeps the bound socket; a netmask change alone does not rebind.
    send_address("192.0.2.1", "255.255.255.128");
    EXPECT_EQ(config.client_sock, bound_sock);
    EXPECT_EQ(config.link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.128"));

    // After a failed bind the address is kept but unbound; the next event retries.
    close(config.client_sock);
    config.client_sock = 0;
    send_address("192.0.2.1", "255.255.255.128");
    EXPECT_GT(config.client_sock, 0);

    // A new address binds a new socket; no address leaves none bound.
    send_address("192.0.2.2", "255.255.255.0");
    EXPECT_GT(config.client_sock, 0);
    EXPECT_EQ(config.link_address.sin_addr.s_addr, inet_addr("192.0.2.2"));
    send_address("0.0.0.0", "0.0.0.0");
    EXPECT_EQ(config.client_sock, 0);
    EXPECT_EQ(config.link_address.sin_addr.s_addr, INADDR_ANY);

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_vlan_member_events) {
    swss::Table portchannel_member_table(config_db.get(), "PORTCHANNEL_MEMBER");
    std::vector<std::pair<std::string, std::string>> values = {
            {"NULL", "NULL"},
    };
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).Times(0);
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;
    vlans["Vlan100"].vlan = "Vlan100";
    vlans["Vlan100"].client_sock = -1;
    vlans["Vlan100"].link_address.sin_addr.s_addr = inet_addr("192.168.1.1");
    vlans["Vlan100"].is_add = true;
    vlans["Vlan200"].vlan = "Vlan200";
    vlans["Vlan200"].client_sock = -1;
    vlans["Vlan200"].is_add = true;
    vlan_map.clear();
    portchannel_map.clear();
    portchannel_member_table.set("PortChannel1005|Ethernet12", values);

    vlan_member_config *vlan_config = new vlan_member_config();

    vlan_config->is_add = true;
    vlan_config->interface = "PortChannel1005";
    vlan_config->vlan = "Vlan100";

    event_config event;
    event.type = DHCPv4_RELAY_VLAN_MEMBER_UPDATE;
    event.msg = static_cast<void *>(vlan_config);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    expect_mapping(vlan_map, "PortChannel1005", "Vlan100");
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1005");
    // A member change rebinds the client socket to the stored VLAN address.
    EXPECT_GT(vlans["Vlan100"].client_sock, 0);
    EXPECT_EQ(vlans["Vlan100"].link_address.sin_addr.s_addr, inet_addr("192.168.1.1"));

    vlan_member_config *vlan_config_move = new vlan_member_config();
    vlan_config_move->is_add = true;
    vlan_config_move->interface = "PortChannel1005";
    vlan_config_move->vlan = "Vlan200";
    event.msg = static_cast<void *>(vlan_config_move);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);
    expect_mapping(vlan_map, "PortChannel1005", "Vlan200");
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1005");

    vlan_member_config *vlan_config_del = new vlan_member_config();

    vlans["Vlan100"].client_sock = -1;
    vlan_config_del->is_add = false ;
    vlan_config_del->interface = "PortChannel1005";
    vlan_config_del->vlan = "Vlan100";

    event.msg = static_cast<void *>(vlan_config_del);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    expect_mapping(vlan_map, "PortChannel1005", "Vlan200");
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1005");
    EXPECT_EQ(vlans["Vlan100"].client_sock, -1);

    vlan_member_config *current_vlan_config_del = new vlan_member_config();
    vlans["Vlan200"].client_sock = -1;
    current_vlan_config_del->is_add = false;
    current_vlan_config_del->interface = "PortChannel1005";
    current_vlan_config_del->vlan = "Vlan200";
    event.msg = static_cast<void *>(current_vlan_config_del);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_EQ(vlan_map.find("PortChannel1005"), vlan_map.end());
    EXPECT_EQ(portchannel_map.find("Ethernet12"), portchannel_map.end());

    portchannel_member_table.del("PortChannel1005|Ethernet12");
    vlan_map.clear();
    portchannel_map.clear();
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_portchannel_member_events) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;
    vlan_map["PortChannel1005"] = "Vlan100";
    portchannel_map.clear();

    event_config event;
    event.type = DHCPv4_RELAY_PORTCHANNEL_MEMBER_UPDATE;
    auto process_member = [&](const std::string &portchannel, bool is_add) {
        portchannel_member_config *member = new portchannel_member_config();
        member->is_add = is_add;
        member->interface = "Ethernet12";
        member->portchannel = portchannel;
        event.msg = static_cast<void *>(member);
        EXPECT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
        config_event_callback(pipe_fds[0], 0, &vlans);
    };

    process_member("PortChannel1004", true);
    EXPECT_EQ(portchannel_map.find("Ethernet12"), portchannel_map.end());

    process_member("PortChannel1005", true);
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1005");

    vlan_map["PortChannel1006"] = "Vlan100";
    process_member("PortChannel1006", true);
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1006");

    process_member("PortChannel1005", false);
    expect_mapping(portchannel_map, "Ethernet12", "PortChannel1006");

    process_member("PortChannel1006", false);
    EXPECT_EQ(portchannel_map.find("Ethernet12"), portchannel_map.end());

    vlan_map.erase("PortChannel1005");
    vlan_map.erase("PortChannel1006");
    portchannel_map.clear();
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_vlan_interface_events) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).Times(0);
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);

    std::unordered_map<std::string, relay_config> vlans;
    vlans["Vlan100"].vlan = "Vlan100";
    vlans["Vlan100"].is_add = true;

    vlan_interface_config *vlan_config = new vlan_interface_config();

    vlan_config->vlan = "Vlan100";
    vlan_config->vrf = "VrfRed";

    event_config event;
    event.type = DHCPv4_RELAY_VLAN_INTERFACE_UPDATE;
    event.msg = static_cast<void *>(vlan_config);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    expect_mapping(vlan_vrf_map, "Vlan100", "VrfRed");

    vlan_interface_config *vlan_intf_config = new vlan_interface_config();

    // The VLAN has an address but its socket is not bound, as after a failed bind.
    vlans["Vlan100"].client_sock = 0;
    vlans["Vlan100"].link_address.sin_family = AF_INET;
    vlans["Vlan100"].link_address.sin_addr.s_addr = inet_addr("192.168.5.5");
    vlans["Vlan100"].link_address_netmask.sin_family = AF_INET;
    vlans["Vlan100"].link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    vlan_intf_config->vlan = "Vlan100";

    event.msg = static_cast<void *>(vlan_intf_config);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    // A VLAN interface event without a VRF retries the bind with the stored address.
    EXPECT_GT(vlans["Vlan100"].client_sock, 0);
    EXPECT_EQ(vlans["Vlan100"].link_address.sin_addr.s_addr, inet_addr("192.168.5.5"));
    EXPECT_EQ(vlans["Vlan100"].link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.0"));

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST(relayConfig, handle_port_table_events) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);
    std::unordered_map<std::string, relay_config> vlans;

    port_config *port_msg = new port_config();

    port_msg->phy_interface = "Ethernet12";
    port_msg->alias = "eth12";
    port_msg->is_add = true;

    event_config event;
    event.type = DHCPv4_RELAY_PORT_UPDATE;
    event.msg = static_cast<void *>(port_msg);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_EQ(interface_list[0], "Ethernet12");
    EXPECT_EQ(phy_interface_alias_map["Ethernet12"], "eth12");

    port_config *port_msg_del = new port_config();

    port_msg_del->phy_interface = "Ethernet12";
    port_msg_del->is_add = false;

    event.msg = static_cast<void *>(port_msg_del);

    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);

    config_event_callback(pipe_fds[0], 0, &vlans);
    EXPECT_EQ(std::find(interface_list.begin(), interface_list.end(), "Ethernet12"), interface_list.end());
    EXPECT_EQ(phy_interface_alias_map.count("Ethernet12"), 0);

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}
TEST(relay, signal_init) {
  signal_init();
  EXPECT_NE((uintptr_t)ev_sigint, NULL);
  EXPECT_NE((uintptr_t)ev_sigterm, NULL);
}

MOCK_GLOBAL_FUNC1(event_base_dispatch, int(struct event_base *));
MOCK_GLOBAL_FUNC2(event_add, int(struct event *, const struct timeval *));

TEST(relay, signal_start) {
  EXPECT_GLOBAL_CALL(event_add, event_add(_, NULL)).Times(5)
                    .WillOnce(Return(-1))
                    .WillOnce(Return(0)).WillOnce(Return(-1))
                    .WillOnce(Return(0)).WillOnce(Return(0));
  EXPECT_EQ(signal_start(), -1);
  EXPECT_EQ(signal_start(), -1);
  EXPECT_GLOBAL_CALL(event_base_dispatch, event_base_dispatch(_)).Times(1).WillOnce(Return(-1));
  EXPECT_EQ(signal_start(), 0);
}

TEST(DHCPMgrTest, initialize_config_listener) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    dhcpMgr.initialize_config_listener();
    
    swss::Table dhcp_table(config_db.get(), "DHCPV4_RELAY");
    swss::Table intf_table(config_db.get(), "INTERFACE");
    swss::Table loopback_intf_table(config_db.get(), "LOOPBACK_INTERFACE");
    swss::Table portchannel_intf_table(config_db.get(), "PORTCHANNEL_INTERFACE");
    swss::Table metadata_table(config_db.get(), "DEVICE_METADATA");
    swss::Table vlan_member_table(config_db.get(), "VLAN_MEMBER");
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");
    swss::Table port_table(config_db.get(), "PORT");

    std::string vlan_member_key = "Vlan200|Ethernet8";
    std::vector<std::pair<std::string, std::string>> vlan_member_values = {
            {"tagging_mode", "untagged"},
    };
   
    std::string vlan_interface_key = "Vlan200|200.200.200.1/24";
    std::vector<std::pair<std::string, std::string>> vlan_interface_values = {
            {"vrf_name", "VrfRed"},
    };

    std::string vlan = "Vlan200";
    std::vector<std::pair<std::string, std::string>> dhcp_values = {
            {"dhcpv4_servers", "1.1.1.1,1.1.1.2"},
	    {"server_vrf", "VrfRed"},
            {"source_interface", "Ethernet4"},
	    {"agent_relay_mode", "discard"},
	    {"link_selection", "enable"},
	    {"server_id_override", "enable"},
	    {"vrf_selection", "enable"},
	    {"max_hop_count", "16"}
    };

    dhcp_table.set(vlan, dhcp_values);

    std::string intf_key = "Ethernet4|192.168.1.1/24";
    std::vector<std::pair<std::string, std::string>> intf_values = {
            {"NULL", "NULL"},
    };

    intf_table.set(intf_key, intf_values);
    loopback_intf_table.set(intf_key, intf_values);
    portchannel_intf_table.set(intf_key, intf_values);

    std::string metadata_key = "localhost";
    std::vector<std::pair<std::string, std::string>> metadata_values = {
            {"hostname", "newHost"},
            {"mac", "00:11:22:33:44:55"}
    };

    std::vector<std::pair<std::string, std::string>> port_values = {
            {"alias", "eth12"},
    };
    metadata_table.set("host", metadata_values);
    metadata_table.set(metadata_key, metadata_values);
    vlan_member_table.set(vlan_member_key, vlan_member_values);
    vlan_interface_table.set(vlan_interface_key, intf_values);
    vlan_interface_table.set(vlan, vlan_interface_values);
    port_table.set("Ethernet12", port_values);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    dhcpMgr.stop_db_updates();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_EQ(vlans_copy[vlan].max_hop_count, 16);
    dhcp_table.del(vlan);
}

TEST(DHCPMgrTest, process_relay_and_vlan_interface_routing_context) {
    const struct {
        std::vector<swss::FieldValueTuple> config_fields;
        std::string operation;
        std::vector<swss::FieldValueTuple> state_fields;
        bool expect_event;
        std::string expected_vrf;
    } interface_cases[] = {
        {{{"vrf_name", "VrfRed"}}, "SET", {{"vrf", "VrfRed"}}, true, "VrfRed"},
        {{{"vnet_name", "VnetBlue"}}, "SET", {{"vrf", "VnetBlue"}}, true, "VnetBlue"},
        {{}, "SET", {{"vrf", ""}}, true, "default"},
        {{{"vrf_name", "VrfRed"}}, "SET", {{"vrf", "VrfBlue"}}, false, ""},
        {{{"vrf_name", "VrfRed"}}, "SET", {{"vrf", ""}}, false, ""},
        {{{"vnet_name", "VnetBlue"}}, "SET", {{"state", "ok"}}, true, ""},
        {{{"vnet_name", "VnetBlue"}}, "SET", {}, true, ""},
        {{{"vnet_name", "VnetBlue"}}, "DEL", {}, true, ""},
        {{}, "DEL", {}, true, ""},
    };
    size_t interface_events = 0;
    for (const auto &test_case : interface_cases) {
        interface_events += test_case.expect_event;
    }
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
        .Times(std::size(vlan_routing_context_cases) + interface_events + 1)
        .WillRepeatedly(Invoke(RealWrite));
    swss::Table vlan_interface_table(config_db.get(), "VLAN_INTERFACE");
    const std::string vlan = "Vlan4090";
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    event_config event;
    entries.emplace_back(vlan, "SET",
                         std::vector<swss::FieldValueTuple>{{"dhcpv4_servers", "192.0.2.1"}});

    for (const auto &test_case : vlan_routing_context_cases) {
        SCOPED_TRACE(test_case.expected_vrf);
        vlan_interface_table.del(vlan);
        vlan_interface_table.set(vlan, test_case.fields);
        dhcp_mgr.process_relay_notification(entries);
        ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
        ASSERT_EQ(event.type, DHCPv4_RELAY_CONFIG_UPDATE);
        std::unique_ptr<relay_config> config(static_cast<relay_config *>(event.msg));
        ASSERT_NE(config, nullptr);
        EXPECT_EQ(config->vrf, test_case.expected_vrf);
        EXPECT_EQ(vlans_copy.at(vlan).vrf, test_case.expected_vrf);
    }

    vlan_interface_table.set(vlan, {{"vnet_name", "VnetBlue"}});
    entries.clear();
    entries.emplace_back(vlan, "SET",
                         std::vector<swss::FieldValueTuple>{{"dhcpv4_servers", "192.0.2.1"},
                                                            {"server_vrf", "VrfServer"}});
    dhcp_mgr.process_relay_notification(entries);
    ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
    ASSERT_EQ(event.type, DHCPv4_RELAY_CONFIG_UPDATE);
    std::unique_ptr<relay_config> server_config(static_cast<relay_config *>(event.msg));
    ASSERT_NE(server_config, nullptr);
    EXPECT_EQ(server_config->vrf, "VrfServer");

    for (const auto &test_case : interface_cases) {
        SCOPED_TRACE(test_case.operation + " " + test_case.expected_vrf);
        vlan_interface_table.del(vlan);
        if (!test_case.config_fields.empty()) {
            vlan_interface_table.set(vlan, test_case.config_fields);
        }
        entries.clear();
        entries.emplace_back(vlan, test_case.operation, test_case.state_fields);
        dhcp_mgr.process_vlan_interface_notification(entries);
        pollfd readiness{config_pipe[0], POLLIN, 0};
        ASSERT_EQ(poll(&readiness, 1, 0), test_case.expect_event ? 1 : 0);
        if (!test_case.expect_event) {
            continue;
        }
        ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
        ASSERT_EQ(event.type, DHCPv4_RELAY_VLAN_INTERFACE_UPDATE);
        std::unique_ptr<vlan_interface_config> config(static_cast<vlan_interface_config *>(event.msg));
        ASSERT_NE(config, nullptr);
        EXPECT_EQ(config->vlan, vlan);
        EXPECT_EQ(config->vrf, test_case.expected_vrf);
    }
    vlan_interface_table.del(vlan);
    vlans_copy.erase(vlan);
    close(config_pipe[0]);
    close(config_pipe[1]);
    config_pipe[0] = config_pipe[1] = -1;
}

TEST(DHCPMgrTest, process_vlan_interface_address_notifications) {
    // Address keys belong to process_interface_state_notification(); only a relayed
    // VLAN's own key sends a routing context update here.
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(2).WillRepeatedly(Invoke(RealWrite));
    const std::string vlan = "Vlan4090";
    vlans_copy[vlan].vlan = vlan;
    vlans_copy[vlan].vrf = "VnetBlue";
    vlan_vrf_map[vlan] = "VnetBlue";
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    for (const auto &operation : {"SET", "DEL"}) {
        for (const auto &key : {"Vlan4090|192.0.2.1/24", "Vlan4090|2001:db8::1/64",
                               "Ethernet0", "Ethernet0|192.0.2.1/24",
                               "Vlan4089", "Vlan4089|192.0.2.1/24", "Vlan4090"}) {
            entries.emplace_back(key, operation, std::vector<swss::FieldValueTuple>{});
        }
    }
    dhcp_mgr.process_vlan_interface_notification(entries);
    for (int i = 0; i < 2; ++i) {
        event_config event;
        ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
        EXPECT_EQ(event.type, DHCPv4_RELAY_VLAN_INTERFACE_UPDATE);
        std::unique_ptr<vlan_interface_config> config(static_cast<vlan_interface_config *>(event.msg));
        ASSERT_NE(config, nullptr);
        EXPECT_EQ(config->vlan, vlan);
        EXPECT_TRUE(config->vrf.empty());
    }
    pollfd readiness{config_pipe[0], POLLIN, 0};
    EXPECT_EQ(poll(&readiness, 1, 0), 0);
    expect_mapping(vlan_vrf_map, vlan, "VnetBlue");
    EXPECT_EQ(vlans_copy.at(vlan).vrf, "VnetBlue");
    vlans_copy.erase(vlan);
    vlan_vrf_map.erase(vlan);
    close(config_pipe[0]);
    close(config_pipe[1]);
    config_pipe[0] = config_pipe[1] = -1;
}

TEST(DHCPMgrTest, address_updates_refresh_vlan_without_changing_routing_context) {
    // Each case is a CONFIG_DB VLAN_INTERFACE change followed by intfmgrd's STATE_DB update.
    const struct {
        const char *key_suffix;
        const char *operation;
        const char *address;
        const char *netmask;
    } address_cases[] = {
        {"192.0.2.1/24", "SET", "192.0.2.1", "255.255.255.0"},
        {"192.0.2.1/24", "DEL", nullptr, nullptr},
        {"192.0.2.2/25", "SET", "192.0.2.2", "255.255.255.128"},
        {"2001:db8::1/64", "SET", "192.0.2.2", "255.255.255.128"},
        {"2001:db8::1/64", "DEL", "192.0.2.2", "255.255.255.128"},
        {"192.0.2.2/25", "DEL", nullptr, nullptr},
        {"192.0.2.3/24", "SET", "192.0.2.3", "255.255.255.0"},
    };
    const std::string client_contexts[] = {"default", "VrfRed", "VnetBlue"};
    size_t events_per_sequence = 0;
    for (const auto &address_case : address_cases) {
        // Each IPv4 change sends one address update for CONFIG_DB and one for STATE_DB.
        events_per_sequence += strchr(address_case.key_suffix, ':') ? 0 : 2;
    }
    const auto event_count = 2 * std::size(client_contexts) * events_per_sequence;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(event_count).WillRepeatedly(Invoke(RealWrite));
    // Addresses come from CONFIG_DB; the kernel is never consulted.
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).Times(0);

    const std::string vlan = "Vlan4090";
    swss::Table dhcp_table(config_db.get(), "DHCPV4_RELAY");
    std::unordered_map<std::string, relay_config> runtime_vlans;
    for (const auto &client_vrf : client_contexts) {
        for (bool server_override : {false, true}) {
            const std::string server_vrf = server_override ? "VrfServer" : client_vrf;
            SCOPED_TRACE(client_vrf + " -> " + server_vrf);
            DHCPMgr dhcp_mgr;
            dhcp_table.del(vlan);
            if (server_override) {
                dhcp_table.set(vlan, {{"server_vrf", server_vrf}});
            }
            // Loopback0 is programmed before the VLAN relays, so its address stays in every update.
            vlans_copy.erase(vlan);
            std::deque<swss::KeyOpFieldsValuesTuple> loopback;
            loopback.emplace_back("Loopback0|10.1.0.32/32", "SET", std::vector<swss::FieldValueTuple>{});
            dhcp_mgr.process_interface_notification(loopback);
            loopback.clear();
            loopback.emplace_back("Loopback0|10.1.0.32/32", "SET",
                                  std::vector<swss::FieldValueTuple>{{"state", "ok"}});
            dhcp_mgr.process_interface_state_notification(loopback);
            runtime_vlans[vlan] = relay_config{};
            auto &config = runtime_vlans.at(vlan);
            config.vlan = vlan;
            config.vrf = server_vrf;
            config.vrf_sock = -1;
            config.source_interface = "Loopback0";
            config.src_intf_sel_addr.sin_family = AF_INET;
            config.src_intf_sel_addr.sin_addr.s_addr = inet_addr("10.1.0.32");
            vlans_copy[vlan] = config;
            vlan_vrf_map[vlan] = client_vrf;

            for (const auto &address_case : address_cases) {
                SCOPED_TRACE(std::string(address_case.operation) + " " + address_case.key_suffix);
                const std::string key = vlan + "|" + address_case.key_suffix;
                std::deque<swss::KeyOpFieldsValuesTuple> config_entries;
                config_entries.emplace_back(key, address_case.operation, std::vector<swss::FieldValueTuple>{});
                dhcp_mgr.process_interface_notification(config_entries);
                std::deque<swss::KeyOpFieldsValuesTuple> state_entries;
                std::vector<swss::FieldValueTuple> state_fields{{"vrf", "NotAnAddressContext"}};
                if (std::string(address_case.operation) == "SET") {
                    state_fields.emplace_back("state", "ok");
                }
                state_entries.emplace_back(key, address_case.operation, state_fields);
                dhcp_mgr.process_interface_state_notification(state_entries);
                dhcp_mgr.process_vlan_interface_notification(state_entries);
                for (;;) {
                    pollfd readiness{config_pipe[0], POLLIN, 0};
                    if (poll(&readiness, 1, 0) != 1) {
                        break;
                    }
                    config_event_callback(config_pipe[0], 0, &runtime_vlans);
                }

                // The client socket is bound exactly while the VLAN has an address.
                EXPECT_EQ(config.client_sock > 0, address_case.address != nullptr);
                EXPECT_EQ(config.link_address.sin_addr.s_addr,
                          address_case.address ? inet_addr(address_case.address) : INADDR_ANY);
                EXPECT_EQ(config.link_address_netmask.sin_addr.s_addr,
                          address_case.netmask ? inet_addr(address_case.netmask) : INADDR_ANY);
                EXPECT_EQ(config.src_intf_sel_addr.sin_addr.s_addr, inet_addr("10.1.0.32"));
                expect_mapping(vlan_vrf_map, vlan, client_vrf);
                EXPECT_EQ(config.vrf, server_vrf);
                EXPECT_EQ(config.vrf_sock, -1);
                EXPECT_EQ(vlans_copy.at(vlan).vrf, server_vrf);
            }
        }
    }
    runtime_vlans.at(vlan).client_sock = -1;
    dhcp_table.del(vlan);
    vlans_copy.erase(vlan);
    vlan_vrf_map.erase(vlan);
    close(config_pipe[0]);
    close(config_pipe[1]);
    config_pipe[0] = config_pipe[1] = -1;
}

static std::unique_ptr<relay_config> read_relay_message(event_type expected_type) {
    event_config event{};
    if (read(config_pipe[0], &event, sizeof(event)) != static_cast<ssize_t>(sizeof(event))) {
        ADD_FAILURE() << "no message on config_pipe";
        return nullptr;
    }
    EXPECT_EQ(event.type, expected_type);
    return std::unique_ptr<relay_config>(static_cast<relay_config *>(event.msg));
}

static void expect_no_relay_message() {
    pollfd readiness{config_pipe[0], POLLIN, 0};
    EXPECT_EQ(poll(&readiness, 1, 0), 0);
}

// One interface-table batch; STATE_DB SETs carry state=ok as intfmgrd writes them.
static std::deque<swss::KeyOpFieldsValuesTuple> intf_batch(
        const std::vector<std::pair<std::string, std::string>> &ops, bool state_db) {
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    for (const auto &op : ops) {
        std::vector<swss::FieldValueTuple> fields;
        if (state_db && op.second == "SET") {
            fields.emplace_back("state", "ok");
        }
        entries.emplace_back(op.first, op.second, fields);
    }
    return entries;
}

TEST(DHCPMgrTest, source_interface_address_waits_for_state_db) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(5).WillRepeatedly(Invoke(RealWrite));
    m_config.is_dualTor = false;
    vlans_copy.clear();
    const std::string vlan = "Vlan4091";

    // Loopback0's address arrives before any VLAN uses it, as in one large config batch.
    auto entries = intf_batch({{"Loopback0|10.1.0.32/32", "SET"}, {"Loopback0|fc00:1::32/128", "SET"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    expect_no_relay_message();

    // Configured but not yet programmed: the relay config carries no source address.
    entries.clear();
    entries.emplace_back(vlan, "SET", std::vector<swss::FieldValueTuple>{
        {"dhcpv4_servers", "192.0.2.1"}, {"source_interface", "Loopback0"}});
    dhcp_mgr.process_relay_notification(entries);
    auto config = read_relay_message(DHCPv4_RELAY_CONFIG_UPDATE);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->source_interface, "Loopback0");
    EXPECT_EQ(config->src_intf_sel_addr.sin_addr.s_addr, INADDR_ANY);

    // STATE_DB reports it programmed: the address is sent.
    entries = intf_batch({{"Loopback0|10.1.0.32/32", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    auto update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->vlan, vlan);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, inet_addr("10.1.0.32"));
    expect_no_relay_message();

    // An address change in one CONFIG_DB batch sends one update: none until .33 is programmed.
    entries = intf_batch({{"Loopback0|10.1.0.32/32", "DEL"}, {"Loopback0|10.1.0.33/32", "SET"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, INADDR_ANY);
    expect_no_relay_message();

    entries = intf_batch({{"Loopback0|10.1.0.33/32", "SET"}, {"Loopback0|10.1.0.32/32", "DEL"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, inet_addr("10.1.0.33"));
    expect_no_relay_message();

    entries = intf_batch({{"Loopback0|10.1.0.33/32", "DEL"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, INADDR_ANY);

    vlans_copy.erase(vlan);
}

TEST(DHCPMgrTest, source_interface_requires_one_primary_address) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(2).WillRepeatedly(Invoke(RealWrite));
    m_config.is_dualTor = false;
    vlans_copy.clear();
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("Loopback0|10.1.0.32/32", "SET", std::vector<swss::FieldValueTuple>{});
    entries.emplace_back("Loopback0|10.1.0.33/32", "SET", std::vector<swss::FieldValueTuple>{});
    entries.emplace_back("Vlan4092|192.0.2.1/25", "SET", std::vector<swss::FieldValueTuple>{});
    entries.emplace_back("Vlan4092|192.0.2.129/25", "SET",
                         std::vector<swss::FieldValueTuple>{{"secondary", "true"}});
    dhcp_mgr.process_interface_notification(entries);
    entries = intf_batch({{"Loopback0|10.1.0.32/32", "SET"}, {"Loopback0|10.1.0.33/32", "SET"},
                          {"Vlan4092|192.0.2.1/25", "SET"}, {"Vlan4092|192.0.2.129/25", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    expect_no_relay_message();

    const struct {
        const char *vlan;
        const char *source_interface;
        in_addr_t expected_addr;
    } cases[] = {
        // Two unmarked addresses do not identify a primary, so none is used.
        {"Vlan4093", "Loopback0", INADDR_ANY},
        // The secondary marker identifies Vlan4092's primary address.
        {"Vlan4094", "Vlan4092", inet_addr("192.0.2.1")},
    };
    for (const auto &test_case : cases) {
        SCOPED_TRACE(test_case.vlan);
        entries.clear();
        entries.emplace_back(test_case.vlan, "SET", std::vector<swss::FieldValueTuple>{
            {"dhcpv4_servers", "192.0.2.10"}, {"source_interface", test_case.source_interface}});
        dhcp_mgr.process_relay_notification(entries);
        auto config = read_relay_message(DHCPv4_RELAY_CONFIG_UPDATE);
        ASSERT_NE(config, nullptr);
        EXPECT_EQ(config->source_interface, test_case.source_interface);
        EXPECT_EQ(config->src_intf_sel_addr.sin_addr.s_addr, test_case.expected_addr);
        vlans_copy.erase(test_case.vlan);
    }
}

TEST(DHCPMgrTest, source_interface_prefix_length_change) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(3).WillRepeatedly(Invoke(RealWrite));
    m_config.is_dualTor = false;
    vlans_copy.clear();
    const std::string vlan = "Vlan4085";
    auto entries = intf_batch({{"Vlan4086|192.0.2.1/25", "SET"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    entries = intf_batch({{"Vlan4086|192.0.2.1/25", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);

    entries.clear();
    entries.emplace_back(vlan, "SET", std::vector<swss::FieldValueTuple>{
        {"dhcpv4_servers", "192.0.2.10"}, {"source_interface", "Vlan4086"}});
    dhcp_mgr.process_relay_notification(entries);
    auto config = read_relay_message(DHCPv4_RELAY_CONFIG_UPDATE);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->src_intf_sel_addr.sin_addr.s_addr, inet_addr("192.0.2.1"));

    // Same address, new length, with the new key written before the old one is deleted.
    entries = intf_batch({{"Vlan4086|192.0.2.1/26", "SET"}, {"Vlan4086|192.0.2.1/25", "DEL"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    auto update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, INADDR_ANY);

    entries = intf_batch({{"Vlan4086|192.0.2.1/26", "SET"}, {"Vlan4086|192.0.2.1/25", "DEL"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, inet_addr("192.0.2.1"));

    vlans_copy.erase(vlan);
}

TEST(DHCPMgrTest, dual_tor_source_interface_is_loopback0) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    // One relay config, then a mode message plus one VLAN update for each mode change.
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(5).WillRepeatedly(Invoke(RealWrite));
    const metadata_config saved_config = m_config;
    m_config.is_dualTor = true;
    vlans_copy.clear();
    const std::string vlan = "Vlan4088";
    auto entries = intf_batch({{"Loopback0|10.1.0.32/32", "SET"}}, false);
    dhcp_mgr.process_interface_notification(entries);
    entries = intf_batch({{"Loopback0|10.1.0.32/32", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);

    // DualToR relay config has no source_interface; Loopback0 is implied.
    entries.clear();
    entries.emplace_back(vlan, "SET", std::vector<swss::FieldValueTuple>{{"dhcpv4_servers", "192.0.2.1"}});
    dhcp_mgr.process_relay_notification(entries);
    auto config = read_relay_message(DHCPv4_RELAY_CONFIG_UPDATE);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->source_interface, "Loopback0");
    EXPECT_EQ(config->src_intf_sel_addr.sin_addr.s_addr, inet_addr("10.1.0.32"));
    EXPECT_TRUE(vlans_copy.at(vlan).source_interface.empty());

    // Removing the DualToR subtype restores the configured, empty, source interface.
    entries.clear();
    entries.emplace_back("localhost", "SET", std::vector<swss::FieldValueTuple>{{"hostname", "switch1"}});
    dhcp_mgr.process_device_metadata_notification(entries);
    auto mode = read_relay_message(DHCPv4_RELAY_DUAL_TOR_UPDATE);
    ASSERT_NE(mode, nullptr);
    EXPECT_FALSE(mode->is_add);
    auto update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->vlan, vlan);
    EXPECT_TRUE(update->source_interface.empty());

    entries.clear();
    entries.emplace_back("localhost", "SET", std::vector<swss::FieldValueTuple>{{"subtype", "DualToR"}});
    dhcp_mgr.process_device_metadata_notification(entries);
    mode = read_relay_message(DHCPv4_RELAY_DUAL_TOR_UPDATE);
    ASSERT_NE(mode, nullptr);
    EXPECT_TRUE(mode->is_add);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->source_interface, "Loopback0");
    EXPECT_EQ(update->src_intf_sel_addr.sin_addr.s_addr, inet_addr("10.1.0.32"));

    m_config = saved_config;
    vlans_copy.erase(vlan);
}

TEST(DHCPMgrTest, vlan_address_comes_from_config_db) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(3).WillRepeatedly(Invoke(RealWrite));
    m_config.is_dualTor = false;
    vlans_copy.clear();
    const std::string vlan = "Vlan4087";
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back(vlan + "|192.0.2.1/25", "SET", std::vector<swss::FieldValueTuple>{});
    entries.emplace_back(vlan + "|192.0.2.129/25", "SET",
                         std::vector<swss::FieldValueTuple>{{"secondary", "true"}});
    dhcp_mgr.process_interface_notification(entries);
    entries = intf_batch({{vlan + "|192.0.2.129/25", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    expect_no_relay_message();

    // The primary is selected; it waits for STATE_DB and the programmed secondary is not used instead.
    entries.clear();
    entries.emplace_back(vlan, "SET", std::vector<swss::FieldValueTuple>{{"dhcpv4_servers", "192.0.2.10"}});
    dhcp_mgr.process_relay_notification(entries);
    auto config = read_relay_message(DHCPv4_RELAY_CONFIG_UPDATE);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->link_address.sin_addr.s_addr, INADDR_ANY);

    entries = intf_batch({{vlan + "|192.0.2.1/25", "SET"}}, true);
    dhcp_mgr.process_interface_state_notification(entries);
    auto update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->vlan, vlan);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, inet_addr("192.0.2.1"));
    EXPECT_EQ(update->link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.128"));

    // Deleting the primary leaves a single address, which is then used.
    entries.clear();
    entries.emplace_back(vlan + "|192.0.2.1/25", "DEL", std::vector<swss::FieldValueTuple>{});
    dhcp_mgr.process_interface_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->vlan, vlan);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, inet_addr("192.0.2.129"));
    EXPECT_EQ(update->link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.128"));
    expect_no_relay_message();

    vlans_copy.erase(vlan);
}

TEST(DHCPMgrTest, smart_switch_midplane_bridge_address) {
    DHCPMgr dhcp_mgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(5).WillRepeatedly(Invoke(RealWrite));
    const metadata_config saved_config = m_config;
    m_config.is_dualTor = false;
    m_config.is_SmartSwitch = false;
    m_config.midplane_bridge.clear();
    vlans_copy.clear();
    global_dhcp_server_ip = "240.127.1.2";
    const std::string bridge = "bridge-midplane";
    auto bridge_entries = [&](const std::vector<std::string> &prefixes) {
        std::deque<swss::KeyOpFieldsValuesTuple> entries;
        for (const auto &prefix : prefixes) {
            entries.emplace_back("GLOBAL", "SET", std::vector<swss::FieldValueTuple>{
                {"bridge", bridge}, {"ip_prefix", prefix}});
        }
        return entries;
    };
    auto set_subtype = [&](const std::string &subtype) {
        std::deque<swss::KeyOpFieldsValuesTuple> entries;
        entries.emplace_back("localhost", "SET", std::vector<swss::FieldValueTuple>{{"subtype", subtype}});
        dhcp_mgr.process_device_metadata_notification(entries);
    };

    // MID_PLANE_BRIDGE may arrive before the SmartSwitch subtype; it is unused until then.
    auto entries = bridge_entries({"169.254.200.254/24"});
    dhcp_mgr.process_midplane_bridge_notification(entries);
    EXPECT_TRUE(m_config.midplane_bridge.empty());
    set_subtype("SmartSwitch");
    EXPECT_EQ(m_config.midplane_bridge, bridge);
    expect_no_relay_message();

    // The bridge is in no interface table and STATE_DB never reports it; its address comes from MID_PLANE_BRIDGE.
    entries.clear();
    entries.emplace_back(bridge, "SET", std::vector<swss::FieldValueTuple>{{"state", "enabled"}});
    dhcp_mgr.process_dhcp_server_ipv4_notification(entries);
    auto config = read_relay_message(DHCPv4_SERVER_RELAY_CONFIG_UPDATE);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->vlan, bridge);
    EXPECT_EQ(config->link_address.sin_addr.s_addr, inet_addr("169.254.200.254"));
    EXPECT_EQ(config->link_address_netmask.sin_addr.s_addr, inet_addr("255.255.255.0"));

    // One update per batch, with the final prefix; the replaced prefixes are not left behind.
    entries = bridge_entries({"169.254.50.254/24", "169.254.100.254/16"});
    dhcp_mgr.process_midplane_bridge_notification(entries);
    auto update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->vlan, bridge);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, inet_addr("169.254.100.254"));
    EXPECT_EQ(update->link_address_netmask.sin_addr.s_addr, inet_addr("255.255.0.0"));
    expect_no_relay_message();

    // Deleting MID_PLANE_BRIDGE removes the address.
    entries.clear();
    entries.emplace_back("GLOBAL", "DEL", std::vector<swss::FieldValueTuple>{});
    dhcp_mgr.process_midplane_bridge_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, INADDR_ANY);
    EXPECT_TRUE(m_config.midplane_bridge.empty());

    // So does a subtype change away from SmartSwitch.
    entries = bridge_entries({"169.254.200.254/24"});
    dhcp_mgr.process_midplane_bridge_notification(entries);
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, inet_addr("169.254.200.254"));
    set_subtype("LeafRouter");
    update = read_relay_message(DHCPv4_RELAY_INTERFACE_UPDATE);
    ASSERT_NE(update, nullptr);
    EXPECT_EQ(update->link_address.sin_addr.s_addr, INADDR_ANY);
    EXPECT_TRUE(m_config.midplane_bridge.empty());
    expect_no_relay_message();

    global_dhcp_server_ip.clear();
    vlans_copy.clear();
    m_config = saved_config;
}

TEST(DHCPMgrTest, process_portchannel_member_events) {
    DHCPMgr dhcpMgr;
    ASSERT_NE(pipe(config_pipe), -1);
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(2).WillRepeatedly(Invoke(RealWrite));

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("PortChannel1005|Ethernet12", "SET",
                         std::vector<swss::FieldValueTuple>{});
    dhcpMgr.process_portchannel_member_notification(entries);

    event_config event;
    ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
    EXPECT_EQ(event.type, DHCPv4_RELAY_PORTCHANNEL_MEMBER_UPDATE);
    portchannel_member_config *msg = static_cast<portchannel_member_config *>(event.msg);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(msg->portchannel, "PortChannel1005");
    EXPECT_EQ(msg->interface, "Ethernet12");
    EXPECT_TRUE(msg->is_add);
    delete msg;

    entries.clear();
    entries.emplace_back("PortChannel1005|Ethernet12", "DEL",
                         std::vector<swss::FieldValueTuple>{});
    dhcpMgr.process_portchannel_member_notification(entries);
    ASSERT_EQ(read(config_pipe[0], &event, sizeof(event)), static_cast<ssize_t>(sizeof(event)));
    msg = static_cast<portchannel_member_config *>(event.msg);
    ASSERT_NE(msg, nullptr);
    EXPECT_FALSE(msg->is_add);
    delete msg;

    close(config_pipe[0]);
    close(config_pipe[1]);
    config_pipe[0] = -1;
    config_pipe[1] = -1;
}

TEST(DHCPMgrTest, process_vlan_events) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    vlans_copy.clear();
    relay_config *config = new relay_config();
    config->vlan = "Vlan100";
    config->is_add = true;
    vlans_copy["Vlan100"] = *config;
    delete config;  // map owns its value copy, not this fixture allocation
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("Vlan100", "SET", std::vector<swss::FieldValueTuple>{}); 
    dhcpMgr.process_vlan_notification(entries);
}

TEST(DHCPMgrTest, dhcp_server_feature_enable) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    dhcpMgr.initialize_config_listener();

    std::shared_ptr<swss::DBConnector> state_db = std::make_shared<swss::DBConnector> ("STATE_DB", 0);

    swss::Table feature_table(config_db.get(), "FEATURE");
    swss::Table vlan_table(config_db.get(), "VLAN");
    swss::Table dhcp_server_table(config_db.get(), "DHCP_SERVER_IPV4");
    swss::Table dhcp_server_ip_table(state_db.get(), "DHCP_SERVER_IPV4_SERVER_IP");

    std::string vlan = "Vlan200";
    std::vector<std::pair<std::string, std::string>> enable_dhcp_server = {
            {"state", "enabled"},
    };

    std::vector<std::pair<std::string, std::string>> server_ip_values = {
            {"ip", "240.127.1.2"},
    };
    
    std::vector<std::pair<std::string, std::string>> vlan_values = {
            {"vlanid", "200"},
    };

    vlan_table.set(vlan, vlan_values);
    dhcp_server_ip_table.set("eth0", server_ip_values);
    dhcp_server_table.set(vlan, enable_dhcp_server);
    feature_table.set("dhcp_server", enable_dhcp_server);

    std::this_thread::sleep_for(std::chrono::seconds(1));
    dhcpMgr.stop_db_updates();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    
    EXPECT_EQ(global_dhcp_server_ip, "240.127.1.2");
    feature_dhcp_server_enabled.store(false);
    global_dhcp_server_ip.clear();
}

TEST(DHCPMgrTest, dhcp_server_feature_disable) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    dhcpMgr.initialize_config_listener();

    swss::Table feature_table(config_db.get(), "FEATURE");
    std::vector<std::pair<std::string, std::string>> disable_dhcp_server = {
            {"state", "disabled"},
    };
    feature_dhcp_server_enabled.store(true);
    feature_table.set("dhcp_server", disable_dhcp_server);

    std::this_thread::sleep_for(std::chrono::seconds(1));
    dhcpMgr.stop_db_updates();;
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    feature_dhcp_server_enabled.store(false);
}

TEST(DHCPMgrTest, dhcp_server_ip_modification) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    global_dhcp_server_ip = "240.127.1.3";
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    swss::Select select;
    entries.emplace_back("eth0", "SET", std::vector<swss::FieldValueTuple>{
        {"ip", "240.127.1.2"}
    });

    dhcpMgr.process_dhcp_server_ipv4_ip_notification(entries, select, config_db);
    EXPECT_EQ(global_dhcp_server_ip, "240.127.1.2");
}

TEST(DHCPMgrTest, dhcp_server_ip_deletion) {
    DHCPMgr dhcpMgr;
    ASSERT_TRUE(InitConfigPipeForTest());
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    swss::Select select;
    entries.emplace_back("eth0", "DEL", std::vector<swss::FieldValueTuple>{});

    dhcpMgr.process_dhcp_server_ipv4_ip_notification(entries, select,config_db);
    EXPECT_TRUE(global_dhcp_server_ip.empty());
    EXPECT_TRUE(vlans_copy.empty());
}

TEST(DHCPRelayTest, encode_relay_option82) {
    std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector> ("CONFIG_DB", 0);
    pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));

    pcpp::IPv4Address srcIp("172.22.178.234");
    pcpp::IPv4Address dstIp("10.10.8.240");
    pcpp::IPv4Layer ipLayer(srcIp, dstIp);
    ipLayer.getIPv4Header()->ipId = htobe16(20370);
    ipLayer.getIPv4Header()->timeToLive = 128;

    pcpp::UdpLayer udpLayer((uint16_t)67, (uint16_t)67);

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 1;

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.link_selection_opt = "enable";
    config.server_id_override_opt = "enable";
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    config.vrf_selection_opt = "enable";
    vlan_vrf_map["Vlan10"] = "Vrf01";

    m_config.hostname = "cisco";
    m_config.host_mac_addr = "12:32:54:24:95:36";

    EXPECT_TRUE(encode_relay_option82(&dhcpLayer, &config));

    auto agent_option = dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    auto options_ptr = agent_option.getValue();
    auto agent_option_size = agent_option.getDataSize();
    EXPECT_NE((uintptr_t)options_ptr, NULL);

    uint8_t circuit_id_len = 0;
    auto circuit_id_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_CIRCUIT_ID,
                                 circuit_id_len, agent_option_size);
    std::string circuit_id((const char*)circuit_id_ptr, circuit_id_len);

    EXPECT_EQ(circuit_id, "cisco:eth12:Vlan10");
    uint8_t remote_id_len = 0;
    auto remote_id_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_REMOTE_ID,
                               remote_id_len, agent_option_size);

    EXPECT_EQ(memcmp(m_config.host_mac_addr.c_str(), remote_id_ptr, 17), 0);

    uint8_t link_sel_len = 0;
    auto link_sel_ip_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_LINK_SELECTION,
                                        link_sel_len, agent_option_size);
    ASSERT_NE(link_sel_ip_ptr, nullptr);
    ASSERT_EQ(link_sel_len, sizeof(uint32_t));
    uint32_t link_sel_ip;
    memcpy(&link_sel_ip, link_sel_ip_ptr, sizeof(link_sel_ip));
    EXPECT_EQ(config.link_address.sin_addr.s_addr, link_sel_ip);

    uint8_t server_override_len = 0;
    auto server_override_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_SERVER_OVERRIDE,
                                           server_override_len, agent_option_size);
    ASSERT_NE(server_override_ptr, nullptr);
    ASSERT_EQ(server_override_len, sizeof(uint32_t));
    uint32_t server_override_ip;
    memcpy(&server_override_ip, server_override_ptr, sizeof(server_override_ip));
    EXPECT_EQ(server_override_ip, config.link_address.sin_addr.s_addr);

    uint8_t vrf_len = 0;
    auto vrf_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_VIRTUAL_SUBNET,
                           vrf_len, agent_option_size);
    std::string vrf((char *)vrf_ptr, vrf_len);
    uint8_t vss_buf[32] = {0};
    uint8_t zero_encode = 0;
    memcpy(vss_buf, &zero_encode, sizeof(uint8_t));
    memcpy((vss_buf + 1), (uint8_t*)vlan_vrf_map["Vlan10"].c_str(), (uint8_t)vlan_vrf_map["Vlan10"].length());

    EXPECT_EQ(memcmp(vss_buf, vrf_ptr, 6), 0);

    uint8_t vss_control_len = 1;
    auto vss_control_ptr = decode_tlv((const uint8_t *)options_ptr,
                                      OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                                      vss_control_len, agent_option_size);
    ASSERT_NE(vss_control_ptr, nullptr);
    EXPECT_EQ(vss_control_len, 0);
}

TEST(DHCPRelayTest, source_interface_adds_link_selection_without_explicit_flag) {
    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";
    m_config.hostname = "sonic";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    m_config.is_dualTor = false;

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.source_interface = "Loopback0";
    config.src_intf_sel_addr.sin_addr.s_addr = inet_addr("10.1.0.32");
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");

    pcpp::MacAddress client_mac("00:0e:86:11:c0:75");
    pcpp::DhcpLayer request(pcpp::DHCP_DISCOVER, client_mac);
    ASSERT_TRUE(encode_relay_option82(&request, &config));

    auto option82 = request.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_NE(option82.getValue(), nullptr);
    uint8_t length = 0;
    auto value = decode_tlv((const uint8_t *)option82.getValue(),
                            OPTION82_SUBOPT_LINK_SELECTION, length, option82.getDataSize());
    ASSERT_NE(value, nullptr);
    ASSERT_EQ(length, sizeof(uint32_t));
    uint32_t link_address;
    memcpy(&link_address, value, sizeof(link_address));
    EXPECT_EQ(link_address, config.link_address.sin_addr.s_addr);

    config.source_interface.clear();
    pcpp::DhcpLayer default_request(pcpp::DHCP_DISCOVER, client_mac);
    ASSERT_TRUE(encode_relay_option82(&default_request, &config));
    auto default_option82 = default_request.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_NE(default_option82.getValue(), nullptr);
    EXPECT_EQ(decode_tlv((const uint8_t *)default_option82.getValue(),
                         OPTION82_SUBOPT_LINK_SELECTION, length, default_option82.getDataSize()), nullptr);
}

TEST(DHCPRelayTest, encode_relay_option82_server_client_same_vrf) {
    std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector> ("CONFIG_DB", 0);
    pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));

    pcpp::IPv4Address srcIp("172.22.178.234");
    pcpp::IPv4Address dstIp("10.10.8.240");
    pcpp::IPv4Layer ipLayer(srcIp, dstIp);
    ipLayer.getIPv4Header()->ipId = htobe16(20370);
    ipLayer.getIPv4Header()->timeToLive = 128;

    pcpp::UdpLayer udpLayer((uint16_t)67, (uint16_t)67);

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 1;

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.vrf = "Vrf01";
    config.link_selection_opt = "enable";
    config.server_id_override_opt = "enable";
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    config.vrf_selection_opt = "enable";
    vlan_vrf_map["Vlan10"] = "Vrf01";

    m_config.hostname = "cisco";
    m_config.host_mac_addr = "12:32:54:24:95:36";

    EXPECT_TRUE(encode_relay_option82(&dhcpLayer, &config));

    auto agent_option = dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    auto options_ptr = agent_option.getValue();
    auto agent_option_size = agent_option.getDataSize();
    EXPECT_NE((uintptr_t)options_ptr, NULL);

    uint8_t circuit_id_len = 0;
    auto circuit_id_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_CIRCUIT_ID,
                                 circuit_id_len, agent_option_size);
    std::string circuit_id((const char*)circuit_id_ptr, circuit_id_len);

    EXPECT_EQ(circuit_id, "cisco:eth12:Vlan10");
    uint8_t remote_id_len = 0;
    auto remote_id_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_REMOTE_ID,
                               remote_id_len, agent_option_size);

    EXPECT_EQ(memcmp(m_config.host_mac_addr.c_str(), remote_id_ptr, 17), 0);

    uint8_t link_sel_len = 0;
    auto link_sel_ip_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_LINK_SELECTION,
                                        link_sel_len, agent_option_size);
    ASSERT_NE(link_sel_ip_ptr, nullptr);
    ASSERT_EQ(link_sel_len, sizeof(uint32_t));
    uint32_t link_sel_ip;
    memcpy(&link_sel_ip, link_sel_ip_ptr, sizeof(link_sel_ip));
    EXPECT_EQ(config.link_address.sin_addr.s_addr, link_sel_ip);

    uint8_t server_override_len = 0;
    auto server_override_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_SERVER_OVERRIDE,
                                           server_override_len, agent_option_size);
    ASSERT_NE(server_override_ptr, nullptr);
    ASSERT_EQ(server_override_len, sizeof(uint32_t));
    uint32_t server_override_ip;
    memcpy(&server_override_ip, server_override_ptr, sizeof(server_override_ip));
    EXPECT_EQ(server_override_ip, config.link_address.sin_addr.s_addr);

    uint8_t vrf_len = 0;
    uint8_t *vrf_ptr = NULL;
    vrf_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_VIRTUAL_SUBNET,
                           vrf_len, agent_option_size);

    EXPECT_EQ((uintptr_t)vrf_ptr, NULL);

    uint8_t vss_control_len = 0;
    auto vss_control_ptr = decode_tlv((const uint8_t *)options_ptr,
                                      OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                                      vss_control_len, agent_option_size);
    EXPECT_EQ((uintptr_t)vss_control_ptr, NULL);
}

template <size_t N>
static uint32_t build_vss_reply_options(uint8_t (&options)[N],
                                        const std::string &vrf,
                                        bool include_vss,
                                        bool include_vss_control) {
    uint32_t offset = 0;
    if (include_vss) {
        uint8_t vss_data[OPTION82_VSS_VRF_MAX_LEN + 1] = {};
        memcpy(vss_data + 1, vrf.data(), vrf.length());
        offset += encode_tlv(options + offset, OPTION82_SUBOPT_VIRTUAL_SUBNET,
                             static_cast<uint8_t>(vrf.length() + 1), vss_data,
                             N - offset);
    }
    if (include_vss_control) {
        offset += encode_tlv(options + offset, OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                             0, nullptr, N - offset);
    }
    return offset;
}

TEST(DHCPRelayTest, validate_vss_reply) {
    relay_config config = {};
    config.vlan = "Vlan10";
    config.vrf = "Vrf03";
    config.vrf_selection_opt = "enable";
    vlan_vrf_map["Vlan10"] = "Vrf01";

    struct vss_case {
        const char *vrf;
        bool include_vss;
        bool include_control;
        bool valid;
    };
    const vss_case cases[] = {
        {"Vrf01", true, false, true},
        {"Vrf01", true, true, true},
        {"Vrf02", true, false, false},
        {"Vrf02", true, true, false},
        {"Vrf01", false, false, false},
        {"Vrf01", false, true, false},
    };
    for (const auto &test : cases) {
        uint8_t options[32] = {};
        auto size = build_vss_reply_options(
            options, test.vrf, test.include_vss, test.include_control);
        EXPECT_EQ(validate_vss_reply(options, size, config, "192.0.2.1"),
                  test.valid);
    }

    uint8_t options[32] = {};
    auto options_size = build_vss_reply_options(options, "Vrf01", true, false);
    options[options_size++] = OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL;
    options[options_size++] = 1;
    EXPECT_FALSE(validate_vss_reply(options, options_size, config, "192.0.2.1"));

    EXPECT_FALSE(validate_vss_reply(nullptr, 0, config, "192.0.2.1"));

    uint8_t circuit_id = 1;
    options_size = encode_tlv(options, OPTION82_SUBOPT_CIRCUIT_ID, 1,
                              &circuit_id, sizeof(options));
    EXPECT_FALSE(validate_vss_reply(options, options_size, config, "192.0.2.1"));
}

static relay_config make_option_overflow_config(bool vss_required) {
    if (std::find(interface_list.begin(), interface_list.end(), "Ethernet12") ==
        interface_list.end()) {
        interface_list.push_back("Ethernet12");
    }
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.vrf = vss_required ? "Vrf02" : "Vrf01";
    config.vrf_selection_opt = "enable";
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.client_sock = 1;  // The VLAN address is bound.
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("192.168.20.100");
    config.servers_sock = {addr};
    config.servers = {"192.168.20.100"};

    vlan_vrf_map["Vlan10"] = "Vrf01";
    m_config.hostname = "sonic";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    m_config.midplane_bridge.clear();
    m_config.is_dualTor = false;
    m_config.is_SmartSwitch = false;
    m_config.deployment_id = 0;
    feature_dhcp_server_enabled = false;
    return config;
}

static void pad_dhcp_packet_for_option_overflow(pcpp::DhcpLayer &dhcp_layer) {
    uint8_t full_option[255] = {0};
    uint8_t tail_option[180] = {0};

    for (int index = 0; index < 4; index++) {
        auto option = dhcp_layer.addOption(
            pcpp::DhcpOptionBuilder(pcpp::DHCPOPT_VENDOR_ENCAPSULATED_OPTIONS,
                                    full_option, sizeof(full_option)));
        ASSERT_FALSE(option.isNull());
    }

    auto option = dhcp_layer.addOption(
        pcpp::DhcpOptionBuilder(pcpp::DHCPOPT_VENDOR_ENCAPSULATED_OPTIONS,
                                tail_option, sizeof(tail_option)));
    ASSERT_FALSE(option.isNull());
    ASSERT_LT(dhcp_layer.getHeaderLen(), MAX_DHCP_PKT_SIZE);
}

static void pad_dhcp_packet_to_header_len(pcpp::DhcpLayer &dhcp_layer,
                                          size_t target_header_len) {
    uint8_t option_data[255] = {0};
    ASSERT_LT(dhcp_layer.getHeaderLen(), target_header_len);

    while (dhcp_layer.getHeaderLen() + sizeof(option_data) +
               DHCP_OPTION_TLV_HEADER_LEN <=
           target_header_len) {
        auto option = dhcp_layer.addOption(
            pcpp::DhcpOptionBuilder(pcpp::DHCPOPT_VENDOR_ENCAPSULATED_OPTIONS,
                                    option_data, sizeof(option_data)));
        ASSERT_FALSE(option.isNull());
    }

    const size_t remaining = target_header_len - dhcp_layer.getHeaderLen();
    if (remaining > 0) {
        ASSERT_GE(remaining, DHCP_OPTION_TLV_HEADER_LEN);
        const size_t payload_len = remaining - DHCP_OPTION_TLV_HEADER_LEN;
        ASSERT_LE(payload_len, sizeof(option_data));
        auto option = dhcp_layer.addOption(
            pcpp::DhcpOptionBuilder(pcpp::DHCPOPT_VENDOR_ENCAPSULATED_OPTIONS,
                                    option_data, payload_len));
        ASSERT_FALSE(option.isNull());
    }
    ASSERT_EQ(dhcp_layer.getHeaderLen(), target_header_len);
}

TEST(DHCPRelayTest, encode_relay_option82_counts_option_header_in_size_check) {
    pcpp::MacAddress client_mac(std::string("00:0e:86:11:c0:75"));
    relay_config config = make_option_overflow_config(false);

    pcpp::DhcpLayer probe_layer(pcpp::DHCP_DISCOVER, client_mac);
    ASSERT_TRUE(encode_relay_option82(&probe_layer, &config));
    auto relay_option =
        probe_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_FALSE(relay_option.isNull());
    const size_t relay_option_payload_len = relay_option.getDataSize();

    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    pad_dhcp_packet_to_header_len(
        dhcp_layer, MAX_DHCP_PKT_SIZE - relay_option_payload_len);

    EXPECT_FALSE(encode_relay_option82(&dhcp_layer, &config));
    EXPECT_TRUE(
        dhcp_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).isNull());
}

TEST(DHCPRelayTest, encode_relay_option82_reports_vss_required_no_space) {
    pcpp::MacAddress client_mac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    relay_config config = make_option_overflow_config(true);
    pad_dhcp_packet_for_option_overflow(dhcp_layer);

    EXPECT_FALSE(encode_relay_option82(&dhcp_layer, &config));
    EXPECT_TRUE(
        dhcp_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).isNull());
}

TEST(DHCPRelayTest, encode_relay_option82_reports_non_vss_no_space_omission) {
    pcpp::MacAddress client_mac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    relay_config config = make_option_overflow_config(false);
    pad_dhcp_packet_for_option_overflow(dhcp_layer);

    EXPECT_FALSE(encode_relay_option82(&dhcp_layer, &config));
    EXPECT_TRUE(
        dhcp_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).isNull());
}

TEST(DHCPRelayTest, from_client_drops_when_required_vss_does_not_fit) {
    pcpp::MacAddress client_mac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    dhcp_layer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcp_layer.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;
    relay_config config = make_option_overflow_config(true);
    pad_dhcp_packet_for_option_overflow(dhcp_layer);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    from_client(&dhcp_layer, config);

    EXPECT_EQ(dhcp_layer.getDhcpHeader()->hops, 0);
}

TEST(DHCPRelayTest, from_client_forwards_non_vss_when_option_does_not_fit) {
    pcpp::MacAddress client_mac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    dhcp_layer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcp_layer.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;
    relay_config config = make_option_overflow_config(false);
    pad_dhcp_packet_for_option_overflow(dhcp_layer);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _))
        .WillOnce(Return(true));
    from_client(&dhcp_layer, config);

    EXPECT_EQ(dhcp_layer.getDhcpHeader()->hops, 1);
    EXPECT_TRUE(
        dhcp_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).isNull());
}

TEST(DHCPRelayTest, to_client) {
    pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
    std::unordered_map<std::string, relay_config> vlans;

    pcpp::IPv4Address srcIp("172.22.178.234");
    pcpp::IPv4Address dstIp("10.10.8.240");
    pcpp::IPv4Layer ipLayer(srcIp, dstIp);
    ipLayer.getIPv4Header()->ipId = htobe16(20370);
    ipLayer.getIPv4Header()->timeToLive = 128;

    pcpp::UdpLayer udpLayer((uint16_t)67, (uint16_t)67);

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_OFFER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 1;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    dhcpLayer.getDhcpHeader()->opCode = 1;

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.vrf = "Vrf01";
    config.link_selection_opt = "enable";
    config.server_id_override_opt = "enable";
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    config.vrf_selection_opt = "enable";
    config.client_sock = 1;
    vlan_vrf_map["Vlan10"] = "Vrf01";

    m_config.hostname = "cisco";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    vlans["Vlan10"] = config;
    encode_relay_option82(&dhcpLayer, &config);
    EXPECT_NE(dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).getDataSize(), 0U);

    struct ifaddrs *mock_ifaddrs = CreateMockIfaddrs("192.168.1.1", "255.255.255.0", "Vlan100", "192.168.1.2", "Ethernet4");
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).WillOnce(DoAll(testing::SetArgPointee<0>(mock_ifaddrs), Return(0)));
    EXPECT_GLOBAL_CALL(freeifaddrs, freeifaddrs(_)).Times(1);
    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce([]
		(int sock, uint8_t* hdr, struct sockaddr_in target, uint32_t len, in_addr src_ip, bool use_src_ip, bool pad) {
        pcpp::dhcp_header* dhcp_hdr = (pcpp::dhcp_header*)hdr;
        EXPECT_EQ((dhcp_hdr->opCode), 1);
        EXPECT_EQ((dhcp_hdr->hops), 1);
        EXPECT_EQ((dhcp_hdr->gatewayIpAddress), inet_addr("192.168.1.1"));
        EXPECT_TRUE(pad);
        EXPECT_FALSE(dhcp_buffer_has_option82(reinterpret_cast<const uint8_t *>(hdr), len));
        return true;
    });
    to_client(&dhcpLayer, &vlans, "172.22.178.234");
    FreeMockIfaddrs(mock_ifaddrs);
}

TEST(DHCPRelayTest, to_client_zero_giaddr_skips_interface_lookup) {
    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_OFFER, clientMac);
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = 0;
    std::unordered_map<std::string, relay_config> vlans;

    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_)).Times(0);
    EXPECT_GLOBAL_CALL(freeifaddrs, freeifaddrs(_)).Times(0);
    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    to_client(&dhcpLayer, &vlans, "172.22.178.234");
}

TEST(DHCPRelayTest, to_client_bootp_skips_vss_validation) {
    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer bootpLayer(pcpp::DHCP_OFFER, clientMac);
    bootpLayer.getDhcpHeader()->magicNumber = 0;
    bootpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");

    relay_config config = {};
    config.vlan = "Vlan10";
    config.vrf = "Vrf02";
    config.vrf_selection_opt = "enable";
    config.client_sock = 1;
    vlan_vrf_map["Vlan10"] = "Vrf01";
    std::unordered_map<std::string, relay_config> vlans = {{"Vlan10", config}};

    struct ifaddrs *mock_ifaddrs =
        CreateMockIfaddrs("192.168.1.1", "255.255.255.0", "Vlan10",
                          "192.168.1.2", "Ethernet4");
    EXPECT_GLOBAL_CALL(getifaddrs, getifaddrs(_))
        .WillOnce(DoAll(testing::SetArgPointee<0>(mock_ifaddrs), Return(0)));
    EXPECT_GLOBAL_CALL(freeifaddrs, freeifaddrs(_)).Times(1);
    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _))
        .WillOnce(Return(true));

    to_client(&bootpLayer, &vlans, "172.22.178.234");
    FreeMockIfaddrs(mock_ifaddrs);
}

TEST(DHCPRelayTest, from_client) {

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcpLayer.getDhcpHeader()->opCode = 0;
    dhcpLayer.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.link_selection_opt = "enable";
    config.server_id_override_opt = "enable";
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("192.168.20.100");
    config.servers_sock = {addr};
    config.servers = {"192.168.20.100"};
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.client_sock = 1;  // The VLAN address is bound.
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    config.vrf_selection_opt = "enable";
    config.vrf_sock = 1;
    vlan_vrf_map["Vlan10"] = "Vrf01";

    m_config.hostname = "cisco";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    EXPECT_EQ(dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).getDataSize(), 0U);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce([]
		    (int sock, uint8_t* hdr, struct sockaddr_in target, uint32_t len, in_addr src_ip, bool use_src_ip, bool pad) {
        pcpp::dhcp_header* dhcp_hdr = (pcpp::dhcp_header*)hdr;
        EXPECT_EQ((dhcp_hdr->opCode), 0);
        EXPECT_EQ((dhcp_hdr->hops), 1);
        EXPECT_EQ((dhcp_hdr->gatewayIpAddress), inet_addr("192.168.10.10"));
        EXPECT_TRUE(pad);

        uint8_t agent_option_size = 0;
        const uint8_t *options_ptr = dhcp_buffer_find_option(
            reinterpret_cast<const uint8_t *>(hdr), len,
            pcpp::DHCPOPT_DHCP_AGENT_OPTIONS, &agent_option_size);
        EXPECT_NE(options_ptr, nullptr);
        EXPECT_NE(agent_option_size, 0U);
        if (options_ptr == nullptr) {
            return false;
        }
        uint8_t circuit_id_len = 0;
        auto circuit_id_ptr = decode_tlv(options_ptr, OPTION82_SUBOPT_CIRCUIT_ID,
                                         circuit_id_len, agent_option_size);
        EXPECT_NE(circuit_id_ptr, nullptr);
        if (circuit_id_ptr == nullptr) {
            return false;
        }
        std::string circuit_id(reinterpret_cast<const char *>(circuit_id_ptr), circuit_id_len);
        EXPECT_EQ(circuit_id, "cisco:eth12:Vlan10");
        return true;
    });
    from_client(&dhcpLayer, config);
}

static relay_config make_from_client_giaddr_config(bool use_source_interface) {
    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.source_interface = use_source_interface ? "Loopback0" : "";
    config.src_intf_sel_addr.sin_addr.s_addr = inet_addr("10.1.0.32");
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.client_sock = 1;  // The VLAN address is bound.
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("192.168.20.100");
    config.servers_sock = {addr};
    config.servers = {"192.168.20.100"};

    m_config.hostname = "sonic";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    return config;
}

static void verify_from_client_giaddr(bool is_bootp, bool use_source_interface,
                                      const char *expected_giaddr) {
    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcpLayer.getDhcpHeader()->magicNumber =
        is_bootp ? 0 : DHCP_MAGIC_NUMBER;

    relay_config config = make_from_client_giaddr_config(use_source_interface);
    const uint32_t expected_giaddr_addr = inet_addr(expected_giaddr);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce(
        [expected_giaddr_addr](int, uint8_t *hdr, struct sockaddr_in, uint32_t,
                               in_addr, bool, bool) {
            pcpp::dhcp_header *dhcp_hdr =
                reinterpret_cast<pcpp::dhcp_header *>(hdr);
            EXPECT_EQ(dhcp_hdr->gatewayIpAddress, expected_giaddr_addr);
            return true;
        });

    from_client(&dhcpLayer, config);

    auto agent_option =
        dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    if (is_bootp) {
        EXPECT_EQ(agent_option.getValue(), nullptr);
    } else {
        EXPECT_NE(agent_option.getValue(), nullptr);
    }
}

TEST(DHCPRelayTest, from_client_single_tor_dhcp_uses_vlan_giaddr) {
    verify_from_client_giaddr(false, false, "192.168.10.10");
}

TEST(DHCPRelayTest, from_client_single_tor_bootp_uses_vlan_giaddr) {
    verify_from_client_giaddr(true, false, "192.168.10.10");
}

TEST(DHCPRelayTest, from_client_dual_tor_dhcp_uses_source_interface_giaddr) {
    verify_from_client_giaddr(false, true, "10.1.0.32");
}

TEST(DHCPRelayTest, from_client_dual_tor_bootp_uses_vlan_giaddr) {
    verify_from_client_giaddr(true, true, "192.168.10.10");
}

TEST(DHCPRelayTest, from_client_outer_source_ip) {
    struct SourceIpCase {
        bool is_dhcp;
        bool use_source_interface;
        bool resolved;
        int deployment_id;
        const char *expected_source;
    };
    const SourceIpCase test_cases[] = {
        {true, true, true, 0, "0.0.0.0"},
        {true, true, true, 8, "192.168.10.10"},
        {false, true, true, 0, "0.0.0.0"},
        {false, true, true, 8, "192.168.10.10"},
        {true, false, true, 0, "0.0.0.0"},
        {true, false, true, 8, "192.168.10.10"},
        {false, true, false, 0, "0.0.0.0"},
        {false, true, false, 8, "192.168.10.10"},
    };
    const auto saved_deployment_id = m_config.deployment_id;
    for (const auto &test_case : test_cases) {
        SCOPED_TRACE(testing::Message() << "DHCP=" << test_case.is_dhcp
                     << " source_interface=" << test_case.use_source_interface
                     << " resolved=" << test_case.resolved
                     << " deployment_id=" << test_case.deployment_id);
        auto config = make_from_client_giaddr_config(test_case.use_source_interface);
        if (!test_case.resolved) {
            config.src_intf_sel_addr.sin_addr.s_addr = 0;
        }
        m_config.deployment_id = test_case.deployment_id;
        pcpp::DhcpLayer packet(pcpp::DHCP_DISCOVER, pcpp::MacAddress("00:0e:86:11:c0:75"));
        packet.getDhcpHeader()->gatewayIpAddress = 0;
        packet.getDhcpHeader()->magicNumber = test_case.is_dhcp ? DHCP_MAGIC_NUMBER : 0;
        const auto expected_source = inet_addr(test_case.expected_source);
        const auto expected_giaddr = test_case.is_dhcp && test_case.use_source_interface
            ? config.src_intf_sel_addr.sin_addr.s_addr : config.link_address.sin_addr.s_addr;
        EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce(
            [expected_source, expected_giaddr](int, uint8_t *header, struct sockaddr_in,
                                               uint32_t, in_addr source, bool use_source, bool pad) {
                EXPECT_EQ(source.s_addr, expected_source);
                EXPECT_EQ(use_source, expected_source != 0);
                EXPECT_EQ(reinterpret_cast<pcpp::dhcp_header *>(header)->gatewayIpAddress,
                          expected_giaddr);
                EXPECT_TRUE(pad);
                return true;
            });
        from_client(&packet, config);
    }
    m_config.deployment_id = saved_deployment_id;
}

TEST(DHCPRelayTest, from_client_unresolved_source_interface_drops_dhcp) {
    auto config = make_from_client_giaddr_config(true);
    config.src_intf_sel_addr.sin_addr.s_addr = 0;
    pcpp::DhcpLayer packet(pcpp::DHCP_DISCOVER, pcpp::MacAddress("00:0e:86:11:c0:75"));
    packet.getDhcpHeader()->gatewayIpAddress = 0;
    packet.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;
    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    from_client(&packet, config);
    EXPECT_EQ(packet.getDhcpHeader()->gatewayIpAddress, 0U);
    EXPECT_EQ(packet.getDhcpHeader()->hops, 0);
}

static relay_config make_relay_of_relay_config(const std::string &agent_relay_mode);

TEST(DHCPRelayTest, from_client_requires_usable_vlan_address) {
    const struct {
        const char *name;
        bool first_hop;
        bool is_bootp;
        const char *agent_relay_mode;
        const char *link_selection;
        const char *server_id_override;
        int client_sock;
        const char *link_address;
        bool expect_sent;
    } cases[] = {
        // A first-hop request carries the VLAN address as giaddr or in link selection.
        {"first hop DHCP, socket not bound", true, false, "discard", "", "", 0, "192.168.10.10", false},
        {"first hop BOOTP, socket not bound", true, true, "discard", "", "", 0, "192.168.10.10", false},
        {"first hop, no VLAN address", true, false, "discard", "", "", 1, "0.0.0.0", false},
        // Another relay's request needs the VLAN address only for the sub-options that carry it.
        {"append with link selection, socket not bound", false, false, "append", "enable", "", 0, "192.168.10.10", false},
        {"replace with server id override, socket not bound", false, false, "replace", "", "enable", 0, "192.168.10.10", false},
        {"append without either, socket not bound", false, false, "append", "", "", 0, "192.168.10.10", true},
        {"forward with link selection, socket not bound", false, false, "forward", "enable", "", 0, "192.168.10.10", true},
        {"append with link selection, socket bound", false, false, "append", "enable", "", 1, "192.168.10.10", true},
    };
    for (const auto &test_case : cases) {
        SCOPED_TRACE(test_case.name);
        auto config = test_case.first_hop ? make_from_client_giaddr_config(true)
                                          : make_relay_of_relay_config(test_case.agent_relay_mode);
        config.link_selection_opt = test_case.link_selection;
        config.server_id_override_opt = test_case.server_id_override;
        config.client_sock = test_case.client_sock;
        config.link_address.sin_addr.s_addr = inet_addr(test_case.link_address);
        pcpp::DhcpLayer packet(pcpp::DHCP_DISCOVER, pcpp::MacAddress("00:0e:86:11:c0:75"));
        packet.getDhcpHeader()->gatewayIpAddress = test_case.first_hop ? 0 : inet_addr("192.168.1.1");
        packet.getDhcpHeader()->magicNumber = test_case.is_bootp ? 0 : DHCP_MAGIC_NUMBER;
        EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _))
            .Times(test_case.expect_sent ? 1 : 0)
            .WillRepeatedly(Return(true));
        from_client(&packet, config);
        EXPECT_EQ(packet.getDhcpHeader()->hops, test_case.expect_sent ? 1 : 0);
    }
}

TEST(DHCPRelayTest, from_client_deployment_8_source_requires_usable_vlan_address) {
    const auto saved_deployment_id = m_config.deployment_id;
    m_config.deployment_id = 8;
    for (int client_sock : {1, 0}) {
        SCOPED_TRACE(client_sock ? "socket bound" : "socket not bound");
        // Forwarding another relay's request does not need the VLAN address otherwise.
        auto config = make_relay_of_relay_config("forward");
        config.client_sock = client_sock;
        pcpp::DhcpLayer packet(pcpp::DHCP_DISCOVER, pcpp::MacAddress("00:0e:86:11:c0:75"));
        packet.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
        packet.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;
        const in_addr_t expected_source = client_sock ? inet_addr("192.168.10.10") : INADDR_ANY;
        EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce(
            [expected_source](int, uint8_t *, struct sockaddr_in, uint32_t, in_addr source,
                              bool use_source, bool) {
                EXPECT_EQ(source.s_addr, expected_source);
                EXPECT_EQ(use_source, expected_source != INADDR_ANY);
                return true;
            });
        from_client(&packet, config);
    }
    m_config.deployment_id = saved_deployment_id;
}

/* Helper: build a relay-of-relay packet (giaddr already set) with a pre-existing Option 82. */
static relay_config make_relay_of_relay_config(const std::string &agent_relay_mode) {
    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    config.agent_relay_mode = agent_relay_mode;
    config.max_hop_count = 16;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("192.168.20.100");
    config.servers_sock = {addr};
    config.servers = {"192.168.20.100"};
    config.link_address.sin_addr.s_addr = inet_addr("192.168.10.10");
    config.client_sock = 1;  // The VLAN address is bound.
    config.link_address_netmask.sin_addr.s_addr = inet_addr("255.255.255.0");
    vlan_vrf_map["Vlan10"] = "Vrf01";
    m_config.host_mac_addr = "12:32:54:24:95:36";
    return config;
}

/* agent_relay_mode=append: packet already has Option 82; we should append ours and forward. */
TEST(DHCPRelayTest, from_client_relay_of_relay_append) {
    relay_config config = make_relay_of_relay_config("append");

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    /* Non-zero giaddr signals relay-of-relay path */
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    encode_relay_option82(&dhcpLayer, &config);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce([]
            (int, uint8_t* hdr, struct sockaddr_in, uint32_t, in_addr, bool, bool) {
        pcpp::dhcp_header* dhcp_hdr = (pcpp::dhcp_header*)hdr;
        EXPECT_EQ(dhcp_hdr->hops, 1);
        EXPECT_EQ(dhcp_hdr->gatewayIpAddress, inet_addr("192.168.1.1"));
        return true;
    });
    from_client(&dhcpLayer, config);
}

/* agent_relay_mode=replace: existing Option 82 stripped, ours added, packet forwarded. */
TEST(DHCPRelayTest, from_client_relay_of_relay_replace) {
    relay_config config = make_relay_of_relay_config("replace");

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    encode_relay_option82(&dhcpLayer, &config);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce([]
            (int, uint8_t* hdr, struct sockaddr_in, uint32_t, in_addr, bool, bool) {
        pcpp::dhcp_header* dhcp_hdr = (pcpp::dhcp_header*)hdr;
        EXPECT_EQ(dhcp_hdr->hops, 1);
        EXPECT_EQ(dhcp_hdr->gatewayIpAddress, inet_addr("192.168.1.1"));
        return true;
    });
    from_client(&dhcpLayer, config);
}

/* agent_relay_mode=forward: packet forwarded unchanged, Option 82 not modified. */
TEST(DHCPRelayTest, from_client_relay_of_relay_forward) {
    relay_config config = make_relay_of_relay_config("forward");

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    encode_relay_option82(&dhcpLayer, &config);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).WillOnce([]
            (int, uint8_t* hdr, struct sockaddr_in, uint32_t, in_addr, bool, bool) {
        pcpp::dhcp_header* dhcp_hdr = (pcpp::dhcp_header*)hdr;
        EXPECT_EQ(dhcp_hdr->hops, 1);
        EXPECT_EQ(dhcp_hdr->gatewayIpAddress, inet_addr("192.168.1.1"));
        return true;
    });
    from_client(&dhcpLayer, config);
}

TEST(DHCPRelayTest, from_client_relay_of_relay_forward_with_vss_forwards_unchanged) {
    relay_config config = make_relay_of_relay_config("forward");

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    encode_relay_option82(&dhcpLayer, &config);
    auto original_option =
        dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_FALSE(original_option.isNull());
    std::vector<uint8_t> original_option_data(
        original_option.getValue(),
        original_option.getValue() + original_option.getDataSize());

    config.vrf_selection_opt = "enable";
    config.vrf = "Vrf02";

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _))
        .WillOnce(Return(true));
    from_client(&dhcpLayer, config);

    auto forwarded_option =
        dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_EQ(forwarded_option.getDataSize(), original_option_data.size());
    EXPECT_EQ(memcmp(forwarded_option.getValue(), original_option_data.data(),
                     original_option_data.size()), 0);
}

TEST(DHCPRelayTest, from_client_first_hop_adds_vss_with_forward_configured) {
    relay_config config = make_option_overflow_config(true);
    config.agent_relay_mode = "forward";

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcpLayer.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _))
        .WillOnce(Return(true));
    from_client(&dhcpLayer, config);

    auto relay_option =
        dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_FALSE(relay_option.isNull());

    uint8_t vss_len = 0;
    EXPECT_NE(decode_tlv(relay_option.getValue(),
                         OPTION82_SUBOPT_VIRTUAL_SUBNET, vss_len,
                         relay_option.getDataSize()), nullptr);
    uint8_t control_len = 1;
    EXPECT_NE(decode_tlv(relay_option.getValue(),
                         OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL, control_len,
                         relay_option.getDataSize()), nullptr);
    EXPECT_EQ(control_len, 0);
}

/* agent_relay_mode=discard: packet must be dropped, send_udp must NOT be called. */
TEST(DHCPRelayTest, from_client_relay_of_relay_discard) {
    relay_config config = make_relay_of_relay_config("discard");

    pcpp::MacAddress clientMac(std::string("00:0e:86:11:c0:75"));
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);
    dhcpLayer.getDhcpHeader()->hops = 0;
    dhcpLayer.getDhcpHeader()->gatewayIpAddress = inet_addr("192.168.1.1");
    encode_relay_option82(&dhcpLayer, &config);

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    from_client(&dhcpLayer, config);
}

TEST(DHCPRelayTest, bootp_pad_extends_short_packet) {
    uint8_t src[50] = {};
    src[0] = 0x01; /* BOOTREQUEST */
    src[49] = 0x7f;
    uint8_t out[BOOTP_MIN_LEN];
    memset(out, 0xff, sizeof(out));
    uint32_t len = sizeof(src);
    bootp_pad(out, src, &len, true);
    EXPECT_EQ(len, (uint32_t)BOOTP_MIN_LEN);
    EXPECT_EQ(out[0], 0x01);
    EXPECT_EQ(out[49], 0x7f);
    EXPECT_EQ(out[50], 0x00);
    EXPECT_EQ(out[BOOTP_MIN_LEN - 1], 0x00);
}

TEST(DHCPRelayTest, bootp_pad_no_op_when_already_min_len) {
    uint8_t src[BOOTP_MIN_LEN] = {};
    src[0] = 0x02; /* BOOTREPLY */
    uint8_t out[BOOTP_MIN_LEN] = {};
    uint32_t len = BOOTP_MIN_LEN;
    bootp_pad(out, src, &len, true);
    EXPECT_EQ(len, (uint32_t)BOOTP_MIN_LEN);
    /* out was not written — src was not copied */
    EXPECT_EQ(out[0], 0x00);
}

TEST(DHCPRelayTest, bootp_pad_disabled_when_pad_false) {
    uint8_t src[50] = {};
    uint8_t out[BOOTP_MIN_LEN] = {};
    uint32_t len = sizeof(src);
    bootp_pad(out, src, &len, false);
    EXPECT_EQ(len, (uint32_t)sizeof(src)); /* unchanged */
}

TEST(DHCPRelayTest, encode_relay_option82_long_circuit_id) {
    interface_list.clear();
    phy_interface_alias_map.clear();
    vlan_vrf_map.clear();
    m_config = {};

    pcpp::MacAddress clientMac("00:0e:86:11:c0:75");
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    vlan_vrf_map["Vlan10"] = "default";

    // circuit-id = hostname + ":eth12:Vlan10" (13 fixed chars).
    // With no optional sub-options, cap = DHCP_OPTION_VALUE_MAX_LEN(255) - remote-id(19) - circuit-id hdr(2) = 234.
    // Use 225-char hostname → circuit-id = 238 > 234.
    m_config.hostname = std::string(225, 'a');
    m_config.host_mac_addr = "12:32:54:24:95:36";

    encode_relay_option82(&dhcpLayer, &config);

    auto agent_option = dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    EXPECT_TRUE(agent_option.isNull()) << "option 82 must not be added when circuit-id exceeds available buffer space";
}

TEST(DHCPRelayTest, from_client_drops_oversized_required_vrf) {
    pcpp::MacAddress client_mac("00:0e:86:11:c0:75");
    pcpp::DhcpLayer dhcp_layer(pcpp::DHCP_DISCOVER, client_mac);
    dhcp_layer.getDhcpHeader()->gatewayIpAddress = 0;
    dhcp_layer.getDhcpHeader()->magicNumber = DHCP_MAGIC_NUMBER;
    relay_config config = make_option_overflow_config(true);
    vlan_vrf_map["Vlan10"] =
        std::string(OPTION82_VSS_VRF_MAX_LEN + 1, 'v');

    EXPECT_GLOBAL_CALL(send_udp, send_udp(_, _, _, _, _, _, _)).Times(0);
    from_client(&dhcp_layer, config);

    EXPECT_EQ(dhcp_layer.getDhcpHeader()->hops, 0);
    EXPECT_TRUE(
        dhcp_layer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS).isNull());
}

TEST(DHCPRelayTest, encode_relay_option82_short_mac) {
    interface_list.clear();
    phy_interface_alias_map.clear();
    vlan_vrf_map.clear();
    m_config = {};

    pcpp::MacAddress clientMac("00:0e:86:11:c0:75");
    pcpp::DhcpLayer dhcpLayer(pcpp::DHCP_DISCOVER, clientMac);

    interface_list.push_back("Ethernet12");
    phy_interface_alias_map["Ethernet12"] = "eth12";

    relay_config config = {};
    config.phy_interface = "Ethernet12";
    config.vlan = "Vlan10";
    vlan_vrf_map["Vlan10"] = "default";

    m_config.hostname = "host";
    m_config.host_mac_addr = "ab:cd";  // shorter than MAC_ADDR_STR_LEN (17)

    encode_relay_option82(&dhcpLayer, &config);

    auto agent_option = dhcpLayer.getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    ASSERT_FALSE(agent_option.isNull());

    const uint8_t *data = agent_option.getValue();
    size_t len = agent_option.getDataSize();
    bool has_remote_id = false;
    for (size_t i = 0; i + 1 < len; ) {
        uint8_t type = data[i];
        uint8_t slen = data[i + 1];
        if (type == 2) {
            has_remote_id = true;
            EXPECT_EQ(slen, (uint8_t)m_config.host_mac_addr.length())
                << "remote-id length must equal actual MAC string length, not MAC_ADDR_STR_LEN";
        }
        i += 2 + slen;
    }
    EXPECT_TRUE(has_remote_id) << "remote-id sub-option must be present";
}

/* is_vxlan_interface() does an exact-match lookup against vxlan_netdev_set.
 * The set is populated by DHCPMgr from CONFIG_DB VXLAN_TUNNEL_MAP. */
class IsVxlanInterfaceTest : public ::testing::Test {
   protected:
    void SetUp() override { vxlan_netdev_set.clear(); }
    void TearDown() override { vxlan_netdev_set.clear(); }
};

TEST_F(IsVxlanInterfaceTest, exact_netdev_match_returns_true) {
    vxlan_netdev_set.insert("VXLAN-101");
    EXPECT_TRUE(is_vxlan_interface("VXLAN-101"));
}

TEST_F(IsVxlanInterfaceTest, ethernet_returns_false) {
    vxlan_netdev_set.insert("VXLAN-101");
    EXPECT_FALSE(is_vxlan_interface("Ethernet0"));
    EXPECT_FALSE(is_vxlan_interface("Ethernet8"));
    EXPECT_FALSE(is_vxlan_interface("docker0"));
}

TEST_F(IsVxlanInterfaceTest, hyphenated_tunnel_exact_match) {
    vxlan_netdev_set.insert("Vtep-1-100-100");
    EXPECT_TRUE(is_vxlan_interface("Vtep-1-100-100"));
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100"));
}

TEST_F(IsVxlanInterfaceTest, prefix_sharing_no_false_positive) {
    vxlan_netdev_set.insert("VXLAN-100");
    vxlan_netdev_set.insert("Vtep-1-100-100");
    EXPECT_FALSE(is_vxlan_interface("VXLAN-Mgmt"));
    EXPECT_FALSE(is_vxlan_interface("VXLAN-100-eth0"));
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-eth0"));
}

TEST_F(IsVxlanInterfaceTest, empty_set_returns_false) {
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-100"));
    EXPECT_FALSE(is_vxlan_interface("VXLAN"));
    EXPECT_FALSE(is_vxlan_interface(""));
}

TEST_F(IsVxlanInterfaceTest, handle_vxlan_netdev_events_set_and_del) {
    int pipe_fds[2];
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));
    ASSERT_NE(pipe(pipe_fds), -1);
    std::unordered_map<std::string, relay_config> vlans;

    vxlan_tunnel_config *add_msg = new vxlan_tunnel_config();
    add_msg->netdev_name = "Vtep-1-100-100";
    add_msg->is_add = true;

    event_config event;
    event.type = DHCPv4_RELAY_VXLAN_TUNNEL_UPDATE;
    event.msg = static_cast<void *>(add_msg);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_TRUE(is_vxlan_interface("Vtep-1-100-100"));
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-eth0"));
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100"));

    vxlan_tunnel_config *del_msg = new vxlan_tunnel_config();
    del_msg->netdev_name = "Vtep-1-100-100";
    del_msg->is_add = false;

    event.msg = static_cast<void *>(del_msg);
    ASSERT_NE(write(pipe_fds[1], &event, sizeof(event)), -1);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-100"));

    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST_F(IsVxlanInterfaceTest, process_vxlan_tunnel_map_notification_set_and_del) {
    DHCPMgr mgr;
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));

    int pipe_fds[2];
    ASSERT_NE(pipe(pipe_fds), -1);
    int saved_pipe = config_pipe[1];
    config_pipe[1] = pipe_fds[1];

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("Vtep-1-100|map_2727_Vlan100", "SET",
                         std::vector<swss::FieldValueTuple>{
                             {"vlan", "Vlan100"}, {"vni", "2727"}});
    mgr.process_vxlan_tunnel_map_notification(entries);

    std::unordered_map<std::string, relay_config> vlans;
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_TRUE(is_vxlan_interface("Vtep-1-100-100"));
    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-eth0"));

    std::deque<swss::KeyOpFieldsValuesTuple> del_entries;
    del_entries.emplace_back("Vtep-1-100|map_2727_Vlan100", "DEL",
                             std::vector<swss::FieldValueTuple>{});
    mgr.process_vxlan_tunnel_map_notification(del_entries);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-100"));

    config_pipe[1] = saved_pipe;
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

TEST_F(IsVxlanInterfaceTest, process_vxlan_tunnel_map_notification_unknown_del_dropped) {
    DHCPMgr mgr;
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(0);

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("Vtep-1-100|never_seen", "DEL",
                         std::vector<swss::FieldValueTuple>{});
    mgr.process_vxlan_tunnel_map_notification(entries);

    EXPECT_FALSE(is_vxlan_interface("Vtep-1-100-anything"));
}

TEST_F(IsVxlanInterfaceTest, process_vxlan_tunnel_map_notification_skips_malformed) {
    DHCPMgr mgr;
    EXPECT_GLOBAL_CALL(write, write(_, _, _)).Times(0);

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    entries.emplace_back("vtep1|map_no_vlan", "SET",
                         std::vector<swss::FieldValueTuple>{{"vni", "100"}});
    entries.emplace_back("vtep1|map_bad_vlan", "SET",
                         std::vector<swss::FieldValueTuple>{{"vlan", "VlanXYZ"}});
    entries.emplace_back("vtep1|map_no_prefix", "SET",
                         std::vector<swss::FieldValueTuple>{{"vlan", "100"}});
    entries.emplace_back("not_a_compound_key", "SET",
                         std::vector<swss::FieldValueTuple>{{"vlan", "Vlan100"}});

    mgr.process_vxlan_tunnel_map_notification(entries);

    EXPECT_TRUE(vxlan_netdev_set.empty());
}

/* Primer wiring: VXLAN_TUNNEL_MAP rows that exist in CONFIG_DB before
 * dhcp4relay starts must reach vxlan_netdev_set through the same
 * SubscriberStateTable::pops() -> process_vxlan_tunnel_map_notification
 * path used at runtime. */
TEST_F(IsVxlanInterfaceTest, primer_snapshot_populates_set_via_processor) {
    swss::Table tunnel_map_table(config_db.get(), "VXLAN_TUNNEL_MAP");
    tunnel_map_table.set("Vtep-1-100|map_2727_Vlan100",
                         {{"vlan", "Vlan100"}, {"vni", "2727"}});
    tunnel_map_table.set("vtep1|map_100_Vlan200",
                         {{"vlan", "Vlan200"}, {"vni", "100"}});

    swss::SubscriberStateTable sst(config_db.get(), "VXLAN_TUNNEL_MAP");
    std::deque<swss::KeyOpFieldsValuesTuple> initial;
    sst.pops(initial);
    ASSERT_EQ(initial.size(), 2u);

    DHCPMgr mgr;
    EXPECT_GLOBAL_CALL(write, write(_, _, _))
                     .Times(AtLeast(1))
                     .WillRepeatedly(Invoke(RealWrite));

    int pipe_fds[2];
    ASSERT_NE(pipe(pipe_fds), -1);
    int saved_pipe = config_pipe[1];
    config_pipe[1] = pipe_fds[1];

    mgr.process_vxlan_tunnel_map_notification(initial);

    std::unordered_map<std::string, relay_config> vlans;
    config_event_callback(pipe_fds[0], 0, &vlans);
    config_event_callback(pipe_fds[0], 0, &vlans);

    EXPECT_TRUE(is_vxlan_interface("Vtep-1-100-100"));
    EXPECT_TRUE(is_vxlan_interface("vtep1-200"));
    EXPECT_FALSE(is_vxlan_interface("Ethernet0"));

    config_pipe[1] = saved_pipe;
    close(pipe_fds[0]);
    close(pipe_fds[1]);
    testing_db::reset();
}
