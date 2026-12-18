#include <errno.h>
#include <event.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <pcapplusplus/DhcpLayer.h>
#include <pcapplusplus/EthLayer.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PayloadLayer.h>
#include <pcapplusplus/UdpLayer.h>
#include <signal.h>
#include <unistd.h>
#include <fstream>

#include "configdb.h"
#include "dhcp4_sender.h"
#include "dhcp4relay_mgr.h"
#include "dhcp4relay_stats.h"
#include "sonicv2connector.h"

struct event_base *base;
struct event *ev_sigint;
struct event *ev_sigterm;
extern std::atomic<bool> feature_dhcp_server_enabled;
extern std::string global_dhcp_server_ip;
extern metadata_config m_config;
extern std::mutex m_config_mutex;

static uint8_t client_recv_buffer[BUFFER_SIZE];
int config_pipe[2];

/* DHCPv4 filter */
static struct sock_filter ether_relay_filter[] = {
    /* Make sure this is an IP packet... */
    BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_IP, 0, 8),

    /* Make sure it's a UDP packet... */
    BPF_STMT(BPF_LD + BPF_B + BPF_ABS, 23),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, IPPROTO_UDP, 0, 6),

    /* Make sure this isn't a fragment... */
    BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 20),
    BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 0x1fff, 4, 0),

    /* Get the IP header length... */
    BPF_STMT(BPF_LDX + BPF_B + BPF_MSH, 14),

    /* Make sure it's to the right port... */
    BPF_STMT(BPF_LD + BPF_H + BPF_IND, 16),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 67, 0, 1), /* patch */

    /* If we passed all the tests, ask for the whole packet. */
    BPF_STMT(BPF_RET + BPF_K, (u_int)-1),

    /* Otherwise, drop it. */
    BPF_STMT(BPF_RET + BPF_K, 0),
};

const struct sock_fprog ether_relay_fprog = {
    lengthof(ether_relay_filter),
    ether_relay_filter};

/* interface to vlan mapping */
std::unordered_map<std::string, std::string> vlan_map;

/* physical interface to PortChannel mapping */
std::unordered_map<std::string, std::string> portchannel_map;
/* Vxlan kernel netdev names mirrored from CONFIG_DB VXLAN_TUNNEL_MAP. */
std::unordered_set<std::string> vxlan_netdev_set;

/* VRF sock map is created to avoid multiple sockets for same VRF
   We can expect multiple servers on same VRF, we no need to open VRF sockets
   for each VRF instead we can make use of existing VRF socket opened.
   to map that i will maintain a map with VRF against socket of vrf.
   when ever there is a configuration to open a new socket for the VRF
   check in this MAP if exists update relay_config or else update created
   socket against VRF.
*/
/* VRF sock map */
std::unordered_map<std::string, VrfSocketInfo> vrf_sock_map;

/* This map will have client vlan to client VRF mapping */
std::unordered_map<std::string, std::string> vlan_vrf_map;

/* This map will have interface name to interface alias map */
std::unordered_map<std::string, std::string> phy_interface_alias_map;

/* Main-thread-owned DualToR flag and hardware mux state by physical interface. */
bool dual_tor_enabled = false;
std::unordered_map<std::string, std::string> mux_port_state;

void set_dual_tor_enabled(bool enabled) {
    dual_tor_enabled = enabled;
}

void update_mux_port_state(const mux_state_config &config) {
    if (config.is_add) {
        mux_port_state[config.interface] = config.state;
    } else {
        mux_port_state.erase(config.interface);
    }
}

bool intf_is_standby(const std::string &ifname) {
    if (!dual_tor_enabled) {
        return false;
    }
    auto state = mux_port_state.find(ifname);
    return state != mux_port_state.end() && state->second == "standby";
}

/* DHCP Relay Counter Table Instance */
DHCPCounter_table dhcp_cntr_table;

/* DHCP Relay config manager Instance */
DHCPMgr dhcp_mgr;

/* Interfaces list in config DB */
std::vector<std::string> interface_list;

#ifdef UNIT_TEST
using namespace swss;
#endif

std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);

std::shared_ptr<swss::DBConnector> state_db = std::make_shared<swss::DBConnector>("STATE_DB", 0);

void refresh_mux_port_state() {
    swss::Table mux_table(state_db.get(), "HW_MUX_CABLE_TABLE");
    std::vector<std::string> interfaces;
    std::unordered_map<std::string, std::string> refreshed_state;

    mux_table.getKeys(interfaces);
    for (const auto &interface : interfaces) {
        std::vector<swss::FieldValueTuple> fields;
        if (!mux_table.get(interface, fields)) {
            continue;
        }
        for (const auto &field : fields) {
            if (fvField(field) == "state" && !fvValue(field).empty()) {
                refreshed_state[interface] = fvValue(field);
                break;
            }
        }
    }

    mux_port_state.swap(refreshed_state);
}

/**
 * @brief Return true iff @p interface_name is a known VxLAN tunnel kernel netdev.
 *
 * vxlan_netdev_set is populated by DHCPMgr from CONFIG_DB VXLAN_TUNNEL_MAP.
 */
bool is_vxlan_interface(const std::string &interface_name) {
    return vxlan_netdev_set.count(interface_name) > 0;
}

/**
 * @code                sock_open(const struct sock_fprog *fprog);
 *
 * @brief               prepare socket to receive all DHCP packet
 *
 * @param fprog         bpf filter "udp and port 67"
 *
 * @return              socket descriptor
 */
int sock_open(const struct sock_fprog *fprog) {
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] socket: Failed to create socket with error %s", strerror(errno));
        return -1;
    }

    evutil_make_listen_socket_reuseable(s);
    evutil_make_socket_nonblocking(s);

    struct sockaddr_ll sll = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = 0  // any interface
    };

    if (bind(s, (struct sockaddr *)&sll, sizeof sll) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] bind: Failed to bind to specified interface, error: %s", strerror(errno));
        (void)close(s);
        return -1;
    }
    if (fprog && setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, fprog, sizeof *fprog) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] setsockopt: Failed to attach filter, error: %s", strerror(errno));
        (void)close(s);
        return -1;
    }

    int optval = 0;
    socklen_t optlen = sizeof(optval);
    if (getsockopt(s, SOL_SOCKET, SO_RCVBUF, &optval, &optlen) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] getsockopt: Failed to get recv buffer size, error:  %s", strerror(errno));
        (void)close(s);
        return -1;
    }

    int optval_new = RAWSOCKET_RECV_SIZE;
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &optval_new, sizeof(optval_new)) == -1) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] setsockopt: Failed to set recv buffer size to %d, use default value", optval_new);
    } else {
        SWSS_LOG_INFO("[DHCPV4_RELAY] setsockopt: change raw socket recv buffer size from %d to %d", optval, optval_new);
    }

    optval = 1;
    if (setsockopt(s, SOL_PACKET, PACKET_AUXDATA, &optval, sizeof(optval)) == -1) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] setsockopt: Failed to set packet AUXDATA ");
        (void)close(s);
        return -1;
    }

    int ignore_outgoing = 1;
    if (setsockopt(s, SOL_PACKET, PACKET_IGNORE_OUTGOING, &ignore_outgoing, sizeof(ignore_outgoing)) == -1) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] setsockopt: Failed to ignore outgoing ");
    } else {
        SWSS_LOG_INFO("[DHCPV4_RELAY] setsockopt: outgoing packet is ignored");
    }

    return s;
}

void prepare_relay_server_config(relay_config &interface_config) {
    for (auto server : interface_config.servers) {
        sockaddr_in tmp;
        if (inet_pton(AF_INET, server.c_str(), &tmp.sin_addr) != 1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] inet_pton: Failed to convert IPv4 address");
            return;
        }
        tmp.sin_family = AF_INET;
        tmp.sin_port = htons(RELAY_PORT);
        auto it = std::find_if(
            interface_config.servers_sock.begin(),
            interface_config.servers_sock.end(),
            [&tmp](const sockaddr_in &entry) {
                return entry.sin_addr.s_addr == tmp.sin_addr.s_addr;
            }
        );
        /*If server_sock is already present then don't add it.*/
        if (it == interface_config.servers_sock.end()) {
            interface_config.servers_sock.push_back(tmp);
        }
    }
    if (interface_config.servers_sock.size() != interface_config.servers.size()) {
        for (size_t index = 0; index < interface_config.servers_sock.size();) {
            char ip_str[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &interface_config.servers_sock[index].sin_addr, ip_str, INET_ADDRSTRLEN);

            auto found = std::find(interface_config.servers.begin(),
                                   interface_config.servers.end(),
                                   std::string(ip_str));

            if (found == interface_config.servers.end()) {
                interface_config.servers_sock.erase(interface_config.servers_sock.begin() + index);
            } else {
                ++index;
            }
        }
    }
}

/**
 * @code                        addr_is_primary(const std::string &ifname, const struct in_addr *addr);
 *
 * @brief                       Check if the given IPv4 address is primary on the interface
 *                              by querying ConfigDB. Searches for matching VLAN_INTERFACE
 *                              keys and checks the "secondary" field.
 *
 * @param ifname                interface name (e.g. "Vlan1000")
 * @param addr                  pointer to the IPv4 address to check
 *
 * @return                      true if the address is primary or not found in ConfigDB, false if secondary
 */
bool addr_is_primary(const std::string &ifname, const struct in_addr *addr) {
    auto match_pattern = std::string("*") + CFG_VLAN_INTF_TABLE_NAME + "|" + ifname + "|*";
    auto keys = config_db->keys(match_pattern);

    for (const auto &key : keys) {
        auto last_bar = key.find_last_of('|');
        auto last_slash = key.find_last_of('/');
        if (last_bar == std::string::npos || last_slash == std::string::npos || last_bar >= last_slash) {
            continue;
        }
        auto addr_str = key.substr(last_bar + 1, last_slash - last_bar - 1);
        struct in_addr curr_addr;
        if (inet_pton(AF_INET, addr_str.c_str(), &curr_addr) == 1 && curr_addr.s_addr == addr->s_addr) {
            auto val = config_db->hget(key, "secondary");
            return val == nullptr || *val != "true";
        }
    }
    return true;
}

/**
 * @code                        prepare_relay_interface_config(relay_config &interface_config);
 *
 * @brief                       prepare for specified relay interface config: server and link address
 *
 * @param interface_config      pointer to relay config to be prepared
 *
 * @return                      none
 */
void prepare_relay_interface_config(relay_config &interface_config) {
    struct ifaddrs *ifa, *ifa_tmp;
    sockaddr_in intf_addr = {};
    sockaddr_in net_mask = {};
    sockaddr_in src_intf_sel = {};
    bool intf_name_set = false;
    bool source_intf_sel_opt = false;

    if (getifaddrs(&ifa) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] getifaddrs: Unable to get network interfaces, error: %s", strerror(errno));
        return;
    }

    {
        std::lock_guard<std::mutex> lk(m_config_mutex);
        if (m_config.is_dualTor) {
            /* If DualTor is enabled, we set source interface to "Loopback0"
               and link_selection option will be enabled during encoding if is_dualTor is enabled */
            interface_config.source_interface = "Loopback0";
            SWSS_LOG_INFO("[DHCPV4_INFO][DualTor] %s: link_selection_opt is enabled and source interface is set to %s",
                   interface_config.vlan.c_str(), interface_config.source_interface.c_str());
        }
    }

    if (interface_config.source_interface.length() > 0) {
        SWSS_LOG_INFO("[DHCPV4_INFO] source interface addr is set to %s",
               interface_config.source_interface.c_str());
    } else {
        /* This flag is used to make sure source interface address is copied to config cache
           if source interface selection is not set with interface we set this flag true
           and we wont copy any source interface selection related information
         */
        source_intf_sel_opt = true;
    }

    ifa_tmp = ifa;
    while (ifa_tmp) {
        if (ifa_tmp->ifa_addr && ifa_tmp->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *in = (struct sockaddr_in *)ifa_tmp->ifa_addr;
            struct sockaddr_in *mask = (struct sockaddr_in *)ifa_tmp->ifa_netmask;
            if (strcmp(ifa_tmp->ifa_name, interface_config.vlan.c_str()) == 0) {
                if (addr_is_primary(interface_config.vlan, &in->sin_addr)) {
                    intf_addr = *in;
                    net_mask = *mask;
                    intf_name_set = true;
                }
            }
	    if ((!source_intf_sel_opt) &&
                (strcmp(ifa_tmp->ifa_name, interface_config.source_interface.c_str()) == 0)) {
                src_intf_sel = *in;
                source_intf_sel_opt = true;
            }
        }
        if (intf_name_set && source_intf_sel_opt) {
            break;
        }
        ifa_tmp = ifa_tmp->ifa_next;
    }
    freeifaddrs(ifa);

    interface_config.link_address = intf_addr;
    interface_config.link_address_netmask = net_mask;
    interface_config.src_intf_sel_addr = src_intf_sel;
}

int prepare_vrf_sockets(relay_config &config) {
    /* Open a socket per server VRF, check socket is already available for that VRF */
    int vrf_sock = -1;
    auto itr = vrf_sock_map.find(config.vrf.c_str());
    if (itr == vrf_sock_map.end()) {
        /* Vrf sock is not available in map need to create */
        vrf_sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (vrf_sock == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] socket: Failed to create client_addr socket vrf %s err = %s",
                   config.vrf.c_str(), strerror(errno));
            return -1;
        }

        evutil_make_listen_socket_reuseable(vrf_sock);
        evutil_make_socket_nonblocking(vrf_sock);

        if (config.vrf != "default") {
            if (setsockopt(vrf_sock, SOL_SOCKET, SO_BINDTODEVICE,
                           config.vrf.c_str(), strlen(config.vrf.c_str())) < 0) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] setsockopt: Failed to bind socket to %s VRF err = %s",
                       config.vrf.c_str(), strerror(errno));
                close(vrf_sock);
                return -1;
            }
        }

        /* Bind socket with UDP port to DHCP src number */
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(RELAY_PORT);
        if (bind(vrf_sock, (struct sockaddr*)&addr, sizeof(addr)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] bind: Failed to bind vrf socket for %s, error: %s",
                   config.vrf.c_str(), strerror(errno));
            close(vrf_sock);
            return -1;
        }

        /* Update the map */
        vrf_sock_map[config.vrf] = {vrf_sock, 1};
        config.vrf_sock = vrf_sock;
    } else {
        config.vrf_sock = itr->second.sock;
        itr->second.ref_count++;
    }
    return 0;
}

/**
 * @code                prepare_vlan_sockets(relay_config &config);
 *
 * @brief               prepare vlan L3 socket for sending replies to clients.
 *                      Returns -1 if no IPv4 address is assigned yet (deferred creation);
 *                      the socket will be created when a VLAN_INTERFACE_UPDATE event arrives.
 *
 * @param config        relay config whose client_sock will be set on success
 *
 * @return              0 on success, -1 on failure or deferred
 */
int prepare_vlan_sockets(relay_config &config) {
#ifdef UNIT_TEST
    config.client_sock = 1;
#else
    struct ifaddrs *ifa, *ifa_tmp;
    sockaddr_in client_addr = {0};
    bool bind_client_addr = false;

    if (getifaddrs(&ifa) == -1) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] getifaddrs: Unable to get network interfaces with %s", strerror(errno));
        return -1;
    }

    ifa_tmp = ifa;
    while (ifa_tmp) {
        if (ifa_tmp->ifa_addr && (ifa_tmp->ifa_addr->sa_family == AF_INET)) {
            if (strcmp(ifa_tmp->ifa_name, config.vlan.c_str()) == 0) {
                struct sockaddr_in *in = (struct sockaddr_in *)ifa_tmp->ifa_addr;
                if (addr_is_primary(config.vlan, &in->sin_addr)) {
                    bind_client_addr = true;
                    client_addr = *in;
                    client_addr.sin_family = AF_INET;
                    client_addr.sin_port = htons(RELAY_PORT);
                    break;
                }
            }
        }
        ifa_tmp = ifa_tmp->ifa_next;
    }
    freeifaddrs(ifa);

    if (!bind_client_addr) {
        SWSS_LOG_NOTICE("[DHCPV4_RELAY] No IPv4 address on interface %s, deferring socket creation", config.vlan.c_str());
        return -1;
    }

    int client_sock = 0;
    if ((client_sock = socket(AF_INET, SOCK_DGRAM, 0)) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] socket: Failed to create client_addr socket on interface %s, error: %s",
               config.vlan.c_str(), strerror(errno));
        return -1;
    }

    evutil_make_listen_socket_reuseable(client_sock);
    evutil_make_socket_nonblocking(client_sock);

    /* Bind client socket to vlan interface */
    if (setsockopt(client_sock, SOL_SOCKET, SO_BINDTODEVICE, config.vlan.c_str(),
                   strlen(config.vlan.c_str())) < 0) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] failed to bind client_sock to vlan %s, error: %s",
               config.vlan.c_str(), strerror(errno));
        close(client_sock);
        return -1;
    }

    if (bind(client_sock, (sockaddr *)&client_addr, sizeof(client_addr)) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] bind: Failed to bind socket to IPv4 address on interface %s: %s",
               config.vlan.c_str(), strerror(errno));
        close(client_sock);
        return -1;
    }

    int broadcast_enable = 1;
    if (setsockopt(client_sock, SOL_SOCKET, SO_BROADCAST, &broadcast_enable, sizeof(broadcast_enable)) < 0) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] setsockopt: Failed to set socket to receive broadcast address, error: %s",
               strerror(errno));
        close(client_sock);
        return -1;
    }

    int optval = 1;
    if (setsockopt(client_sock, IPPROTO_IP, IP_PKTINFO, &optval, sizeof(optval)) < 0) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] setsockopt: Failed to set socket option to "
               "get IP PKT information, error: %s",
               strerror(errno));
        close(client_sock);
        return -1;
    }

    config.client_sock = client_sock;
#endif
    return 0;
}

/*
 * Writes one TLV sub-option into buf if remaining space allows.
 * Returns bytes written (type + length + value), or 0 on overflow.
 */
size_t encode_tlv(uint8_t *buf, uint8_t t, uint8_t l, const uint8_t *v, size_t remaining) {
    size_t needed = (size_t)l + DHCP_SUB_OPT_TLV_HEADER_LEN;
    if (needed > remaining)
        return 0;
    buf[0] = t;
    buf[DHCP_SUB_OPT_TLV_LENGTH_OFFSET] = l;
    if (l > 0) {
        memcpy(buf + DHCP_SUB_OPT_TLV_HEADER_LEN, v, l);
    }
    return needed;
}

std::string get_mac_address(const std::string &ifname) {
    std::string path = "/sys/class/net/" + ifname + "/address";
    std::ifstream file(path);
    if (!file.is_open()) {
        SWSS_LOG_ERROR("Fetching mac address for interface %s", ifname.c_str());
        return "";
    }
    std::string mac;
    std::getline(file, mac);
    return mac;
}

static bool is_vss_required(const relay_config &config, const std::string &client_vrf) {
    return ((config.vrf_selection_opt == "enable") && (client_vrf != "default") &&
            (config.vrf != client_vrf));
}

/* Return whether the local relay agent information option was added. */
bool encode_relay_option82(pcpp::DhcpLayer *dhcp_pkt, relay_config *config) {
    uint8_t buf[DHCP_OPTION_VALUE_MAX_LEN] = {0};
    uint8_t buf_offset = 0;
    std::string bm_mac;

    auto client_vrf = vlan_vrf_map[config->vlan];
    const bool vss_required = is_vss_required(*config, client_vrf);

    /* Snapshot m_config once to avoid races with the config thread. */
    metadata_config snap;
    {
        std::lock_guard<std::mutex> lk(m_config_mutex);
        snap = m_config;
    }

    /* Get interface alias */
    std::string intf_alias;
    if (phy_interface_alias_map.find(config->phy_interface) != phy_interface_alias_map.end()) {
        intf_alias = phy_interface_alias_map[config->phy_interface];
    }

    /* Encode circuit ID sub-option */
    /* | 1 | 4 | hostname:interface_alias:vlan | */
    std::string circuit_id;
    if (feature_dhcp_server_enabled) {
        circuit_id = snap.hostname + ":" + intf_alias;
    } else {
        circuit_id = snap.hostname + ":" + intf_alias + ":" + config->vlan;
    }

    if (circuit_id.length() > UINT8_MAX) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] circuit-id length %zu exceeds maximum on %s, dropping option 82",
                       circuit_id.length(), config->vlan.c_str());
        return false;
    }
    auto offset = encode_tlv(buf, OPTION82_SUBOPT_CIRCUIT_ID, (uint8_t)circuit_id.length(),
                             (uint8_t *)circuit_id.c_str(), sizeof(buf));
    if (!offset) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] circuit-id length %zu exceeds buffer on %s, dropping option 82",
                       circuit_id.length(), config->vlan.c_str());
        return false;
    }
    buf_offset += offset;

    if (!snap.midplane_bridge.empty()) {
        bm_mac = get_mac_address(snap.midplane_bridge);
    }

    /* Encode remote ID sub-option (required, like circuit-id) */
    /* | 2 | 6 | my_mac| */
    /* if its SmartSwitch we need to fetch mac of bridge-midplane */
    if ((snap.is_SmartSwitch) && (!bm_mac.empty())) {
        uint8_t len = (uint8_t)std::min((size_t)MAC_ADDR_STR_LEN, bm_mac.length());
        offset = encode_tlv((buf + buf_offset), OPTION82_SUBOPT_REMOTE_ID,
                            len, (uint8_t *)(bm_mac.c_str()), sizeof(buf) - buf_offset);
    } else {
        uint8_t len = (uint8_t)std::min((size_t)MAC_ADDR_STR_LEN, snap.host_mac_addr.length());
        offset = encode_tlv((buf + buf_offset), OPTION82_SUBOPT_REMOTE_ID,
                            len, (uint8_t *)(snap.host_mac_addr.c_str()), sizeof(buf) - buf_offset);
    }
    if (!offset) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] remote-id does not fit after circuit-id on %s, dropping option 82",
                       config->vlan.c_str());
        return false;
    }
    buf_offset += offset;

    /* | 5 | 4 | ipv4 | */
    /* A source-interface giaddr identifies the relay's return address, not necessarily
       the client subnet. Always identify the receiving VLAN separately in that case. */
    if (snap.is_dualTor || !config->source_interface.empty() ||
        config->link_selection_opt == "enable") {
        /* RFC 3527 specifies an address contained in the client subnet; match ISC's VLAN address. */
        uint32_t link_sel_ip = config->link_address.sin_addr.s_addr;
        offset = encode_tlv((buf + buf_offset), OPTION82_SUBOPT_LINK_SELECTION, sizeof(uint32_t),
                            (uint8_t *)&link_sel_ip, sizeof(buf) - buf_offset);
        if (!offset) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] link-selection does not fit on %s, dropping option 82",
                           config->vlan.c_str());
            return false;
        }
        buf_offset += offset;
    }

    /* | 11 | 4 | ipv4 | */
    if (config->server_id_override_opt == "enable") {
        offset = encode_tlv((buf + buf_offset), OPTION82_SUBOPT_SERVER_OVERRIDE,
                            sizeof(uint32_t), (uint8_t *)(&(config->link_address.sin_addr.s_addr)),
                            sizeof(buf) - buf_offset);
        if (!offset) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] server-override does not fit on %s, dropping option 82",
                           config->vlan.c_str());
            return false;
        }
        buf_offset += offset;
    }

    /* Encode VSS sub-option 151 if client is not default VRF */
    /* | 151 | vrf_len | 0 | vrf_name | */
    /* Enable VSS only if client and server are in two different VRF's */
    if (vss_required) {
        if (client_vrf.length() > OPTION82_VSS_VRF_MAX_LEN) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] VRF name '%s' exceeds %d bytes, skipping VSS sub-option",
                          client_vrf.c_str(), OPTION82_VSS_VRF_MAX_LEN);
            return false;
        } else {
            uint8_t vss_buf[OPTION82_VSS_VRF_MAX_LEN + 1] = {0};
            memcpy(vss_buf + 1, client_vrf.c_str(), client_vrf.length());
            offset = encode_tlv((buf + buf_offset), OPTION82_SUBOPT_VIRTUAL_SUBNET,
                                (uint8_t)(client_vrf.length() + 1), vss_buf,
                                sizeof(buf) - buf_offset);
            if (!offset) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] VSS sub-option does not fit on %s, dropping option 82",
                               config->vlan.c_str());
                return false;
            }
            buf_offset += offset;

            /* RFC 6607 requires VSS-Control whenever VSS is included. */
            offset = encode_tlv(
                buf + buf_offset, OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                0, nullptr, sizeof(buf) - buf_offset);
            if (!offset) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] VSS-Control does not fit on %s, dropping option 82",
                               config->vlan.c_str());
                return false;
            }
            buf_offset += offset;
        }
    }

    const size_t projected_packet_size =
        dhcp_pkt->getHeaderLen() + DHCP_OPTION_TLV_HEADER_LEN + buf_offset;
    /* We shouldn't append relay information if packet size is exceeding MTU size */
    if (projected_packet_size > MAX_DHCP_PKT_SIZE) {
        /*
         * RFC 3046 Section 2.1 requires forwarding without Option 82 when
         * relay information does not fit. That rule predates RFC 6607. When
         * this relay is responsible for VSS, omitting Suboption 151 can make
         * the server select the global/default address space instead of the
         * client's VPN. giaddr carries no VRF identity and can overlap across
         * VRFs, so a VSS-required request is not coherent without its VSS.
         */
        if (vss_required) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Required VSS relay information makes"
                   " packet size %zu exceed allowed size %d on interface %s;"
                   " local relay information was not added",
                   projected_packet_size,
                   MAX_DHCP_PKT_SIZE, config->vlan.c_str());
        } else {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] %zu packet size is exceeding allowed size %d"
                   " from interface %s; local relay information was not added",
                   projected_packet_size,
                   MAX_DHCP_PKT_SIZE, config->vlan.c_str());
        }

        return false;
    }

    auto relay_option =
        dhcp_pkt->addOption(pcpp::DhcpOptionBuilder(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS,
                                                    buf, buf_offset));
    if (relay_option.isNull()) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to add local relay information"
                       " on interface %s", config->vlan.c_str());
        return false;
    }

    return true;
}

static bool has_relay_option82(const pcpp::DhcpLayer *dhcp_pkt) {
    if (dhcp_pkt->getHeaderLen() <= sizeof(pcpp::dhcp_header)) {
        return false;
    }

    /* PcapPlusPlus bounds-checks options but continues past END. */
    for (auto option = dhcp_pkt->getFirstOptionData();
         option.isNotNull() && option.getType() != pcpp::DHCPOPT_END;
         option = dhcp_pkt->getNextOptionData(option)) {
        if (option.getType() == pcpp::DHCPOPT_DHCP_AGENT_OPTIONS) {
            return true;
        }
    }
    return false;
}

/**
 * @code                 void from_client(pcpp::DhcpLayer* dhcp_pkt, relay_config *config)
 *
 * @brief                construct relay-forward message
 *
 * @param dhcp_pkt       DHCP layered packet information.
 * @param config         pointer to the relay interface config
 *
 * @return none
 */
void from_client(pcpp::DhcpLayer *dhcp_pkt, relay_config &config) {
    auto client_vrf = vlan_vrf_map[config.vlan];
    const bool vss_required = is_vss_required(config, client_vrf);

    /* Update giaddr */
    if (!(dhcp_pkt->getDhcpHeader()->gatewayIpAddress)) {
        const bool is_bootp =
            dhcp_pkt->getDhcpHeader()->magicNumber != DHCP_MAGIC_NUMBER;

        /* SONiC has no trusted-port setting, so a first-hop request that
           already carries Option 82 is treated as arriving on an untrusted
           circuit and dropped (RFC 3046 Section 2.1), whatever
           agent_relay_mode is. This differs from ISC dhcrelay, which applies
           its mode to such a request: agent_relay_mode describes requests
           from a downstream relay, not trust of a client port, and the reply
           path expects this relay's Option 82 to be the only one. */
        if (!is_bootp && has_relay_option82(dhcp_pkt)) {
            SWSS_LOG_NOTICE("[DHCPV4_RELAY] Dropping first-hop packet with pre-existing Option 82 on %s",
                    config.vlan.c_str());
            dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
            return;
        }

        /* Non-BOOTP packets can use the VLAN IP or the Loopback0 IP on
         * dual-ToR; BOOTP always uses the VLAN IP. */
        if (!is_bootp && config.source_interface.length() > 0) {
            /* find the IP of the interface and update to giaddr */
            dhcp_pkt->getDhcpHeader()->gatewayIpAddress =
                config.src_intf_sel_addr.sin_addr.s_addr;
        } else {
            dhcp_pkt->getDhcpHeader()->gatewayIpAddress =
                config.link_address.sin_addr.s_addr;
        }
        if (!(dhcp_pkt->getDhcpHeader()->gatewayIpAddress)) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] No IPv4 address configured on %s,"
                   " dropping DHCP packet. Configure an IPv4 address on the VLAN"
                   " interface for relay to function", config.vlan.c_str());
            dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
            return;
        }
        if (!is_bootp) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] encode DHCP relay option");
            if (!encode_relay_option82(dhcp_pkt, &config) && vss_required) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Dropping packet on interface %s:"
                               " required VSS relay information was not added",
                               config.vlan.c_str());
                dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
                return;
            }
        }
    } else {
        /* If the relay packet is from another relay, we should act based on
           configuration of agent_relay_mode.
           append  - Forward the packet with appending our own relay option.
           replace - Delete existing option 82 and add our relay option.
           forward - Forward the packet unchanged (no Option 82 modification).
           discard - Discard the incoming packet (default).

           The mode applies even when the packet has no Option 82. This
           intentionally differs from ISC dhcrelay, which applies its mode only
           when Option 82 is present and otherwise adds its own:
           forward - add nothing. giaddr identifies the downstream relay that
                     receives the reply, while our Option 82 would describe this
                     relay, so the two would point to different devices; its
                     Link Selection could also steer allocation to this VLAN's
                     subnet. RFC 3046 Section 2.1.1 likewise forwards such a
                     request without adding relay agent options.
           discard - drop it. Discard accepts no downstream relay, with or
                     without Option 82; configure forward to accept one.
         */
        if (config.agent_relay_mode == "append") {
            if (!encode_relay_option82(dhcp_pkt, &config) && vss_required) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Dropping packet on interface %s:"
                               " required VSS relay information was not added",
                               config.vlan.c_str());
                dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
                return;
            }
        } else if (config.agent_relay_mode == "replace") {
            /* Remove every existing Option 82, as ISC dhcrelay does;
               removeOption() removes only the first match. */
            while (has_relay_option82(dhcp_pkt) &&
                   dhcp_pkt->removeOption(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS)) {
            }
            if (!encode_relay_option82(dhcp_pkt, &config) && vss_required) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Dropping packet on interface %s:"
                               " required VSS relay information was not added",
                               config.vlan.c_str());
                dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
                return;
            }
        } else if (config.agent_relay_mode == "forward") {
            /* forward_untouched: pass through without modifying Option 82 */
        } else {
            /* discard: explicit "discard" value or any unrecognized value */
            dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
            SWSS_LOG_INFO("[DHCPV4_RELAY] agent relay mode is discard, dropping the packet %s",
                   config.vlan.c_str());
            return;
        }
    }

    /* Drop the packet if the hop count exceeds the configured maximum. */
    if (dhcp_pkt->getDhcpHeader()->hops >= config.max_hop_count) {
        SWSS_LOG_NOTICE("[DHCPV4_RELAY] Dropping packet: hop count %d exceeds max allowed %d",
               dhcp_pkt->getDhcpHeader()->hops, config.max_hop_count);
        // increment drop counter
        dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
        return;
    }

    /* Increase the hop count */
    dhcp_pkt->getDhcpHeader()->hops = dhcp_pkt->getDhcpHeader()->hops + 1;
    int sock = config.vrf_sock;
    uint32_t index = 0;

    // Backward compatibility for deployment_id 8. If deployment_id is 8, use client interface IP as source IP
    bool use_intf_ip_as_src_ip = false;
    in_addr src_ip = {0};
    {
        std::lock_guard<std::mutex> lk(m_config_mutex);
        if (m_config.deployment_id == 8) {
            use_intf_ip_as_src_ip = true;
            src_ip.s_addr = config.link_address.sin_addr.s_addr;
        }
    }

    for (auto server : config.servers_sock) {
        const char *server_str = (index < config.servers.size()) ? config.servers[index].c_str() : "<unknown>";
        if (send_udp(sock, (uint8_t *)dhcp_pkt->getDhcpHeader(), server, dhcp_pkt->getHeaderLen(), src_ip, use_intf_ip_as_src_ip, true)) {
            SWSS_LOG_INFO("[DHCPV4_RELAY] DHCP packet is sent to configured server: %s, interface: %s",
                   server_str, config.vlan.c_str());
            dhcp_cntr_table.increment_counter(config.vlan, "TX", (int)dhcp_pkt->getMessageType());
        } else {
            SWSS_LOG_NOTICE("[DHCPV4_RELAY] DHCP packet sending FAILED for configured server: %s, interface: %s",
                   server_str, config.vlan.c_str());
            // increment drop counter
            dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
        }
        index++;
    }
}

uint8_t *decode_tlv(const uint8_t *buf, uint8_t t, uint8_t &l, uint32_t options_total_size) {
    uint8_t *temp = (uint8_t *)buf;
    uint8_t *result = nullptr;
    uint32_t offset = 0;
    uint8_t len = 0;
    uint8_t result_len = 0;

    while (temp && ((offset + DHCP_SUB_OPT_TLV_HEADER_LEN) <= options_total_size)) {
        len = *(temp + DHCP_SUB_OPT_TLV_LENGTH_OFFSET);
        if ((offset + DHCP_SUB_OPT_TLV_HEADER_LEN + len) > options_total_size) {
            /* Malformed packet */
            SWSS_LOG_ERROR("[DHCPV4_INFO] Failed to decode relay agent sub-option %d"
                       " exceeded total option len %d offset %d sub-option len %d",
                       t, options_total_size, offset, len);
            l = 0;
            return NULL;
        }
        if (t == *temp && result == nullptr) {
            SWSS_LOG_INFO("[DHCPV4_INFO] Decoding relay agent sub-option %d of len %d", t, len);
            result = temp + DHCP_SUB_OPT_TLV_HEADER_LEN;
            result_len = len;
        }
        offset +=  (len + DHCP_SUB_OPT_TLV_HEADER_LEN);
        temp += (len + DHCP_SUB_OPT_TLV_HEADER_LEN);
    }
    if (offset != options_total_size) {
        SWSS_LOG_ERROR("[DHCPV4_INFO] Failed to decode truncated relay agent sub-option header");
        l = 0;
        return NULL;
    }
    l = result_len;
    return result;
}

bool validate_vss_reply(const uint8_t *options_ptr, uint32_t options_size,
                        const relay_config &config, const std::string &src_ip) {
    auto client_vrf_itr = vlan_vrf_map.find(config.vlan);
    if ((client_vrf_itr == vlan_vrf_map.end()) ||
        !is_vss_required(config, client_vrf_itr->second)) {
        return true;
    }

    /* #146 guarantees locally VSS-required requests carry VSS 151+152. */
    if (options_ptr == nullptr) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] Dropping server reply for %s from %s: "
                      "missing relay agent information required for VSS",
                      config.vlan.c_str(), src_ip.c_str());
        return false;
    }

    uint8_t vss_control_len = 0;
    auto vss_control_ptr = decode_tlv(options_ptr, OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL,
                                      vss_control_len, options_size);
    if (vss_control_ptr != nullptr) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] Server reply for %s from %s: "
                      "VSS processing not acknowledged (VSS-Control sub-option 152 retained)",
                      config.vlan.c_str(), src_ip.c_str());
    }

    uint8_t vss_len = 0;
    auto vss_ptr = decode_tlv(options_ptr, OPTION82_SUBOPT_VIRTUAL_SUBNET,
                              vss_len, options_size);
    const auto &client_vrf = client_vrf_itr->second;
    if (vss_ptr == nullptr || vss_len != client_vrf.length() + 1 ||
        vss_ptr[0] != 0 ||
        memcmp(vss_ptr + 1, client_vrf.data(), client_vrf.length()) != 0) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] Dropping server reply for %s from %s: "
                      "missing or mismatched VSS sub-option",
                      config.vlan.c_str(), src_ip.c_str());
        return false;
    }

    return true;
}

/**
 * @code                void to_client(pcpp::DhcpLayer* dhcp_pkt, std::unordered_map<std::string,
                                        relay_config > *vlans, std::string src_ip);
 *
 * @brief               API will send DHCP relay message to client.
 *
 * @param dhcp_pkt      DHCP layer class, which will have information of DHCP packet.
 * @param vlans         Client information including socket to send DHCP packet to client.
 *
 * @return              none
 */
void to_client(pcpp::DhcpLayer *dhcp_pkt, std::unordered_map<std::string, relay_config> *vlans,
               std::string src_ip) {
    /* SAI traps DHCP replies for L3 broadcast or a local router IP. Replies
     * for a preserved forwarded giaddr stay in the hardware forwarding path
     * and do not reach this code path. */
    struct ifaddrs *ifa, *ifa_tmp;
    struct sockaddr_in target_addr = {0};
    uint32_t giaddr = dhcp_pkt->getDhcpHeader()->gatewayIpAddress;
    uint32_t broadcast_addr = DHCP_BROADCAST_IPADDR;
    bool pad = false;
    std::unordered_map<std::string, relay_config>::iterator config_itr = vlans->end();
    const bool is_bootp =
        dhcp_pkt->getDhcpHeader()->magicNumber != DHCP_MAGIC_NUMBER;

    /* Return if giaddr is empty */
    if (giaddr == 0) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Message received with empty giaddr from server %s",
               src_ip.c_str());
        return;
    }

    if (getifaddrs(&ifa) == -1) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] getifaddrs: Unable to get network interfaces, error: %s", strerror(errno));
        return;
    }

    auto agent_option = dhcp_pkt->getOptionData(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS);
    auto options_ptr = agent_option.getValue();
    auto agent_option_size = agent_option.getDataSize();

    /* If option 82 is available fetch Vlan information from circuit ID */
    if (options_ptr != NULL) {
        uint8_t circuit_id_len = 0;
        auto circuit_id_ptr = decode_tlv((const uint8_t *)options_ptr, OPTION82_SUBOPT_CIRCUIT_ID,
                circuit_id_len, agent_option_size);
        if (circuit_id_ptr == NULL) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Missing Circuit id sub-option or malformed sub-option"
                    " in relay agent option from server %s",
                    src_ip.c_str());
            freeifaddrs(ifa);
            return;
        }

        std::string circuit_id((const char *)circuit_id_ptr, circuit_id_len);

        std::string vlan_interface;
        auto vlan_intf_pos = circuit_id.rfind(':');
        if (vlan_intf_pos != std::string::npos) {
            vlan_interface = circuit_id.substr(vlan_intf_pos + 1);
        }

        if (vlan_interface.length() > 0) {
            config_itr = vlans->find(vlan_interface);
            if (config_itr == vlans->end()) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] Vlan config not found for the circuit"
                        "id encoded interface  %s",
                        vlan_interface.c_str());
            }
        }
    }

    /* If we couldnt able to find vlan config using circuit ID
       Walk through all the interfaces and match for giaddrs. */
    if (config_itr == vlans->end()) {
        std::string intf_name;
        ifa_tmp = ifa;
        while (ifa_tmp) {
            if (ifa_tmp->ifa_addr && ifa_tmp->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in *in = (struct sockaddr_in *)ifa_tmp->ifa_addr;
                if (in->sin_addr.s_addr == giaddr) {
                    intf_name = ifa_tmp->ifa_name;
                    break;
                }
            }
            ifa_tmp = ifa_tmp->ifa_next;
        }
        freeifaddrs(ifa);

        if (intf_name.length() == 0) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to find interface attached to address %u", giaddr);
            return;
        }

        // TODO: Add check if interface is prefix with vlan or else try to get vlan attached to ethernet
        //  find vlan attach using vlan map. Relay config is mapped to vlan.

        /* Expecting interface is SVI interface of vlan */
        config_itr = vlans->find(intf_name);
        if (config_itr == vlans->end()) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Config not found for vlan %s", intf_name.c_str());
            dhcp_cntr_table.increment_counter(intf_name, "RX", DHCPv4_MESSAGE_TYPE_DROP);
            return;
        }
    } else {
        freeifaddrs(ifa);
    }
    auto config = config_itr->second;

    dhcp_cntr_table.increment_counter(config.vlan, "RX", (int)dhcp_pkt->getMessageType());
    /* TODO: Also check it is matching remote ID*/

    if (!is_bootp &&
        !validate_vss_reply((const uint8_t *)options_ptr, agent_option_size,
                            config, src_ip)) {
        dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
        return;
    }

    memcpy(&target_addr.sin_addr, &broadcast_addr, sizeof(struct in_addr));
    target_addr.sin_family = AF_INET;
    target_addr.sin_port = htons(CLIENT_PORT);

    in_addr ip_zero = {0};
    /* TODO: Send unicast message to client if BOOTP flag from client is set to unicast */

    if (config.client_sock <= 0) {
        SWSS_LOG_WARN("[DHCPV4_RELAY] Dropping server reply for %s: VLAN socket not ready (no IPv4 address)",
               config.vlan.c_str());
        dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
        return;
    }

    /* Perform padding only when DHCP relay (Option 82) information has been stripped from the packet */
    if(dhcp_pkt->removeOption(pcpp::DHCPOPT_DHCP_AGENT_OPTIONS)) {
        SWSS_LOG_NOTICE("Packet is stripped");
        pad = true;
    }

    if (send_udp(config.client_sock, (uint8_t *)dhcp_pkt->getDhcpHeader(), target_addr, dhcp_pkt->getHeaderLen(), ip_zero, false, pad)) {
        SWSS_LOG_INFO("[DHCPV4_RELAY] dhcp relay message is broadcast to client %s from server %s",
               config.vlan.c_str(), src_ip.c_str());
        dhcp_cntr_table.increment_counter(config.vlan, "TX", (int)dhcp_pkt->getMessageType());
    } else {
        SWSS_LOG_WARN("[DHCPV4_RELAY] Failed to send server reply to client on %s", config.vlan.c_str());
        dhcp_cntr_table.increment_counter(config.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
    }
}

/**
 * @code                update_interface_vlan_mapping(std::string interface, std::string vlan, bool is_add);
 *
 * @brief               update interface to VLAN mapping and initialize counters on add
 *
 * @param interface     interface name string
 * @param vlan          vlan name string
 * @param is_add        add or delete entry
 *
 * @return              none
 */
void update_interface_vlan_mapping(std::string interface, std::string vlan, bool is_add) {
    if (is_add) {
        vlan_map[interface] = vlan;
        dhcp_cntr_table.initialize_interface(vlan);
        SWSS_LOG_INFO("[DHCPV4_RELAY] Add <%s, %s> into interface vlan map", interface.c_str(), vlan.c_str());
    } else {
        auto current = vlan_map.find(interface);
        if (current != vlan_map.end() && current->second == vlan) {
            vlan_map.erase(current);
            SWSS_LOG_INFO("[DHCPV4_RELAY] Remove <%s, %s> from interface vlan map",
                          interface.c_str(), vlan.c_str());
        }
    }
}

/**
 * @code                update_interface_portchannel_mapping(std::string interface, std::string portchannel, bool is_add);
 *
 * @brief               update physical interface to PortChannel mapping
 *
 * @param interface     physical interface name
 * @param portchannel   PortChannel name
 * @param is_add        add or delete entry
 *
 * @return              none
 */
static void update_interface_portchannel_mapping(std::string interface, std::string portchannel, bool is_add) {
    if (is_add) {
        portchannel_map[interface] = portchannel;
        SWSS_LOG_INFO("[DHCPV4_RELAY] Add <%s, %s> into interface PortChannel map",
                      interface.c_str(), portchannel.c_str());
        return;
    }

    auto current = portchannel_map.find(interface);
    if (current != portchannel_map.end() && current->second == portchannel) {
        portchannel_map.erase(current);
        SWSS_LOG_INFO("[DHCPV4_RELAY] Remove <%s, %s> from interface PortChannel map",
                      interface.c_str(), portchannel.c_str());
    }
}

/**
 * @code                update_portchannel_members(std::string portchannel, bool is_add);
 *
 * @brief               update physical member mappings for a VLAN-backed PortChannel
 *
 * @param portchannel   PortChannel name
 * @param is_add        add or delete member mappings
 *
 * @return              none
 */
static void update_portchannel_members(std::string portchannel, bool is_add) {
    if (portchannel.rfind(PORTCHANNEL_PREFIX, 0) != 0) {
        return;
    }

    if (!is_add) {
        for (auto member = portchannel_map.begin(); member != portchannel_map.end(); ) {
            if (member->second == portchannel) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] Remove <%s, %s> from interface PortChannel map",
                              member->first.c_str(), portchannel.c_str());
                member = portchannel_map.erase(member);
            } else {
                ++member;
            }
        }
        return;
    }

#ifdef UNIT_TEST
    std::vector<std::string> keys;
    swss::Table portchannel_member_table(config_db.get(), "PORTCHANNEL_MEMBER");
    portchannel_member_table.getKeys(keys);
    auto member_prefix = portchannel + "|";
#else
    auto match_pattern = std::string("PORTCHANNEL_MEMBER|") + portchannel + std::string("|*");
    auto keys = config_db->keys(match_pattern);
#endif
    for (auto &key : keys) {
#ifdef UNIT_TEST
        if (key.rfind(member_prefix, 0) != 0) {
            continue;
        }
#endif
        auto found = key.find_last_of('|');
        if (found == std::string::npos || found + 1 >= key.size()) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid PORTCHANNEL_MEMBER key %s", key.c_str());
            continue;
        }
        update_interface_portchannel_mapping(key.substr(found + 1), portchannel, true);
    }
}

/**
 * @brief Updates the VLAN mapping for a given VLAN.
 *
 * This function retrieves all VLAN members for the specified VLAN from the configuration database
 * and updates the global VLAN map with the interface and VLAN information.
 *
 * @param vlan The VLAN identifier as a string.
 * @param is_add Determines if its ADD or DELETE operation.
 */
void update_vlan_mapping(std::string vlan, bool is_add) {
    if (!is_add) {
        std::vector<std::string> interfaces;
        for (const auto &mapping : vlan_map) {
            if (mapping.second == vlan) {
                interfaces.push_back(mapping.first);
            }
        }
        for (const auto &interface : interfaces) {
            update_interface_vlan_mapping(interface, vlan, false);
            update_portchannel_members(interface, false);
        }
        dhcp_cntr_table.remove_interface(vlan);
        vlan_vrf_map.erase(vlan);
        return;
    }

#ifdef UNIT_TEST
    std::vector<std::string> keys;
    swss::Table vlan_member_table(config_db.get(), "VLAN_MEMBER");
    vlan_member_table.getKeys(keys);
    auto vlan_prefix = vlan + "|";
#else
    auto match_pattern = std::string("VLAN_MEMBER|") + vlan + std::string("|*");
    auto keys = config_db->keys(match_pattern);
#endif
    for (auto &itr : keys) {
#ifdef UNIT_TEST
        if (itr.rfind(vlan_prefix, 0) != 0) {
            continue;
        }
#endif
        auto found = itr.find_last_of('|');
        auto interface = itr.substr(found + 1);
        update_interface_vlan_mapping(interface, vlan, true);
        update_portchannel_members(interface, true);
    }

    vlan_vrf_map[vlan] = get_vlan_vrf_from_config_db(config_db.get(), vlan);
}

std::string get_vlan_vrf_from_config_db(swss::DBConnector *db, const std::string &vlan) {
    swss::Table vlan_intf_tbl(db, CFG_VLAN_INTF_TABLE_NAME);
    std::string vrf;
    vlan_intf_tbl.hget(vlan, CONFIG_DB_VLAN_INTF_VRF_NAME_FIELD, vrf);
    if (vrf.empty()) {
        vlan_intf_tbl.hget(vlan, CONFIG_DB_VLAN_INTF_VNET_NAME_FIELD, vrf);
    }
    return vrf.empty() ? "default" : vrf;
}

std::string get_vlan_from_interface(const std::string &interface) {
    auto vlan = vlan_map.find(interface);
    if (vlan != vlan_map.end()) {
        return vlan->second;
    }

    auto parent = portchannel_map.find(interface);
    return parent == portchannel_map.end()
        ? "" : get_vlan_from_interface(parent->second);
}

uint16_t ipv4_checksum_cal(const uint8_t* ipv4_header, size_t header_len) {
    /* IPv4 header: 20 bytes minimum, 60 bytes maximum (with options) */
    uint8_t header[60] = {0};
    if (header_len > sizeof(header)) {
        return 0;
    }

    memcpy(header, ipv4_header, header_len);
    pcpp::iphdr *header_ptr = (pcpp::iphdr *)header;

    header_ptr->headerChecksum = 0;
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < header_len; i += 2) {
        sum += (header[i] << 8) | header[i + 1];
    }
    if (header_len & 1) {
        sum += header[header_len - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ((uint16_t)~sum);
}

/* A relayed request (nonzero giaddr) claiming one of this relay's own addresses
   cannot come from a real downstream relay: drop it, as ISC dhcrelay does
   (RFC 3046 Section 2.1.1). Like ISC, only the relay's own interfaces count:
   every served VLAN address and source-interface address. */
static bool is_relay_address(uint32_t address,
                             const std::unordered_map<std::string, relay_config> &vlans) {
    for (const auto &entry : vlans) {
        const relay_config &config = entry.second;
        if (config.link_address.sin_addr.s_addr == address ||
            config.src_intf_sel_addr.sin_addr.s_addr == address) {
            return true;
        }
    }
    return false;
}

void process_client_packet(pcpp::DhcpLayer *dhcp_pkt, const std::string &intf,
                           const std::string &vlan, int vlan_id,
                           std::unordered_map<std::string, relay_config> *vlans) {
    if (vlan.empty() || intf_is_standby(intf)) {
        return;
    }

    auto config_itr = vlans->find(vlan);
    if (config_itr == vlans->end()) {
        SWSS_LOG_INFO("[DHCPV4_RELAY] Relay config not found for %s (interface %s, vlan_id %d)",
                      vlan.c_str(), intf.c_str(), vlan_id);
        dhcp_cntr_table.increment_counter(vlan, "RX", DHCPv4_MESSAGE_TYPE_DROP);
        return;
    }

    config_itr->second.phy_interface = intf;
    dhcp_cntr_table.increment_counter(config_itr->second.vlan, "RX",
                                      static_cast<int>(dhcp_pkt->getMessageType()));

    const uint32_t giaddr = dhcp_pkt->getDhcpHeader()->gatewayIpAddress;
    if (giaddr != 0 && is_relay_address(giaddr, *vlans)) {
        char giaddr_str[INET_ADDRSTRLEN] = {};
        const struct in_addr giaddr_addr = {giaddr};
        inet_ntop(AF_INET, &giaddr_addr, giaddr_str, sizeof(giaddr_str));
        SWSS_LOG_NOTICE("[DHCPV4_RELAY] Dropping relayed packet with this relay's own giaddr %s on %s",
                        giaddr_str, config_itr->second.vlan.c_str());
        dhcp_cntr_table.increment_counter(config_itr->second.vlan, "TX", DHCPv4_MESSAGE_TYPE_DROP);
        return;
    }

    from_client(dhcp_pkt, config_itr->second);
}

/**
 * @code                pkt_in_callback(evutil_socket_t fd, short event, void *arg);
 *
 * @brief               callback for libevent that is called everytime data is received at the filter socket
 *                      this is expected to receive both server and client sent DHCP packets
 *
 * @param fd            filter socket
 * @param event         libevent triggered event
 * @param arg           callback argument provided by user
 *
 * @return              none
 */
void pkt_in_callback(evutil_socket_t fd, short event, void *arg) {
    auto vlans = reinterpret_cast<std::unordered_map<std::string, struct relay_config> *>(arg);
    timeval time;
    struct cmsghdr *cmsg = NULL;
    struct tpacket_auxdata *aux = NULL;
    struct sockaddr_ll *sll;
    struct sockaddr_ll addr = {0};
    struct msghdr msg = {0};
    struct iovec iov = {0};
    int pkts_num = 0;
    int vlan_id = 0;
    char interface_name[IF_NAMESIZE];
    char control[1024] = {0};

    iov.iov_base = client_recv_buffer;
    iov.iov_len = BUFFER_SIZE;
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    while (pkts_num++ < BATCH_SIZE) {
        auto buffer_sz = recvmsg(fd, &msg, 0);
        if (buffer_sz <= 0) {
            if (errno != EAGAIN) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] recv: Failed to receive data at filter socket: %s", strerror(errno));
            }
            return;
        }

        /* Find ingress VLAN */
        sll = (struct sockaddr_ll *)msg.msg_name;
        cmsg = (struct cmsghdr *)msg.msg_control;
        vlan_id = 0;
        if (cmsg != NULL) {
            if ((cmsg->cmsg_level == (int)SOL_PACKET) && (cmsg->cmsg_type == (int)PACKET_AUXDATA)) {
                aux = (struct tpacket_auxdata *)(cmsg->__cmsg_data);
                if (aux != NULL) {
                    vlan_id = (aux->tp_vlan_tci & VLAN_MASK);
                }
            }
        }

        if (if_indextoname(sll->sll_ifindex, interface_name) == NULL) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid input interface index %d", sll->sll_ifindex);
            continue;
        }
        std::string intf(interface_name);
        auto itr = std::find(interface_list.begin(), interface_list.end(), intf);
        /* To avoid duplicate packets, we are only processing packets from
           interfaces in PORT_TABLE, VXLAN tunnel netdevs (EVPN from VXLAN_TUNNEL_MAP,
           VNET "Vxlan<vni>"), and docker0. */
        if ((itr == interface_list.end()) && !is_vxlan_interface(intf) &&
            (intf.rfind("Vxlan", 0) != 0) &&
            (intf.rfind("docker0", 0) != 0)) {
            continue;
        }

        std::string vlan_str;
        bool snap_is_SmartSwitch;
        std::string snap_midplane_bridge;
        {
            std::lock_guard<std::mutex> lk(m_config_mutex);
            snap_is_SmartSwitch = m_config.is_SmartSwitch;
            snap_midplane_bridge = m_config.midplane_bridge;
        }
        if (vlan_id == 0) {
            /* vlan_id can be 0 when we receive packet from the server */
            vlan_str = get_vlan_from_interface(intf);
            if (vlan_str.empty()) {
                if (intf.find(CLIENT_IF_PREFIX) != std::string::npos) {
                    SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid input interface %s", interface_name);
                } else if (snap_is_SmartSwitch && (intf.rfind("dpu", 0) == 0) && !snap_midplane_bridge.empty()) {
                    // if its SmartSwitch, we need to check for bridge_midplane interface
                    vlan_str = snap_midplane_bridge;
                }
            }
        } else {
            vlan_str = "Vlan" + std::to_string(vlan_id);
        }

        gettimeofday(&time, nullptr);

        // Construct raw socket.
        pcpp::RawPacket raw_packet(static_cast<const uint8_t *>(client_recv_buffer), buffer_sz, time, false);

        pcpp::Packet raw_pkt(&raw_packet);

        /* Extract packets in each layers */
        pcpp::EthLayer *eth_layer = raw_pkt.getLayerOfType<pcpp::EthLayer>();
        if (eth_layer == nullptr) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid Ethernet packet from interface  %s", intf.c_str());
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        pcpp::IPv4Layer *ip_layer = raw_pkt.getLayerOfType<pcpp::IPv4Layer>();
        if (ip_layer == nullptr) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid IP packet from interface  %s", intf.c_str());
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        /* Validate IP checksum is correct */
        pcpp::iphdr* ip_hdr = ip_layer->getIPv4Header();
        auto ipv4_checksum = ipv4_checksum_cal((const uint8_t*)ip_hdr, ip_layer->getHeaderLen());
        if (ip_hdr->headerChecksum != htons(ipv4_checksum)) {
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            SWSS_LOG_WARN("[DHCPV4_RELAY] Checksum failed for IP packet from interface %s", intf.c_str());
            continue;
        }

        auto src_ip = ip_layer->getSrcIPv4Address().toString();

        pcpp::UdpLayer *udp_layer = raw_pkt.getLayerOfType<pcpp::UdpLayer>();
        if (udp_layer == nullptr) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid UDP packet from interface  %s", intf.c_str());
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        /* Validate UDP checksum is correct */
        auto udp_checksum = udp_layer->calculateChecksum(false);
        if (htobe16(udp_checksum) != udp_layer->getUdpHeader()->headerChecksum) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] UDP checksum validation is failing "
                        " packet is from interface %s", intf.c_str());
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        pcpp::DhcpLayer *dhcp_pkt = raw_pkt.getLayerOfType<pcpp::DhcpLayer>();
        if (dhcp_pkt == nullptr) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid DHCP packet from interface  %s", intf.c_str());
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        /* Reject a truncated DHCP layer before any getDhcpHeader()/getMessageType()
         * access below dereferences fields past the received bytes. */
        if (dhcp_pkt->getHeaderLen() < sizeof(pcpp::dhcp_header)) {
            SWSS_LOG_WARN("[DHCPV4_RELAY] Dropping short DHCP packet from interface %s: len %zu < %zu",
                          intf.c_str(), dhcp_pkt->getHeaderLen(), sizeof(pcpp::dhcp_header));
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_MALFORMED);
            }
            continue;
        }

        if (dhcp_pkt->getDhcpHeader()->opCode == BOOTPREQUEST) {
            process_client_packet(dhcp_pkt, intf, vlan_str, vlan_id, vlans);
        } else if (dhcp_pkt->getDhcpHeader()->opCode == BOOTPREPLY) {
            to_client(dhcp_pkt, vlans, src_ip);
        } else {
            if (!vlan_str.empty()) {
                dhcp_cntr_table.increment_counter(vlan_str, "RX", DHCPv4_MESSAGE_TYPE_UNKNOWN);
            }
            continue;
        }
    }
}

/**
 * @code signal_init();
 *
 * @brief initialize DHCPv6 Relay libevent signals
 */
int signal_init() {
    int rv = -1;
    do {
        ev_sigint = evsignal_new(base, SIGINT, signal_callback, base);
        if (ev_sigint == NULL) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Could not create SIGINT libevent signal");
            break;
        }

        ev_sigterm = evsignal_new(base, SIGTERM, signal_callback, base);
        if (ev_sigterm == NULL) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Could not create SIGTERM libevent signal");
            break;
        }
        rv = 0;
    } while (0);
    return rv;
}

/**
 * @code signal_start();
 *
 * @brief start DHCPv6 Relay libevent base and add signals
 */
int signal_start() {
    int rv = -1;
    do {
        if (evsignal_add(ev_sigint, NULL) != 0) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Could not add SIGINT libevent signal");
            break;
        }

        if (evsignal_add(ev_sigterm, NULL) != 0) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Could not add SIGTERM libevent signal");
            break;
        }

        if (event_base_dispatch(base) != 0) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Could not start libevent dispatching loop");
        }

        rv = 0;
    } while (0);

    return rv;
}

/**
 * @code signal_callback(fd, event, arg);
 *
 * @brief signal handler for dhcp4relay. Initiate shutdown when signal is caught
 *
 * @param fd        libevent socket
 * @param event     event triggered
 * @param arg       pointer to libevent base
 *
 * @return none
 */
void signal_callback(evutil_socket_t fd, short event, void *arg) {
    SWSS_LOG_NOTICE("[DHCPV4_RELAY] Received signal: '%s'", strsignal(fd));
    if ((fd == SIGTERM) || (fd == SIGINT)) {
        dhcp4relay_stop();
    }
}

/**
 * @code dhcp4relay_stop();
 *
 * @brief stop DHCPv6 Relay libevent loop upon signal
 */
void dhcp4relay_stop() {
    event_base_loopexit(base, NULL);
}

int handle_server_sock(relay_config &vlan_config, std::string new_vrf)
{
    /* Decrement the ref count for old vrf value in the vrf_sock_map and after decrement
     * if the value is zero then close the client socket and delete the entry in the map. */
    if (vrf_sock_map.find(vlan_config.vrf) != vrf_sock_map.end()) {
        vrf_sock_map[vlan_config.vrf].ref_count--;
        if (vrf_sock_map[vlan_config.vrf].ref_count == 0) {
            close(vlan_config.vrf_sock);
            vrf_sock_map.erase((vlan_config.vrf));
        }
    }

    /*Updating the new vrf value to vlans structure. */
    vlan_config.vrf = new_vrf;
    /* For the new server vrf update case, if the entry exists in the vrf_sock_map then
     * increment the ref count only else create a socket and update the ref count. */
    if (vrf_sock_map.find(new_vrf) != vrf_sock_map.end()) {
        vlan_config.vrf_sock = vrf_sock_map[new_vrf.c_str()].sock;
        vrf_sock_map[new_vrf].ref_count++;
    } else {
        if (prepare_vrf_sockets(vlan_config) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to create vrf listen socket");
            return -1;
        }
    }
    return 0;
}

/**
 * @code                void delete_all_relay_configs(std::unordered_map<std::string, relay_config> *vlans);
 *
 * @brief               Delete all the existing vlan entries in case of dhcp_server is enabled/disbaled.
 *
 * @param vlans         Client information including socket to send DHCP packet to client.
 *
 * @return              none
 */
void delete_all_relay_configs(std::unordered_map<std::string, relay_config> *vlans) {
   for (auto vlan = vlans->begin(); vlan != vlans->end(); ) {
      if (vlan->second.client_sock > 0) {
          close(vlan->second.client_sock);
      }
      if (vlan->second.vrf_sock > 0) {
          vrf_sock_map[vlan->second.vrf].ref_count--;
          if (vrf_sock_map[vlan->second.vrf].ref_count == 0) {
              close(vlan->second.vrf_sock);
              vrf_sock_map.erase(vlan->second.vrf);
          }
       }
       update_vlan_mapping(vlan->first, false);
       vlan = vlans->erase(vlan);
   }
}

/*
 * Apply one CONFIG_DB-derived event to the vlans map. Used both from
 * config_event_callback during normal operation and from loop_relay's
 * predrain that consumes the initial DHCPV4_RELAY snapshot before
 * pkt_in_callback is armed.
 */
static void apply_config_event(const event_config &received_event,
                               std::unordered_map<std::string, relay_config> *vlans) {
	    //Do not update the relay configs if dhcp_server is enabled
        if (((received_event.type == DHCPv4_RELAY_CONFIG_UPDATE) && !feature_dhcp_server_enabled) ||
	   (received_event.type == DHCPv4_SERVER_RELAY_CONFIG_UPDATE))	{
            relay_config *relay_msg = static_cast<relay_config *>(received_event.msg);
            if (relay_msg) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] Processing config update: VLAN %s", relay_msg->vlan.c_str());

                if (relay_msg->is_add) {
                    if (vlans->find(relay_msg->vlan) == vlans->end()) {
                        /*If entry not exist then creating the entry with empty structure.*/
                        (*vlans)[relay_msg->vlan] = relay_config{};
                        (*vlans)[relay_msg->vlan].vlan = relay_msg->vlan;
                        update_vlan_mapping(relay_msg->vlan, true);
                        /* Do not early-return on socket failure: continue setting up
                           servers, VRF, and source interface so the config is complete
                           when VLAN_INTERFACE_UPDATE creates the socket.
                           relay_msg is freed at the end of this block */
                        if (prepare_vlan_sockets((*vlans)[relay_msg->vlan]) == -1) {
                            SWSS_LOG_NOTICE("[DHCPV4_RELAY] VLAN socket not ready for %s, will create when IPv4 is assigned",
                                   relay_msg->vlan.c_str());
                        }
                        /* Intially filling the vlan interface IP address. */
                        if (relay_msg->source_interface.empty()) {
                            prepare_relay_interface_config((*vlans)[relay_msg->vlan]);
                        }
                    }
                    /* Keep struct .vlan in sync with DB (repairs ghosts from INTERFACE_UPDATE ordering). */
                    (*vlans)[relay_msg->vlan].vlan = relay_msg->vlan;

                    if ((*vlans)[relay_msg->vlan].servers != relay_msg->servers) {
                        (*vlans)[relay_msg->vlan].servers = relay_msg->servers;
                        prepare_relay_server_config((*vlans)[relay_msg->vlan]);
                    }

                    /* Compare the existing vrf value and the new DB updated vrf value for vrf modification case. */
                    if ((*vlans)[relay_msg->vlan].vrf != relay_msg->vrf) {
                        if (handle_server_sock((*vlans)[relay_msg->vlan], relay_msg->vrf) < 0) {
                            delete relay_msg;
                            return;
                        }
                    }
                    if ((*vlans)[relay_msg->vlan].source_interface != relay_msg->source_interface) {
                        (*vlans)[relay_msg->vlan].source_interface = relay_msg->source_interface;
                        prepare_relay_interface_config((*vlans)[relay_msg->vlan]);
                    }

                    (*vlans)[relay_msg->vlan].link_selection_opt = relay_msg->link_selection_opt;
                    (*vlans)[relay_msg->vlan].server_id_override_opt = relay_msg->server_id_override_opt;
                    (*vlans)[relay_msg->vlan].vrf_selection_opt = relay_msg->vrf_selection_opt;
                    (*vlans)[relay_msg->vlan].agent_relay_mode = relay_msg->agent_relay_mode;
                    (*vlans)[relay_msg->vlan].max_hop_count = relay_msg->max_hop_count;
                } else {
                    if (vlans->find(relay_msg->vlan) != vlans->end()) {
                        /* In case of vlan deletion, close all the sockets.*/
                        if ((*vlans)[relay_msg->vlan].client_sock > 0) {
                            close((*vlans)[relay_msg->vlan].client_sock);
                        }
                        if ((*vlans)[relay_msg->vlan].vrf_sock > 0) {
                            vrf_sock_map[(*vlans)[relay_msg->vlan].vrf].ref_count--;
                            if (vrf_sock_map[(*vlans)[relay_msg->vlan].vrf].ref_count == 0) {
                                close((*vlans)[relay_msg->vlan].vrf_sock);
                                vrf_sock_map.erase((*vlans)[relay_msg->vlan].vrf);
                            }
                        }
                        vlans->erase(relay_msg->vlan);
                        SWSS_LOG_INFO("[DHCPV4_RELAY] Deleted VLAN %s from configuration", relay_msg->vlan.c_str());
                        update_vlan_mapping(relay_msg->vlan, false);
                    } else {
                        SWSS_LOG_WARN("[DHCPV4_RELAY] Attempted to delete non-existent VLAN %s", relay_msg->vlan.c_str());
                    }
                }
                delete relay_msg;
            }
        } else if (received_event.type == DHCPv4_RELAY_INTERFACE_UPDATE) {
            relay_config *relay_msg = static_cast<relay_config *>(received_event.msg);
            if (relay_msg) {
                if (vlans->find(relay_msg->vlan) == vlans->end()) {
                    SWSS_LOG_WARN("[DHCPV4_RELAY] Ignoring INTERFACE_UPDATE for unknown VLAN %s",
                                  relay_msg->vlan.c_str());
                    delete relay_msg;
                    return;
                }
                SWSS_LOG_INFO("[DHCPV4_RELAY] Updating source interface for VLAN %s", relay_msg->vlan.c_str());
                if (relay_msg->is_add) {
                    vlans->at(relay_msg->vlan).src_intf_sel_addr = relay_msg->src_intf_sel_addr;
                } else {
                    memset(&vlans->at(relay_msg->vlan).src_intf_sel_addr, 0, sizeof(sockaddr_in));
                }
                delete relay_msg;
            }
        } else if (received_event.type == DHCPv4_RELAY_VLAN_MEMBER_UPDATE) {
               vlan_member_config *msg = static_cast<vlan_member_config *>(received_event.msg);
               if (msg) {
                   SWSS_LOG_INFO("[DHCPV4_RELAY] Updating vlan member for VLAN %s", msg->vlan.c_str());
                   if (vlans->find(msg->vlan) == vlans->end()) {
                       delete msg;
                       return;
                   }

                   auto current = vlan_map.find(msg->interface);
                   bool current_mapping = current != vlan_map.end() && current->second == msg->vlan;
                   if (!msg->is_add && !current_mapping) {
                       delete msg;
                       return;
                   }

                   if ((*vlans)[msg->vlan].client_sock > 0) {
                       close((*vlans)[msg->vlan].client_sock);
                       (*vlans)[msg->vlan].client_sock = 0;
                   }

                   update_interface_vlan_mapping(msg->interface, msg->vlan, msg->is_add);
                   if (msg->is_add || current_mapping) {
                       update_portchannel_members(msg->interface, msg->is_add);
                   }
                   /* Do not early-return on socket failure: msg is freed
                      immediately below; no code follows between here and delete. */
                   if (prepare_vlan_sockets((*vlans)[msg->vlan]) == -1) {
                       SWSS_LOG_NOTICE("[DHCPV4_RELAY] VLAN socket not ready for %s, will create when IPv4 is assigned",
                              msg->vlan.c_str());
                   }
                   prepare_relay_interface_config((*vlans)[msg->vlan]);
                   delete msg;
               }
        } else if (received_event.type == DHCPv4_RELAY_PORTCHANNEL_MEMBER_UPDATE) {
               portchannel_member_config *msg = static_cast<portchannel_member_config *>(received_event.msg);
               if (msg) {
                   if (!msg->is_add || vlan_map.find(msg->portchannel) != vlan_map.end()) {
                       update_interface_portchannel_mapping(msg->interface, msg->portchannel, msg->is_add);
                   }
                   delete msg;
               }
	} else if (received_event.type == DHCPv4_RELAY_VLAN_INTERFACE_UPDATE) {
               vlan_interface_config *msg = static_cast<vlan_interface_config *>(received_event.msg);
               if (msg) {
                   SWSS_LOG_INFO("[DHCPV4_RELAY] Updating vlan interface event for VLAN %s", msg->vlan.c_str());
                   if (vlans->find(msg->vlan) == vlans->end()) {
                       delete msg;
                       return;
                   }

                   if (!msg->vrf.empty()) {
                       vlan_vrf_map[msg->vlan] = msg->vrf;
                   } else {
                      if ((*vlans)[msg->vlan].client_sock > 0) {
                          close((*vlans)[msg->vlan].client_sock);
                          (*vlans)[msg->vlan].client_sock = 0;
                      }
                      if (prepare_vlan_sockets((*vlans)[msg->vlan]) == -1) {
                          SWSS_LOG_NOTICE("[DHCPV4_RELAY] VLAN socket not ready for %s, will retry on next event",
                                          msg->vlan.c_str());
                      }
                      prepare_relay_interface_config((*vlans)[msg->vlan]);
                   }

                   std::string value;
                   std::shared_ptr<swss::Table> dhcp_relay_tbl = std::make_shared<swss::Table>(config_db.get(),
                                                                    "DHCPV4_RELAY");
                   dhcp_relay_tbl->hget((msg->vlan), SERVER_VRF_FIELD, value);
                   if ((msg->vrf.empty()) || (value.length() != 0)) {
                       delete msg;
                       return;
                   }

                   if ((*vlans)[msg->vlan].vrf != msg->vrf) {
                        if (handle_server_sock((*vlans)[msg->vlan], msg->vrf) < 0) {
                            delete msg;
                            return;
                        }
                   }
                   delete msg;
               }
        } else if ((received_event.type == DHCPv4_SERVER_FEATURE_UPDATE) ||
                   (received_event.type == DHCPv4_SERVER_IP_DELETE)) {
                   SWSS_LOG_INFO("[DHCPV4_RELAY]  dhcp_server feature table update or server ip delete event received");
                   delete_all_relay_configs(vlans);
        } else if (received_event.type == DHCPv4_SERVER_IP_UPDATE) {
                SWSS_LOG_INFO("[DHCPV4_RELAY]  dhcp_server IP update in state DB event received");
                std::string server_ip;
                {
                    std::lock_guard<std::mutex> lk(m_config_mutex);
                    server_ip = global_dhcp_server_ip;
                }
                for (auto it = vlans->begin(); it != vlans->end(); ++it) {
                     relay_config &config = it->second;
                     config.servers.clear();
                     config.servers_sock.clear();
                     config.servers.push_back(server_ip);
                     prepare_relay_server_config(config);
                }
        } else if (received_event.type == DHCPv4_RELAY_MUX_STATE_UPDATE) {
            mux_state_config *mux_msg = static_cast<mux_state_config *>(received_event.msg);
            if (mux_msg) {
                update_mux_port_state(*mux_msg);
                delete mux_msg;
            }
        } else if (received_event.type == DHCPv4_RELAY_DUAL_TOR_UPDATE) {
            relay_config *relay_msg = static_cast<relay_config *>(received_event.msg);
            if (relay_msg) {
                if (relay_msg->is_add) {
                    set_dual_tor_enabled(true);
                    refresh_mux_port_state();
                    SWSS_LOG_INFO("[DHCPV4_RELAY][DualTor] Adding link-selection and source-interface as Loopback0 for existing vlans");
                } else {
                    SWSS_LOG_INFO("[DHCPV4_RELAY][DualTor] Deleting/Restoring link-selection and source-interface configs for existing vlans");
                    set_dual_tor_enabled(false);
                    mux_port_state.clear();
                }

                for (auto& vlan : *vlans) {
                    if (relay_msg->is_add) {
                            prepare_relay_interface_config(vlan.second);
                    } else {
                        std::shared_ptr<swss::Table> v4_relay_intf_tbl = std::make_shared<swss::Table>(config_db.get(), "DHCPV4_RELAY");
                        std::string value;

                        // Check for the presence of specific keys
                        v4_relay_intf_tbl->hget(vlan.second.vlan, LINK_SELECTION_FIELD, value);
                        // Check if "link_selection" is present
                        if (value.length() > 0) {
                            // Fetch the value of "link_selection" from the database
                            vlan.second.link_selection_opt = value;
                        } else {
                            // link_selection key not found in DB, clear the value
                            vlan.second.link_selection_opt.clear();
                        }

                        v4_relay_intf_tbl->hget(vlan.second.vlan, SOURCE_INTERFACE_FIELD, value);
                        // Check if "source_interface" is present
                        if (value.length() > 0) {
                            // Fetch the value of "source_interface" from the database
                            vlan.second.source_interface = value;
                        } else {
                            // source_interface key not found in DB, clear the value
                            vlan.second.source_interface.clear();
                        }
                        prepare_relay_interface_config(vlan.second);
                    }
                }
                delete relay_msg;
            }
	} else if (received_event.type == DHCPv4_RELAY_PORT_UPDATE) {
               port_config *port_msg = static_cast<port_config *>(received_event.msg);
               if (port_msg) {
                   SWSS_LOG_INFO("[DHCPV4_RELAY] Updating interface %s event", port_msg->phy_interface.c_str());
                    if (port_msg->is_add) {
                       if (std::find(interface_list.begin(), interface_list.end(), port_msg->phy_interface) == interface_list.end()) {
                           interface_list.push_back(port_msg->phy_interface);
                       }
                       phy_interface_alias_map[port_msg->phy_interface] = port_msg->alias;
                   } else {
                       auto it = std::find(interface_list.begin(), interface_list.end(), port_msg->phy_interface);
                       if (it != interface_list.end()) {
                           interface_list.erase(it);
                       }
                       phy_interface_alias_map.erase(port_msg->phy_interface);
                   }
                   delete port_msg;
               }
        } else if (received_event.type == DHCPv4_RELAY_VXLAN_TUNNEL_UPDATE) {
               vxlan_tunnel_config *msg = static_cast<vxlan_tunnel_config *>(received_event.msg);
               if (msg) {
                   if (msg->is_add) {
                       vxlan_netdev_set.insert(msg->netdev_name);
                       SWSS_LOG_INFO("[DHCPV4_RELAY] Added VXLAN netdev %s to cache", msg->netdev_name.c_str());
                   } else {
                       vxlan_netdev_set.erase(msg->netdev_name);
                       SWSS_LOG_INFO("[DHCPV4_RELAY] Removed VXLAN netdev %s from cache", msg->netdev_name.c_str());
                   }
                   delete msg;
               }
        }
    }

void config_event_callback(evutil_socket_t fd, short event, void *arg) {
    std::unordered_map<std::string, relay_config> *vlans = static_cast<std::unordered_map<std::string, relay_config> *>(arg);
    event_config received_event;
    ssize_t bytes_read = read(fd, &received_event, sizeof(received_event));

    if (bytes_read == sizeof(received_event)) {
        /* Barriers are consumed synchronously by predrain/handshake call sites
         * before libevent runs them; if one ever reaches us here, drop it. */
        if (received_event.type == DHCPv4_RELAY_SYNC_BARRIER) {
            return;
        }
        apply_config_event(received_event, vlans);
    } else {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to read config update: expected %lu bytes, got %zd bytes", sizeof(received_event), bytes_read);
    }
}

/**
 * @code                loop_relay(std::unordered_map<relay_config> &vlans);
 *
 * @brief               main loop: configure sockets, create libevent base, start server listener thread
 *
 * @param vlans         list of vlans retrieved from config_db
 */

/**
 * @brief Main loop for the DHCP relay functionality.
 *
 * This function sets up the necessary event base and socket listeners for
 * handling DHCP relay operations. It initializes connections to the state
 * and configuration databases, sets up event listeners for client and server
 * sockets, and prepares VLAN-specific configurations.
 *
 * @param vlans A reference to an unordered map containing VLAN configurations.
 *
 */
void loop_relay(std::unordered_map<std::string, relay_config> &vlans) {
    base = event_base_new();
    if (base == NULL) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] libevent: Failed to create event base");
        exit(EXIT_FAILURE);
    }

    /* Keep a list of physical interface available in config DB*/
    auto match_pattern = std::string("PORT|*");
    auto keys = config_db->keys(match_pattern);

    for (auto &itr : keys) {
        auto found = itr.find_last_of('|');
        auto interface = itr.substr(found + 1);
        interface_list.push_back(interface);
    }

    // Create the pipe for inter-thread communication
    if (pipe(config_pipe) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to create config update pipe");
        exit(EXIT_FAILURE);
    }

    // Set the read-end of the pipe to non-blocking mode
    fcntl(config_pipe[0], F_SETFL, O_NONBLOCK);

    // Create (but do not yet arm) the libevent for async config updates.
    // It is event_add()'d after the predrain.
    struct event *config_event = event_new(base, config_pipe[0], EV_READ | EV_PERSIST,
                                           config_event_callback, reinterpret_cast<void *>(&vlans));
    if (!config_event) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to create event for config pipe");
        exit(EXIT_FAILURE);
    }

    /* Open the raw DHCP packet socket and create the libevent for it,
     * but do NOT event_add() yet. The packet socket is open at the
     * kernel level immediately, so any DHCP packets that arrive during
     * the predrain queue in the kernel socket buffer and are dispatched
     * later, against an already-populated vlans map. */
    auto filter = sock_open(&ether_relay_fprog);
    struct event *pkt_event = nullptr;
    if (filter != -1) {
        pkt_event = event_new(base, filter, EV_READ | EV_PERSIST, pkt_in_callback,
                              reinterpret_cast<void *>(&vlans));
        if (pkt_event == NULL) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] libevent: Failed to create client listen event");
            exit(EXIT_FAILURE);
        }
        SWSS_LOG_INFO("[DHCPV4_RELAY] libevent: Created client listen socket event (deferred)");
    } else {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to create client listen socket");
        exit(EXIT_FAILURE);
    }

    // Start thread for periodic counters updates to DB
    dhcp_cntr_table.start_db_updates();

    // Start thread for listening of config DB updates
    dhcp_mgr.initialize_config_listener();

    /*
     * Predrain config_pipe up to the SYNC_BARRIER before arming
     * pkt_event, so packets aren't dispatched against an empty vlans
     * map. libevent's select()/epoll() doesn't order across fds, so
     * this has to happen on the main thread before the libevent loop
     * starts -- doing it from inside config_event_callback can't
     * guarantee config-before-packets.
     */
    {
        event_config ev;
        struct pollfd pfd{config_pipe[0], POLLIN, 0};
        while (poll(&pfd, 1, -1) > 0 &&
               read(config_pipe[0], &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
            if (ev.type == DHCPv4_RELAY_SYNC_BARRIER) break;
            apply_config_event(ev, &vlans);
        }
    }

    // Arm the pipe and packet libevents now. Order is not strictly
    // important post-drain, but pipe-first matches the natural
    // 'config-before-packets' intent.
    event_add(config_event, NULL);
    SWSS_LOG_INFO("[DHCPV4_RELAY] Added event listener for config updates");
    event_add(pkt_event, NULL);
    SWSS_LOG_INFO("[DHCPV4_RELAY] libevent: Add client listen socket event");

    if (signal_init() == 0 && signal_start() == 0) {
        shutdown_relay();
        if (filter != -1) {
            close(filter);
        }
    }
}

/**
 * @code shutdown_relay();
 *
 * @brief free signals and terminate threads
 */
void shutdown_relay() {
    event_del(ev_sigint);
    event_del(ev_sigterm);
    event_free(ev_sigint);
    event_free(ev_sigterm);
    event_base_free(base);
}
