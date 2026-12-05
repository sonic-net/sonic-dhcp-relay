#pragma once

#include <arpa/inet.h>
#include <event2/util.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include "logger.h"

#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "dbconnector.h"
#include "dhcp4_sender.h"
#include "table.h"

namespace pcpp {
class DhcpLayer;
}

#define PACKED __attribute__((packed))

#define RELAY_PORT 67
#define CLIENT_PORT 68
#define HOP_LIMIT 4
#define DHCPv4_OPTION_LIMIT 255
#define RAWSOCKET_RECV_SIZE 1048576
#define CLIENT_IF_PREFIX "Ethernet"
#define CONFIG_DB_VLAN_INTF_VRF_NAME_FIELD "vrf_name"    // CONFIG_DB VLAN_INTERFACE
#define CONFIG_DB_VLAN_INTF_VNET_NAME_FIELD "vnet_name"  // CONFIG_DB VLAN_INTERFACE
#define STATE_DB_INTF_VRF_FIELD "vrf"                    // STATE_DB INTERFACE_TABLE
#define SERVER_VRF_FIELD "server_vrf"
#define SOURCE_INTERFACE_FIELD "source_interface"
#define LINK_SELECTION_FIELD "link_selection"
#define STATE_FIELD "state"
#define BUFFER_SIZE 9200        // TODO: change to dynamic size based on MTU
#define MAX_DHCP_PKT_SIZE 1472  // 1500 - (IP + UDP)headers
#define MAC_ADDR_STR_LEN 17
#define DHCP_MAGIC_NUMBER 0x63538263
#define MAX_HOP_COUNT 16

#define BOOTPREQUEST 1
#define BOOTPREPLY 2
#define BOOTP_HTYPE_ETHERNET 1
#define BOOTP_HLEN_ETHERNET 6
#define BOOTP_FLAGS_BROADCAST 0x8000
#define DHCP_BROADCAST_IPADDR 0xFFFFFFFF

#define DHCP_SUB_OPT_TLV_LENGTH_OFFSET 1
#define DHCP_SUB_OPT_TLV_HEADER_LEN 2

/* DHCP option value is length-prefixed with a 1-byte field, so max 255 bytes. */
#define DHCP_OPTION_TLV_HEADER_LEN 2
#define DHCP_OPTION_VALUE_MAX_LEN 255
/*
 * VRF names in SONiC are Linux network interfaces (IFNAMSIZ = 16, null-terminated),
 * so the max usable length is IF_NAMESIZE - 1 = 15.
 */
#define OPTION82_VSS_VRF_MAX_LEN (IF_NAMESIZE - 1)

#define lengthof(A) (sizeof(A) / sizeof(A)[0])

extern char vrf_single[IF_NAMESIZE];
extern bool vrf_sock_set;
extern int config_pipe[2];

#define OPTION_RELAY_MSG 82
#define OPTION82_SUBOPT_CIRCUIT_ID 1
#define OPTION82_SUBOPT_REMOTE_ID 2
#define OPTION82_SUBOPT_LINK_SELECTION 5
#define OPTION82_SUBOPT_SERVER_OVERRIDE 11
#define OPTION82_SUBOPT_VIRTUAL_SUBNET 151
#define OPTION82_SUBOPT_VIRTUAL_SUBNET_CONTROL 152

#define DHCP_ETHERNET_HDR_LEN 14
#define DHCP_IP_HDR_LEN 20
#define DHCP_UDP_HDR_LEN 8
#define DHCP_UDP_OVERHEAD_LEN (DHCP_ETHERNET_HDR_LEN + DHCP_IP_HDR_LEN + DHCP_UDP_HDR_LEN)
#define DHCP_SNAME_LEN 64
#define DHCP_FILE_LEN 128
#define DHCP_FIXED_NON_UDP_LEN 236
#define DHCP_FIXED_LEN (DHCP_FIXED_NON_UDP_LEN + DHCP_UDP_OVERHEAD_LEN)
#define DHCP_MTU_MAX 9216
#define DHCP_OPTION_LEN (DHCP_MTU_MAX - DHCP_FIXED_LEN)

#define BATCH_SIZE 64
#define VLAN_MASK  0x0FFF

extern char loopback[IF_NAMESIZE];

struct VrfSocketInfo {
    int sock;
    uint16_t ref_count;
};

/* DHCPv4 message types */
typedef enum {
    DHCPv4_MESSAGE_TYPE_UNKNOWN,
    DHCPv4_MESSAGE_TYPE_DISCOVER,
    DHCPv4_MESSAGE_TYPE_OFFER,
    DHCPv4_MESSAGE_TYPE_REQUEST,
    DHCPv4_MESSAGE_TYPE_DECLINE,
    DHCPv4_MESSAGE_TYPE_ACK,
    DHCPv4_MESSAGE_TYPE_NAK,
    DHCPv4_MESSAGE_TYPE_RELEASE,
    DHCPv4_MESSAGE_TYPE_INFORM,
    DHCPv4_MESSAGE_TYPE_MALFORMED,
    DHCPv4_MESSAGE_TYPE_DROP,

    DHCPv4_MESSAGE_TYPE_COUNT
} dhcp_message_type_t;

struct relay_config {
    /* Client facing socket, use to send packet to client */
    int client_sock;
    /* Server facing socket, use to send packet to server */
    int vrf_sock;
    int filter;
    sockaddr_in link_address;
    sockaddr_in link_address_netmask;
    sockaddr_in src_intf_sel_addr;
    uint32_t link_ifindex;
    std::string vlan;
    std::string phy_interface;
    std::string vrf;  // This is server VRF.
    std::string source_interface;
    std::string link_selection_opt;
    std::string server_id_override_opt;
    std::string vrf_selection_opt;
    std::string agent_relay_mode;
    uint8_t max_hop_count = MAX_HOP_COUNT;
    std::vector<std::string> servers;
    std::vector<sockaddr_in> servers_sock;
    bool is_interface_id;
    bool is_add;
};

typedef enum {
    DHCPv4_RELAY_CONFIG_UNKNOWN,
    DHCPv4_RELAY_CONFIG_UPDATE,
    DHCPv4_RELAY_INTERFACE_UPDATE,
    DHCPv4_RELAY_VLAN_MEMBER_UPDATE,
    DHCPv4_RELAY_PORTCHANNEL_MEMBER_UPDATE,
    DHCPv4_RELAY_VLAN_INTERFACE_UPDATE,
    DHCPv4_SERVER_RELAY_CONFIG_UPDATE,
    DHCPv4_SERVER_FEATURE_UPDATE,
    DHCPv4_SERVER_IP_UPDATE,
    DHCPv4_SERVER_IP_DELETE,
    DHCPv4_RELAY_DUAL_TOR_UPDATE,
    DHCPv4_RELAY_PORT_UPDATE,
    DHCPv4_RELAY_MUX_STATE_UPDATE,
    /*
     * General-purpose main<->mgr synchronisation barrier on
     * config_pipe. The mgr thread emits one to mark a coherent
     * point in the event stream; the main thread blocks until it
     * consumes one. Currently used to gate pkt_in_callback on the
     * initial DHCPV4_RELAY snapshot. Reusable for Redis-reconnect
     * resync, atomic config replace, etc.
     */
    DHCPv4_RELAY_SYNC_BARRIER,
    DHCPv4_RELAY_VXLAN_TUNNEL_UPDATE
} event_type;

struct event_config {
    event_type type;
    void *msg;
};

struct vlan_member_config {
    std::string vlan;
    std::string interface;
    bool is_add;
};

struct portchannel_member_config {
    std::string portchannel;
    std::string interface;
    bool is_add;
};

struct vlan_interface_config {
    std::string vlan;
    std::string vrf;
};

struct port_config {
    std::string phy_interface;
    std::string alias;
    bool is_add;
};

struct mux_state_config {
    std::string interface;
    std::string state;
    bool is_add;
};

/* Add/remove a VxLAN kernel netdev in vxlan_netdev_set. */
struct vxlan_tunnel_config {
    std::string netdev_name;
    bool is_add;
};
struct metadata_config {
    std::string host_mac_addr;
    std::string hostname = "sonic";
    uint32_t deployment_id;
    bool is_dualTor;
    bool is_SmartSwitch;
    std::string midplane_bridge;
};

/**
 * @code                sock_open(const struct sock_fprog *fprog);
 *
 * @brief               prepare L2 socket to attach to "udp and port 67" filter
 *
 * @param fprog         bpf filter "udp and port 67"
 *
 * @return              socket descriptor
 */
int sock_open(const struct sock_fprog *fprog);

/**
 * @code                        addr_is_primary(const std::string &ifname, const struct in_addr *addr);
 *
 * @brief                       Check if the given IPv4 address is primary on the interface
 *
 * @param ifname                interface name (e.g. "Vlan1000")
 * @param addr                  pointer to the IPv4 address to check
 *
 * @return                      true if the address is primary or not found in ConfigDB, false if secondary
 */
bool addr_is_primary(const std::string &ifname, const struct in_addr *addr);

/**
 * @code                prepare_vlan_sockets(relay_config &config);
 *
 * @brief               prepare vlan L3 socket for sending
 *
 * @return              int
 */
int prepare_vlan_sockets(relay_config &config);

/**
 * @code                prepare_vrf_sockets(relay_config &config);
 *
 * @brief               prepare vrf L3 socket for sending
 *
 * @return              int
 */
int prepare_vrf_sockets(relay_config &config);

/**
 * @code                        prepare_relay_interface_config(relay_config &interface_config);
 *
 * @brief                       prepare for specified relay interface config: server and link address
 *
 * @param interface_config      pointer to relay config to be prepared
 *
 * @return                      none
 */
void prepare_relay_interface_config(relay_config &interface_config);

/**
 * @code                        prepare_relay_server_config(relay_config &interface_config);
 *
 * @brief                       prepare for specified relay server and link address
 *
 * @param interface_config      pointer to relay config to be prepared
 *
 * @return                      none
 */
void prepare_relay_server_config(relay_config &interface_config);

/**
 * @code                loop_relay(std::unordered_map<std::string, relay_config> &vlans);
 *
 * @brief               main loop: configure sockets, create libevent base, start server listener thread
 *
 * @param vlans         list of vlans retrieved from config_db
 * @param state_db      state_db connector
 */
void loop_relay(std::unordered_map<std::string, relay_config> &vlans);

/**
 * @code signal_init();
 *
 * @brief initialize DHCPv4 Relay libevent signals
 */
int signal_init();

/**
 * @code signal_start();
 *
 * @brief start DHCPv4 Relay libevent base and add signals
 */
int signal_start();

/**
 * @code dhcp4relay_stop();
 *
 * @brief stop DHCPv4 Relay libevent loop upon signal
 */
void dhcp4relay_stop();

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
void signal_callback(evutil_socket_t fd, short event, void *arg);

/**
 * @code shutdown();
 *
 * @brief free signals and terminate threads
 */
void shutdown_relay();

/* Helper functions */

/**
 * @code                update_vlan_mapping(std::string vlan, bool is_add);
 *
 * @brief               build vlan member interface to vlan mapping table
 *
 * @param vlan          vlan name string
 * @param is_add        add or delete entry
 *
 * @return              none
 */
void update_vlan_mapping(std::string vlan, bool is_add);

/**
 * @code                get_vlan_vrf_from_config_db(db, vlan);
 *
 * @brief               get the VRF configured for a VLAN in CONFIG_DB VLAN_INTERFACE
 *
 * @param db            CONFIG_DB connector
 * @param vlan          vlan name string
 *
 * @return              vrf_name, else vnet_name, else "default"
 */
std::string get_vlan_vrf_from_config_db(swss::DBConnector *db, const std::string &vlan);

/**
 * @code                get_vlan_from_interface(const std::string &interface);
 *
 * @brief               resolve a packet interface directly to its VLAN or through its parent PortChannel
 *
 * @param interface     packet interface name
 *
 * @return              VLAN name, or an empty string when the interface is not under a relayed VLAN
 */
std::string get_vlan_from_interface(const std::string &interface);

/**
 * @brief Update the main-thread-owned mux state for one physical interface.
 */
void update_mux_port_state(const mux_state_config &config);

/**
 * @brief Replace the mux cache with the current STATE_DB snapshot.
 */
void refresh_mux_port_state();

/**
 * @brief Enable or clear DualToR-scoped standby filtering on the main thread.
 */
void set_dual_tor_enabled(bool enabled);

/**
 * @brief Return true only in DualToR mode when the physical interface is standby.
 */
bool intf_is_standby(const std::string &ifname);

/**
 * @brief Process a validated client BOOTP request unless its ingress is standby.
 */
void process_client_packet(pcpp::DhcpLayer *dhcp_pkt, const std::string &intf,
                           const std::string &vlan, int vlan_id,
                           std::unordered_map<std::string, relay_config> *vlans);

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
void pkt_in_callback(evutil_socket_t fd, short event, void *arg);
void config_event_callback(evutil_socket_t fd, short event, void *arg);
size_t encode_tlv(uint8_t *buf, uint8_t t, uint8_t l, const uint8_t *v, size_t remaining);
uint8_t *decode_tlv(const uint8_t *buf, uint8_t t, uint8_t &l, uint32_t options_total_size);
#ifdef UNIT_TEST
bool validate_vss_reply(const uint8_t *options_ptr, uint32_t options_size,
                        const relay_config &config, const std::string &src_ip);
#endif
