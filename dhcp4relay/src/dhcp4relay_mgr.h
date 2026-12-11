#pragma once

#include <atomic>
#include <boost/thread.hpp>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "dbconnector.h"
#include "dhcp4relay.h"
#include "select.h"
#include "subscriberstatetable.h"
#include "table.h"

/* One IPv4 prefix of an interface, as DHCPMgr tracks it. */
struct intf_ipv4_attr {
    /* CONFIG_DB marks it secondary. */
    bool secondary;
    /* Usable only once STATE_DB INTERFACE_TABLE reports it programmed. False for the
     * SmartSwitch midplane bridge, whose address systemd-networkd assigns. */
    bool needs_state;
};

class DHCPMgr {
   private:
    std::atomic<bool> stop_thread;
    std::thread config_listener_thread;

    /* CONFIG_DB key -> kernel netdev name. Populated on SET, consulted on
     * DEL because SubscriberStateTable hands DEL events with no fields. */
    std::unordered_map<std::string, std::string> vxlan_tunnel_map_netdev_cache;

    /* Interface -> IPv4 prefix ("10.1.0.32/32") -> its attributes. Built from
     * INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE, VLAN_INTERFACE and,
     * on a SmartSwitch, MID_PLANE_BRIDGE; selects relay VLAN and source
     * interface addresses. */
    std::unordered_map<std::string, std::map<std::string, intf_ipv4_attr>> intf_ipv4_map;

    /* "<interface>|<IPv4 prefix>" keys that STATE_DB INTERFACE_TABLE reports programmed. */
    std::unordered_set<std::string> intf_ipv4_ready_set;

    /* MID_PLANE_BRIDGE|GLOBAL bridge and ip_prefix, as last read. */
    std::string midplane_bridge_name;
    std::string midplane_bridge_prefix;

    std::string effective_source_interface(const std::string &configured);
    void get_interface_addr(const std::string &vlan, const std::string &intf, sockaddr_in &addr,
                            sockaddr_in *netmask = nullptr);
    void resolve_addresses(relay_config &config);
    void send_address_update(const relay_config &configured);
    void send_address_updates(const std::set<std::string> &changed_intf_set);
    void update_midplane_bridge(const std::string &name, const std::string &prefix);

   public:
    DHCPMgr() : stop_thread(false) {}
    ~DHCPMgr();

    void initialize_config_listener();
    void handle_swss_notification();
    void stop_db_updates();
    void process_relay_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_interface_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_interface_state_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_midplane_bridge_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_device_metadata_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_vlan_member_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_portchannel_member_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_vlan_interface_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_feature_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries,
		                      swss::Select &select, std::shared_ptr<swss::DBConnector> config_db_ptr,
                                           std::shared_ptr<swss::DBConnector> state_db_ptr);
    void process_dhcp_server_ipv4_ip_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries,
		                      swss::Select &select, std::shared_ptr<swss::DBConnector> config_db_ptr);
    void process_dhcp_server_ipv4_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_vlan_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_port_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_mux_cable_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void process_vxlan_tunnel_map_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
};
