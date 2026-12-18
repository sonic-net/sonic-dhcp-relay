#include "dhcp4relay_mgr.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <memory>
#include <set>
#include <sstream>
constexpr auto DEFAULT_TIMEOUT_MSEC = 1000;

std::unordered_map<std::string, relay_config> vlans_copy;

#ifdef UNIT_TEST
using namespace swss;
#endif

metadata_config m_config;

std::atomic<bool> feature_dhcp_server_enabled{false};
std::shared_ptr<swss::SubscriberStateTable> config_db_dhcp_server_ipv4_ptr = NULL;
std::shared_ptr<swss::SubscriberStateTable> state_db_dhcp_server_ipv4_ip_ptr = NULL;
std::shared_ptr<swss::SubscriberStateTable> config_db_relaymgr_table_ptr = NULL;
std::string global_dhcp_server_ip;
std::mutex m_config_mutex;
/**
 * @brief Initializes the configuration listener for the DHCP manager.
 *
 * Starts a joinable thread that listens for SWSS notifications via
 * handle_swss_notification(). Any prior listener is stopped and joined first.
 */
void DHCPMgr::initialize_config_listener() {
    stop_db_updates();
    stop_thread = false;
    config_listener_thread = std::thread(&DHCPMgr::handle_swss_notification, this);
}

/**
 * @brief Handles SWSS (Sonic Warehouse State Service) notifications for DHCPv4 relay manager.
 *
 * This method listens for configuration changes in various tables within the CONFIG_DB,
 * such as DHCPV4_RELAY, INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE, VLAN_INTERFACE,
 * VLAN_MEMBER, PORTCHANNEL_MEMBER, and DEVICE_METADATA.
 * It uses a select loop to wait for notifications from these tables and processes them accordingly.
 *
 * The function continues to run until the `stop_thread` flag is set. For each notification,
 * it determines the source table and invokes the appropriate handler to process the entries.
 * Errors and unknown return values from the select operation are logged.
 *
 * Tables monitored:
 * - DHCPV4_RELAY: Triggers relay notification processing.
 * - INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE, VLAN_INTERFACE: Triggers interface notification processing.
 * - VLAN_MEMBER, PORTCHANNEL_MEMBER: Triggers client-interface membership processing.
 * - DEVICE_METADATA: Triggers device metadata notification processing.
 *
 * @note This function is intended to be run in a dedicated thread.
 */
void DHCPMgr::handle_swss_notification() {
    std::shared_ptr<swss::DBConnector> config_db_ptr = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
    std::shared_ptr<swss::DBConnector> state_db_ptr = std::make_shared<swss::DBConnector>("STATE_DB", 0);
    config_db_relaymgr_table_ptr = std::make_shared<swss::SubscriberStateTable>(config_db_ptr.get(), "DHCPV4_RELAY");
    swss::SubscriberStateTable config_db_interface_table(config_db_ptr.get(), "INTERFACE");
    swss::SubscriberStateTable config_db_loopback_table(config_db_ptr.get(), "LOOPBACK_INTERFACE");
    swss::SubscriberStateTable config_db_portchannel_table(config_db_ptr.get(), "PORTCHANNEL_INTERFACE");
    swss::SubscriberStateTable config_db_vlan_interface_table(config_db_ptr.get(), "VLAN_INTERFACE");
    swss::SubscriberStateTable config_db_device_metadata_table(config_db_ptr.get(), "DEVICE_METADATA");
    swss::SubscriberStateTable config_db_vlan_member_table(config_db_ptr.get(), "VLAN_MEMBER");
    swss::SubscriberStateTable config_db_portchannel_member_table(config_db_ptr.get(), "PORTCHANNEL_MEMBER");
    swss::SubscriberStateTable config_db_feature_table(config_db_ptr.get(), "FEATURE");
    swss::SubscriberStateTable config_db_vlan_table(config_db_ptr.get(), "VLAN");
    config_db_dhcp_server_ipv4_ptr = std::make_shared<swss::SubscriberStateTable>(config_db_ptr.get(), "DHCP_SERVER_IPV4");
    state_db_dhcp_server_ipv4_ip_ptr = std::make_shared<swss::SubscriberStateTable>(state_db_ptr.get(), "DHCP_SERVER_IPV4_SERVER_IP");
    swss::SubscriberStateTable config_db_port_table(config_db_ptr.get(), "PORT");
    swss::SubscriberStateTable config_db_dpu_table(config_db_ptr.get(), "DPUS");
    swss::SubscriberStateTable state_db_interface_table(state_db_ptr.get(), "INTERFACE_TABLE");
    swss::SubscriberStateTable state_db_mux_cable_table(state_db_ptr.get(), "HW_MUX_CABLE_TABLE");
    swss::SubscriberStateTable config_db_vxlan_tunnel_map_table(config_db_ptr.get(), "VXLAN_TUNNEL_MAP");
    swss::SubscriberStateTable config_db_midplane_bridge_table(config_db_ptr.get(), "MID_PLANE_BRIDGE");

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    swss::Select swss_select;
    swss_select.addSelectable(config_db_relaymgr_table_ptr.get());
    swss_select.addSelectable(&config_db_interface_table);
    swss_select.addSelectable(&config_db_loopback_table);
    swss_select.addSelectable(&config_db_portchannel_table);
    swss_select.addSelectable(&config_db_vlan_interface_table);
    swss_select.addSelectable(&config_db_device_metadata_table);
    swss_select.addSelectable(&config_db_vlan_member_table);
    swss_select.addSelectable(&config_db_portchannel_member_table);
    swss_select.addSelectable(&config_db_feature_table);
    swss_select.addSelectable(&config_db_vlan_table);
    swss_select.addSelectable(config_db_dhcp_server_ipv4_ptr.get());
    swss_select.addSelectable(state_db_dhcp_server_ipv4_ip_ptr.get());
    swss_select.addSelectable(&config_db_port_table);
    swss_select.addSelectable(&config_db_dpu_table);
    swss_select.addSelectable(&state_db_interface_table);
    swss_select.addSelectable(&state_db_mux_cable_table);
    swss_select.addSelectable(&config_db_vxlan_tunnel_map_table);
    swss_select.addSelectable(&config_db_midplane_bridge_table);

    {
        std::deque<swss::KeyOpFieldsValuesTuple> initial_entries;
        config_db_vxlan_tunnel_map_table.pops(initial_entries);
        if (!initial_entries.empty()) {
            process_vxlan_tunnel_map_notification(initial_entries);
        }
    }

    /*
     * Push the initial DEVICE_METADATA, mux, and DHCPV4_RELAY snapshots down
     * config_pipe, then a DHCPv4_RELAY_SYNC_BARRIER as the last event. pops()
     * returns synchronously because SubscriberStateTable cached the existing
     * keys at construction time. Metadata goes first so DualToR is known
     * before mux filtering is applied. Interface addresses, the SmartSwitch
     * midplane bridge address and their STATE_DB programming state are loaded
     * before DHCPV4_RELAY so each relay config carries its addresses.
     * The main thread predrains the snapshots before arming pkt_in_callback.
     */
    {
        std::deque<swss::KeyOpFieldsValuesTuple> initial_entries;
        config_db_device_metadata_table.pops(initial_entries);
        process_device_metadata_notification(initial_entries);

        initial_entries.clear();
        config_db_midplane_bridge_table.pops(initial_entries);
        process_midplane_bridge_notification(initial_entries);

        initial_entries.clear();
        state_db_mux_cable_table.pops(initial_entries);
        process_mux_cable_notification(initial_entries);

        for (auto *intf_table : {&config_db_interface_table, &config_db_loopback_table,
                                 &config_db_portchannel_table, &config_db_vlan_interface_table}) {
            initial_entries.clear();
            intf_table->pops(initial_entries);
            process_interface_notification(initial_entries);
        }

        initial_entries.clear();
        state_db_interface_table.pops(initial_entries);
        process_interface_state_notification(initial_entries);
        process_vlan_interface_notification(initial_entries);

        initial_entries.clear();
        config_db_relaymgr_table_ptr->pops(initial_entries);
        if (!initial_entries.empty()) {
            SWSS_LOG_INFO("[DHCPV4_RELAY] Loading initial DHCPV4_RELAY snapshot: %zu entries",
                   initial_entries.size());
            process_relay_notification(initial_entries);
        } else {
            SWSS_LOG_INFO("[DHCPV4_RELAY] No DHCPV4_RELAY entries present at startup");
        }

        event_config barrier_event{};
        barrier_event.type = DHCPv4_RELAY_SYNC_BARRIER;
        barrier_event.msg = nullptr;
        if (write(config_pipe[1], &barrier_event, sizeof(barrier_event))
                != static_cast<ssize_t>(sizeof(barrier_event))) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write sync barrier to config pipe: %s; exiting to avoid startup hang",
                   strerror(errno));
            exit(EXIT_FAILURE);
        }
    }

    while (!stop_thread) {
        swss::Selectable *selectable;
        int ret = swss_select.select(&selectable, DEFAULT_TIMEOUT_MSEC);

        if (ret == swss::Select::ERROR) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Error had been returned in select");
            continue;
        } else if (ret == swss::Select::TIMEOUT) {
            continue;
        } else if (ret != swss::Select::OBJECT) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Unknown return value from Select: %d", ret);
            continue;
        }

        /* Always pops() whatever selectable fired so its keyspace-event buffer
           drains, then gate processing on feature_dhcp_server_enabled. Leaving a
           feature-gated selectable undrained keeps hasCachedData() true, which
           makes swss::Select re-queue it and spin at 100% CPU. */
        if (config_db_relaymgr_table_ptr && selectable == config_db_relaymgr_table_ptr.get()) {
            config_db_relaymgr_table_ptr->pops(entries);
            if (!feature_dhcp_server_enabled) {
                process_relay_notification(entries);
            }
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_interface_table)) {
            /* Interface addresses are tracked in both modes so they are
               current whenever a relay config needs one. */
            config_db_interface_table.pops(entries);
            process_interface_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_loopback_table)) {
            config_db_loopback_table.pops(entries);
            process_interface_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_portchannel_table)) {
            config_db_portchannel_table.pops(entries);
            process_interface_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_vlan_interface_table)) {
            config_db_vlan_interface_table.pops(entries);
            process_interface_notification(entries);
        } else if (config_db_dhcp_server_ipv4_ptr && selectable == config_db_dhcp_server_ipv4_ptr.get()) {
            config_db_dhcp_server_ipv4_ptr->pops(entries);
            if (feature_dhcp_server_enabled) {
                process_dhcp_server_ipv4_notification(entries);
            }
        } else if (state_db_dhcp_server_ipv4_ip_ptr && selectable == state_db_dhcp_server_ipv4_ip_ptr.get()) {
            state_db_dhcp_server_ipv4_ip_ptr->pops(entries);
            if (feature_dhcp_server_enabled) {
                process_dhcp_server_ipv4_ip_notification(entries, swss_select, config_db_ptr);
            }
	}

	if (selectable == static_cast<swss::Selectable *>(&config_db_device_metadata_table)) {
            config_db_device_metadata_table.pops(entries);
            process_device_metadata_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_vlan_member_table)) {
            config_db_vlan_member_table.pops(entries);
            process_vlan_member_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_portchannel_member_table)) {
            config_db_portchannel_member_table.pops(entries);
            process_portchannel_member_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&state_db_interface_table)) {
            state_db_interface_table.pops(entries);
            process_interface_state_notification(entries);
            process_vlan_interface_notification(entries);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_feature_table)) {
            config_db_feature_table.pops(entries);
            process_feature_notification(entries, swss_select, config_db_ptr, state_db_ptr);
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_vlan_table)) {
            config_db_vlan_table.pops(entries);
            process_vlan_notification(entries);
	} else if (selectable == static_cast<swss::Selectable *>(&config_db_port_table)) {
            config_db_port_table.pops(entries);
            process_port_notification(entries);
	} else if (selectable == static_cast<swss::Selectable *>(&config_db_dpu_table)) {
            config_db_dpu_table.pops(entries);
            process_port_notification(entries);
	} else if (selectable == static_cast<swss::Selectable *>(&state_db_mux_cable_table)) {
            state_db_mux_cable_table.pops(entries);
            process_mux_cable_notification(entries);
	} else if (selectable == static_cast<swss::Selectable *>(&config_db_vxlan_tunnel_map_table)) {
            config_db_vxlan_tunnel_map_table.pops(entries);
            process_vxlan_tunnel_map_notification(entries);
	} else if (selectable == static_cast<swss::Selectable *>(&config_db_midplane_bridge_table)) {
            config_db_midplane_bridge_table.pops(entries);
            process_midplane_bridge_notification(entries);
	}
    }
}

void DHCPMgr::process_mux_cable_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        auto mux_msg = std::make_unique<mux_state_config>();
        mux_msg->interface = kfvKey(entry);
        mux_msg->is_add = kfvOp(entry) != "DEL";

        if (mux_msg->is_add) {
            for (auto &field : kfvFieldsValues(entry)) {
                if (fvField(field) == "state") {
                    mux_msg->state = fvValue(field);
                    break;
                }
            }
            if (mux_msg->state.empty()) {
                continue;
            }
        }

        event_config event{};
        event.type = DHCPv4_RELAY_MUX_STATE_UPDATE;
        event.msg = mux_msg.get();
        if (write(config_pipe[1], &event, sizeof(event)) != static_cast<ssize_t>(sizeof(event))) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write mux state update to config pipe: %s",
                           strerror(errno));
            continue;
        }
        mux_msg.release();
    }
}

/**
 * @brief Processes device metadata notifications and sends metadata update events if necessary.
 *
 * This function iterates over a deque of device metadata entries, checks for relevant updates,
 * and sends a metadata update event through a configuration pipe if the entry corresponds to "localhost".
 * It extracts fields such as hostname and MAC address from the metadata, constructs a relay_config object,
 * and ensures a default hostname ("sonic") is set if not present. If memory allocation fails or writing
 * to the pipe fails, appropriate error messages are logged.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple containing device metadata notifications.
 */
void DHCPMgr::process_device_metadata_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        std::string key = kfvKey(entry);
        std::vector<swss::FieldValueTuple> field_values = kfvFieldsValues(entry);
        std::string operation = kfvOp(entry);

        if (key != "localhost") {
            continue;
        }
        bool subtype_found = false;
        bool send_dualTor_event = false;
        std::string subtype_value;

        /* Work on a local copy; apply to m_config atomically at the end. */
        metadata_config new_config;
        {
            std::lock_guard<std::mutex> lk(m_config_mutex);
            new_config = m_config;
        }
        bool prev_smart_switch = new_config.is_SmartSwitch;

        for (auto &field : field_values) {
            std::string f = fvField(field);
            std::string v = fvValue(field);

            if (f == "hostname") {
                new_config.hostname = v;
            } else if (f == "mac") {
                std::transform(v.begin(), v.end(), v.begin(), ::tolower);
                new_config.host_mac_addr = v;
            } else if (f == "deployment_id") {
                try {
                    new_config.deployment_id = static_cast<uint32_t>(std::stoul(v));
                } catch (const std::exception &e) {
                    SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid deployment_id value '%s': %s", v.c_str(), e.what());
                }
            } else if (f == "subtype") {
                subtype_found = true;
                subtype_value = v;
            }

        }

        /* SubscriberStateTable delivers all current hash fields on every
         * notification, so subtype_found=false means the field was deleted
         * (not merely unchanged).  Clear derived flags on removal to avoid
         * leaving relays in DualToR/SmartSwitch mode after the device subtype
         * is unset. */
        if (subtype_found) {
            bool prev_dual_tor = new_config.is_dualTor;
            new_config.is_dualTor = (subtype_value == "DualToR");
            if (prev_dual_tor != new_config.is_dualTor) {
                send_dualTor_event = true;
            }

            new_config.is_SmartSwitch = (subtype_value == "SmartSwitch");
        } else {
            /* subtype field absent: it was deleted.  Reset derived flags so
             * the relay stops using DualToR/SmartSwitch-specific behaviour. */
            if (new_config.is_dualTor) {
                new_config.is_dualTor = false;
                send_dualTor_event = true;
            }
            new_config.is_SmartSwitch = false;
        }

        /* Re-set hostname to default value if hostname is deleted */
        if (new_config.hostname.length() == 0) {
            new_config.hostname = "sonic";
        }
        bool is_dualTor_final = new_config.is_dualTor;
        bool smart_switch_changed = new_config.is_SmartSwitch != prev_smart_switch;
        {
            std::lock_guard<std::mutex> lk(m_config_mutex);
            m_config = std::move(new_config);
        }

        /* Publish the DualToR update only after m_config is committed, so the
         * main thread and the source interface resend below observe the fresh
         * is_dualTor instead of a stale value. Publishing once here (rather than
         * per field inside the loop) also avoids duplicate events. */
        if (send_dualTor_event) {
            relay_config *relay_msg = nullptr;
            try {
                relay_msg = new relay_config();
            } catch (const std::bad_alloc &e) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
                return;
            }
            relay_msg->is_add = is_dualTor_final;

            event_config event;
            event.type = DHCPv4_RELAY_DUAL_TOR_UPDATE;
            event.msg = static_cast<void *>(relay_msg);
            // Write the pointer address to the pipe
            if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write to config update pipe: %s", strerror(errno));
                delete relay_msg;
            }

            /* DualToR decides every VLAN's source interface; resend them after the mode change. */
            for (auto &vlan : vlans_copy) {
                send_address_update(vlan.second);
            }
        }

        /* Only a SmartSwitch uses the midplane bridge and its address. */
        if (smart_switch_changed) {
            update_midplane_bridge(midplane_bridge_name, midplane_bridge_prefix);
        }
    }
}

/**
 * @brief Return the interface whose address becomes giaddr for a VLAN's relayed requests.
 *
 * DualToR always uses Loopback0, regardless of the configured source_interface.
 *
 * @param configured The DHCPV4_RELAY source_interface value, empty when unset.
 */
std::string DHCPMgr::effective_source_interface(const std::string &configured) {
    std::lock_guard<std::mutex> lk(m_config_mutex);
    return m_config.is_dualTor ? "Loopback0" : configured;
}

/**
 * @brief Split a "<interface>|<IPv4 address>/<length>" key.
 *
 * @return false for keys without an address and for IPv6 addresses.
 */
static bool parse_intf_ipv4_key(const std::string &key, std::string &intf, std::string &prefix) {
    size_t found = key.find('|');
    if (found == std::string::npos) {
        return false;
    }
    intf = key.substr(0, found);
    prefix = key.substr(found + 1);
    in_addr parsed_ip;
    return inet_pton(AF_INET, prefix.substr(0, prefix.find('/')).c_str(), &parsed_ip) == 1;
}

/**
 * @brief Fill an address and optional netmask from an IPv4 prefix such as "10.1.0.32/32".
 *
 * @return false, leaving both zeroed, when the prefix is not a valid IPv4 prefix.
 */
static bool ipv4_prefix_to_addr(const std::string &prefix, sockaddr_in &addr, sockaddr_in *netmask) {
    addr = {};
    if (netmask) {
        *netmask = {};
    }
    size_t slash = prefix.find('/');
    if (inet_pton(AF_INET, prefix.substr(0, slash).c_str(), &addr.sin_addr) != 1) {
        addr = {};
        return false;
    }
    addr.sin_family = AF_INET;
    if (netmask) {
        int prefix_len = 32;
        if (slash != std::string::npos) {
            prefix_len = std::max(0, std::min(32, std::atoi(prefix.c_str() + slash + 1)));
        }
        netmask->sin_family = AF_INET;
        netmask->sin_addr.s_addr = htonl(prefix_len ? 0xFFFFFFFFu << (32 - prefix_len) : 0);
    }
    return true;
}

/**
 * @brief Look up the IPv4 address a VLAN uses on an interface: its source interface or itself.
 *
 * CONFIG_DB selects the address: a single IPv4 address is used directly; with
 * several, exactly one must lack the "secondary" marker. The selected address
 * is used only once STATE_DB reports it programmed, unless it has no STATE_DB
 * entry (the SmartSwitch midplane bridge address).
 *
 * @param vlan    VLAN name, for logging.
 * @param intf    Interface whose address is looked up.
 * @param addr    Filled with the address when one is usable, otherwise zeroed.
 * @param netmask Optional; filled with the address's netmask, otherwise zeroed.
 */
void DHCPMgr::get_interface_addr(const std::string &vlan, const std::string &intf, sockaddr_in &addr,
                                 sockaddr_in *netmask) {
    addr = {};
    if (netmask) {
        *netmask = {};
    }
    auto it = intf_ipv4_map.find(intf);
    if (it == intf_ipv4_map.end()) {
        SWSS_LOG_NOTICE("[DHCPV4_RELAY] %s: %s has no IPv4 address configured",
                        vlan.c_str(), intf.c_str());
        return;
    }

    std::string selected;
    bool needs_state = true;
    std::string all_prefixes;
    size_t primary_count = 0;
    for (const auto &prefix : it->second) {
        all_prefixes += (all_prefixes.empty() ? "" : ", ") + prefix.first;
        if (it->second.size() == 1 || !prefix.second.secondary) {
            selected = prefix.first;
            needs_state = prefix.second.needs_state;
            primary_count++;
        }
    }
    if (primary_count != 1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] %s: %s has %s and no single primary; no address is used",
                       vlan.c_str(), intf.c_str(), all_prefixes.c_str());
        return;
    }

    if (needs_state && !intf_ipv4_ready_set.count(intf + "|" + selected)) {
        SWSS_LOG_NOTICE("[DHCPV4_RELAY] %s: %s %s is configured; waiting for STATE_DB to report it programmed",
                        vlan.c_str(), intf.c_str(), selected.c_str());
        return;
    }

    ipv4_prefix_to_addr(selected, addr, netmask);
}

/**
 * @brief Set a relay config's effective source interface and the addresses it uses.
 *
 * @param config On entry, vlan is set and source_interface holds the DHCPV4_RELAY value.
 */
void DHCPMgr::resolve_addresses(relay_config &config) {
    config.source_interface = effective_source_interface(config.source_interface);
    config.src_intf_sel_addr = {};
    if (!config.source_interface.empty()) {
        get_interface_addr(config.vlan, config.source_interface, config.src_intf_sel_addr);
    }
    get_interface_addr(config.vlan, config.vlan, config.link_address, &config.link_address_netmask);
}

/**
 * @brief Send a relayed VLAN's current addresses to the main thread.
 *
 * The message carries the source interface and both addresses; a zero address means none.
 *
 * @param configured The VLAN's cached relay config, with the DHCPV4_RELAY source_interface.
 */
void DHCPMgr::send_address_update(const relay_config &configured) {
    relay_config *relay_msg = nullptr;
    try {
        relay_msg = new relay_config();
    } catch (const std::bad_alloc &e) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
        return;
    }

    relay_msg->vlan = configured.vlan;
    relay_msg->source_interface = configured.source_interface;
    resolve_addresses(*relay_msg);

    event_config event;
    event.type = DHCPv4_RELAY_INTERFACE_UPDATE;
    event.msg = static_cast<void *>(relay_msg);
    if (write(config_pipe[1], &event, sizeof(event)) == -1) {
        SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write to config update pipe: %s", strerror(errno));
        delete relay_msg;
    }
}

/**
 * @brief Send fresh addresses to every relayed VLAN that uses an interface in changed_intf_set,
 *        as its source interface or as itself.
 */
void DHCPMgr::send_address_updates(const std::set<std::string> &changed_intf_set) {
    for (auto &vlan : vlans_copy) {
        if (changed_intf_set.count(vlan.first) ||
            changed_intf_set.count(effective_source_interface(vlan.second.source_interface))) {
            send_address_update(vlan.second);
        }
    }
}

/**
 * @brief Apply MID_PLANE_BRIDGE|GLOBAL: the SmartSwitch midplane bridge and its address.
 *
 * systemd-networkd assigns the bridge address from ip_prefix; it is in none of
 * the interface tables and STATE_DB never reports it. On a SmartSwitch the prefix
 * is added to intf_ipv4_map like any other address, marked as not waiting for
 * STATE_DB. Relayed entries on the old or new bridge are sent their addresses again.
 *
 * @param name   The bridge field, empty when unset.
 * @param prefix The ip_prefix field, empty when unset.
 */
void DHCPMgr::update_midplane_bridge(const std::string &name, const std::string &prefix) {
    std::set<std::string> changed_intf_set;
    auto old_intf = intf_ipv4_map.find(midplane_bridge_name);
    if (old_intf != intf_ipv4_map.end() && old_intf->second.erase(midplane_bridge_prefix)) {
        if (old_intf->second.empty()) {
            intf_ipv4_map.erase(old_intf);
        }
        changed_intf_set.insert(midplane_bridge_name);
    }
    midplane_bridge_name = name;
    midplane_bridge_prefix = prefix;

    bool is_smart_switch;
    {
        std::lock_guard<std::mutex> lk(m_config_mutex);
        is_smart_switch = m_config.is_SmartSwitch;
        m_config.midplane_bridge = is_smart_switch ? name : "";
    }
    if (is_smart_switch && !name.empty()) {
        sockaddr_in addr;
        if (ipv4_prefix_to_addr(prefix, addr, nullptr)) {
            intf_ipv4_map[name][prefix] = {false, false};
        } else {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] MID_PLANE_BRIDGE %s has no valid IPv4 ip_prefix ('%s')",
                           name.c_str(), prefix.c_str());
        }
        changed_intf_set.insert(name);
    }
    send_address_updates(changed_intf_set);
}

/**
 * @brief Processes MID_PLANE_BRIDGE notifications from CONFIG_DB.
 *
 * Only the GLOBAL key is used; the batch's final bridge and ip_prefix are applied once.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing MID_PLANE_BRIDGE notifications.
 */
void DHCPMgr::process_midplane_bridge_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    bool changed = false;
    std::string name;
    std::string prefix;
    for (auto &entry : entries) {
        if (kfvKey(entry) != "GLOBAL") {
            continue;
        }
        changed = true;
        name.clear();
        prefix.clear();
        if (kfvOp(entry) == "SET") {
            for (auto &field : kfvFieldsValues(entry)) {
                if (fvField(field) == "bridge") {
                    name = fvValue(field);
                } else if (fvField(field) == "ip_prefix") {
                    prefix = fvValue(field);
                }
            }
        }
    }
    if (changed) {
        update_midplane_bridge(name, prefix);
    }
}

/**
 * @brief Processes interface address notifications from CONFIG_DB.
 *
 * Records each IPv4 prefix of INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE
 * and VLAN_INTERFACE, with its "secondary" marker. After the batch, every relayed
 * VLAN that uses an interface whose addresses changed, as its source interface or
 * as itself, is sent its addresses again.
 * IPv6 addresses and keys without an address are ignored.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing interface notifications.
 */
void DHCPMgr::process_interface_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    std::set<std::string> changed_intf_set;

    for (auto &entry : entries) {
        std::string intf_name;
        std::string prefix;
        if (!parse_intf_ipv4_key(kfvKey(entry), intf_name, prefix)) {
            continue;
        }

        std::string operation = kfvOp(entry);
        if (operation == "SET") {
            bool secondary = false;
            for (auto &field : kfvFieldsValues(entry)) {
                if (fvField(field) == "secondary") {
                    secondary = fvValue(field) == "true";
                }
            }
            intf_ipv4_map[intf_name][prefix] = {secondary, true};
        } else if (operation == "DEL") {
            auto intf = intf_ipv4_map.find(intf_name);
            if (intf != intf_ipv4_map.end()) {
                intf->second.erase(prefix);
                if (intf->second.empty()) {
                    intf_ipv4_map.erase(intf);
                }
            }
        } else {
            continue;
        }
        changed_intf_set.insert(intf_name);
    }

    send_address_updates(changed_intf_set);
}

/**
 * @brief Processes STATE_DB INTERFACE_TABLE address notifications.
 *
 * intfmgrd sets "<interface>|<prefix>" with state "ok" after programming the
 * address in the kernel, and deletes it after removing the address. Records the
 * programmed IPv4 prefixes; after the batch, every relayed VLAN that uses an
 * affected interface, as its source interface or as itself, is sent its addresses again.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing STATE_DB INTERFACE_TABLE notifications.
 */
void DHCPMgr::process_interface_state_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    std::set<std::string> changed_intf_set;

    for (auto &entry : entries) {
        std::string intf_name;
        std::string prefix;
        if (!parse_intf_ipv4_key(kfvKey(entry), intf_name, prefix)) {
            continue;
        }

        bool programmed = false;
        if (kfvOp(entry) == "SET") {
            for (auto &field : kfvFieldsValues(entry)) {
                if (fvField(field) == STATE_FIELD) {
                    programmed = fvValue(field) == "ok";
                }
            }
        }
        if (programmed) {
            intf_ipv4_ready_set.insert(kfvKey(entry));
        } else {
            intf_ipv4_ready_set.erase(kfvKey(entry));
        }
        changed_intf_set.insert(intf_name);
    }

    send_address_updates(changed_intf_set);
}

/**
 * @brief Processes a batch of relay configuration notifications for DHCPv4 relay.
 *
 * This method iterates over a deque of relay configuration entries, parses each entry,
 * and updates the internal VLAN relay configuration cache accordingly. For "SET" operations,
 * it creates or updates the relay configuration for the specified VLAN, parsing relevant fields
 * such as DHCPv4 servers, VRF, source interface, and various relay options. For "DEL" operations,
 * it removes the relay configuration for the specified VLAN from the cache.
 *
 * After processing each entry, it constructs an event containing the updated relay configuration
 * and writes it to a configuration update pipe for further handling. The method also logs
 * relevant information and errors using syslog.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing relay configuration notifications.
 */
void DHCPMgr::process_relay_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        std::string vlan = kfvKey(entry);
        std::string operation = kfvOp(entry);
        std::vector<swss::FieldValueTuple> field_values = kfvFieldsValues(entry);
        relay_config *relay_msg = nullptr;
        try {
            relay_msg = new relay_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

        relay_msg->vlan = vlan;

        if (operation == "SET") {
            relay_msg->is_add = true;
            for (auto &field_value : field_values) {
                std::string f = fvField(field_value);
                std::string v = fvValue(field_value);
                if (f == "dhcpv4_servers") {
                    std::stringstream ss(v);
                    while (ss.good()) {
                        std::string substr;
                        getline(ss, substr, ',');
                        relay_msg->servers.push_back(substr);
                    }
                } else if (f == SERVER_VRF_FIELD) {
                    relay_msg->vrf = v;
                } else if (f == SOURCE_INTERFACE_FIELD) {
                    relay_msg->source_interface = v;
                } else if (f == LINK_SELECTION_FIELD) {
                    relay_msg->link_selection_opt = v;
                } else if (f == "server_id_override") {
                    relay_msg->server_id_override_opt = v;
                } else if (f == "vrf_selection") {
                    relay_msg->vrf_selection_opt = v;
                } else if (f == "agent_relay_mode") {
                    relay_msg->agent_relay_mode = v;
                } else if (f == "max_hop_count") {
                    try {
                        relay_msg->max_hop_count = static_cast<uint8_t>(std::stoi(v));
                    } catch (const std::exception &e) {
                        SWSS_LOG_WARN("[DHCPV4_RELAY] Invalid max_hop_count value '%s' for VLAN %s: %s",
                               v.c_str(), vlan.c_str(), e.what());
                    }
                }
                SWSS_LOG_DEBUG("[DHCPV4_RELAY] key: %s, Operation: %s, f: %s, v: %s", vlan.c_str(), operation.c_str(), f.c_str(), v.c_str());
            }

            // Updating vrf value with client VRF if server vrf is not configured.
            if (relay_msg->vrf.length() == 0) {
                std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
                relay_msg->vrf = get_vlan_vrf_from_config_db(config_db.get(), vlan);
            }

            // Update the vlan cache entry
            vlans_copy[relay_msg->vlan] = *relay_msg;
            /* The cache keeps the configured source_interface; the message carries the resolved one. */
            resolve_addresses(*relay_msg);
        } else if (operation == "DEL") {
            SWSS_LOG_INFO("[DHCPV4_RELAY] Received DELETE operation for VLAN %s", vlan.c_str());
            relay_msg->is_add = false;
            // Remove the vlan cache entry
            vlans_copy.erase(relay_msg->vlan);
        }

        if (relay_msg->servers.empty() && operation != "DEL") {
            SWSS_LOG_WARN("[DHCPV4_RELAY] No servers found for VLAN %s, skipping configuration.", vlan.c_str());
            delete relay_msg;
            continue;
        }
        SWSS_LOG_INFO("[DHCPV4_RELAY] %s %s relay config", operation.c_str(), vlan.c_str());

        event_config event;
        event.type = DHCPv4_RELAY_CONFIG_UPDATE;
        event.msg = static_cast<void *>(relay_msg);

        // Write the pointer address to the pipe
        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write to config update pipe: %s", strerror(errno));
            delete relay_msg;
        }
    }
}

/**
 * @brief Processes the feature table updates to configure the dhcp_server enabled/disabled.
 *
 * This method iterates over a deque of relay configuration entries, parses each entry,
 * if the entry is for 'dhcp_server' then based on the 'state' value it will process the entry.
 * If the "state" is "enable" then it will send the delete event to main thread to remove all the
 * existing dhcp_relay config and then restart the listeners for dhcp_server related tables.
 * If the "state" is "disable" then it will send the delete event to main thread to remove all the
 * auto configured dhcp_server config and then restart the listeners dhcp_relay related table.
 *
 * The method will handle the clean up for the vlan cache entries and  also logs relevant information
 * and errors using syslog.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing feature table notifications.
 *        config_db_ptr It represents the pointer for the CONFIG_DB
 *        state_db_ptr It represents the pointer for the STATE_DB
 */
void DHCPMgr::process_feature_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries,
                                           swss::Select &select, std::shared_ptr<swss::DBConnector> config_db_ptr,
					   std::shared_ptr<swss::DBConnector> state_db_ptr) {
    for (auto &entry : entries) {
        if (kfvKey(entry) != "dhcp_server") {
	    continue;
	}

        std::string state;
        for (auto &field : kfvFieldsValues(entry)) {
            if (fvField(field) == STATE_FIELD) {
                state = fvValue(field);
                break;
            }
        }

        if (state == "enabled" && !feature_dhcp_server_enabled) {
            //Delete the existing vlan configs in main thread
	    event_config event;
            event.type = DHCPv4_SERVER_FEATURE_UPDATE;

            if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send delete event for dhcp_server feature update");
		return;
            }
            vlans_copy.clear();
            feature_dhcp_server_enabled = true;

	    if (config_db_dhcp_server_ipv4_ptr) {
                select.removeSelectable(config_db_dhcp_server_ipv4_ptr.get());
            }
            if (state_db_dhcp_server_ipv4_ip_ptr) {
               select.removeSelectable(state_db_dhcp_server_ipv4_ip_ptr.get());
            }

            config_db_dhcp_server_ipv4_ptr = std::make_shared<swss::SubscriberStateTable>(config_db_ptr.get(), "DHCP_SERVER_IPV4");
            state_db_dhcp_server_ipv4_ip_ptr = std::make_shared<swss::SubscriberStateTable>(state_db_ptr.get(), "DHCP_SERVER_IPV4_SERVER_IP");

            select.addSelectable(config_db_dhcp_server_ipv4_ptr.get());
            select.addSelectable(state_db_dhcp_server_ipv4_ip_ptr.get());
        } else if (state == "disabled" && feature_dhcp_server_enabled) {
            SWSS_LOG_INFO("[DHCPV4_RELAY] Disabling DHCP server auto-config mode and cleaning up.");
            feature_dhcp_server_enabled = false;
            {
                std::lock_guard<std::mutex> lk(m_config_mutex);
                global_dhcp_server_ip.clear();
            }
	    vlans_copy.clear();
	    //Delete the old auto generated relay config in main thread
	    event_config event;
            event.type = DHCPv4_SERVER_FEATURE_UPDATE;

            if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send delete event for dhcp_server feature update");
		return;
            }

	    //re-add the dhcp relay listeners
	    if (config_db_relaymgr_table_ptr) {
                select.removeSelectable(config_db_relaymgr_table_ptr.get());
            }
            config_db_relaymgr_table_ptr = std::make_shared<swss::SubscriberStateTable>(config_db_ptr.get(), "DHCPV4_RELAY");
            select.addSelectable(config_db_relaymgr_table_ptr.get());
        }
    }
}

/**
 * @brief Processes the dhcp_server_ip entry and stores the IP in the global parameter.
 *
 * This method iterates over a deque of dhcp_server_ip configuration entries, parses each entry,
 * if the entry is for 'eth0' then only it will process the entry.
 * If the operation is "SET" then it will stores the IP in global parameter and restart the dhcp_server
 * related as it is the new configuration of the IP.
 * If the operation is "DEL" then it will send the delete event to main thread to remove all the
 * auto configured dhcp_server config, as without IP, the relay config can't be formed.
 *
 * The method will handle the clean up for the vlan cache entries and  also logs relevant information
 * and errors using syslog.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing dhcp_server_ip table notifications.
 *        config_db_ptr It represents the pointer for the CONFIG_DB
 */
void DHCPMgr::process_dhcp_server_ipv4_ip_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries,
		                                       swss::Select &select, std::shared_ptr<swss::DBConnector> config_db_ptr) {
   bool is_modify = false;

   for (auto &entry : entries) {
        std::string server_intf = kfvKey(entry);
        std::string operation = kfvOp(entry);

	if (server_intf != "eth0") {
            continue;
        }

        if (operation == "SET") {
            std::string server_ip;
            for (auto &fv : kfvFieldsValues(entry)) {
                  if (fvField(fv) == "ip") {
                      server_ip = fvValue(fv);
                      break;
                  }
            }
	    if (server_ip.empty()) {
		  SWSS_LOG_ERROR("[DHCPV4_RELAY] dhcp_server IP is not present in state DB");
		  return;
            }
	    //modification case. Update the global under the lock and before the
	    //pipe event so the main thread never reads a torn/stale string.
	    std::string prev_ip;
	    {
		std::lock_guard<std::mutex> lk(m_config_mutex);
		is_modify = !global_dhcp_server_ip.empty() && (global_dhcp_server_ip != server_ip);
		if (is_modify) {
		    prev_ip = global_dhcp_server_ip;
		}
		global_dhcp_server_ip = server_ip;
	    }
            if (is_modify) {
		event_config event;
                event.type = DHCPv4_SERVER_IP_UPDATE;

		if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                    SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send delete event for dhcp_server IP update");
		    std::lock_guard<std::mutex> lk(m_config_mutex);
		    global_dhcp_server_ip = prev_ip;
		    return;
                }
	    }
	    //Since the server IP see newly added, restart the listener for the dhcp_server config.
	    if (!is_modify) {
	       SWSS_LOG_INFO("[DHCPV4_RELAY] Restarting the dhcp_server listener");
               if (config_db_dhcp_server_ipv4_ptr) {
                   select.removeSelectable(config_db_dhcp_server_ipv4_ptr.get());
               }
               config_db_dhcp_server_ipv4_ptr = std::make_shared<swss::SubscriberStateTable>(config_db_ptr.get(), "DHCP_SERVER_IPV4");
               select.addSelectable(config_db_dhcp_server_ipv4_ptr.get());
	    }
        } else {
           //DHCP server IP deletion case, need to remove the existing configs in main thread
            event_config event;
            event.type = DHCPv4_SERVER_IP_DELETE;

            if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send delete event for dhcp_server IP delete");
		return;
            }
	    {
		std::lock_guard<std::mutex> lk(m_config_mutex);
		global_dhcp_server_ip.clear();
	    }
	    vlans_copy.clear();
	}
    }
}

void DHCPMgr::process_vlan_member_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
     for (auto &entry : entries) {
        std::string key = kfvKey(entry);
        std::string operation = kfvOp(entry);

         size_t pos = key.find('|');
         if (pos == std::string::npos) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Invalid string format");
            return;
         }

         std::string vlan = key.substr(0, pos);
         std::string interface = key.substr(pos + 1);

        //If the vlan is not configured in DHCPV4 table then skip the entry.
        if (vlans_copy.find(vlan) == vlans_copy.end()) {
            continue;
        }

        vlan_member_config *msg = nullptr;
        try {
            msg = new vlan_member_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

	msg->vlan = vlan;
        msg->interface = interface;

        if (operation == "SET") {
           msg->is_add = true;
        } else {
           msg->is_add = false;
        }

        event_config event;
	event.type = DHCPv4_RELAY_VLAN_MEMBER_UPDATE;
        event.msg = static_cast<void *>(msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send vlan member update for vlan %s", vlan.c_str());
            delete msg;
        }
     }
}

void DHCPMgr::process_portchannel_member_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        std::string key = kfvKey(entry);
        std::string operation = kfvOp(entry);
        size_t pos = key.find('|');

        portchannel_member_config *msg = nullptr;
        try {
            msg = new portchannel_member_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

        msg->portchannel = key.substr(0, pos);
        msg->interface = key.substr(pos + 1);
        msg->is_add = operation == "SET";

        event_config event;
        event.type = DHCPv4_RELAY_PORTCHANNEL_MEMBER_UPDATE;
        event.msg = static_cast<void *>(msg);
        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send PortChannel member update for <%s, %s>",
                           msg->portchannel.c_str(), msg->interface.c_str());
            delete msg;
        }
    }
}

void DHCPMgr::process_vlan_interface_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
     for (auto &entry : entries) {
         std::string key = kfvKey(entry);
         /* Address keys ("Vlan1000|192.168.0.1/21") are handled by
            process_interface_state_notification(); only the VLAN's routing context is here. */
         if (key.rfind("Vlan", 0) != 0 || key.find('|') != std::string::npos) {
             continue;
         }

         std::string vlan = key;
         std::string vrf;
         for (auto &fv : kfvFieldsValues(entry)) {
             if (fvField(fv) == STATE_DB_INTF_VRF_FIELD) {
                 // STATE_DB publishes an empty value for default VRF.
                 vrf = fvValue(fv).empty() ? "default" : fvValue(fv);
                 break;
             }
         }

        //If the vlan is not configured in DHCPV4 table then skip the entry.
        if (vlans_copy.find(vlan) == vlans_copy.end()) {
            continue;
        }

        if (!vrf.empty()) {
            std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
            std::string expected_vrf = get_vlan_vrf_from_config_db(config_db.get(), vlan);
            if (vrf != expected_vrf) {
                SWSS_LOG_WARN("[DHCPV4_RELAY] %s VRF is %s in STATE_DB but %s in CONFIG_DB, ignoring",
                              vlan.c_str(), vrf.c_str(), expected_vrf.c_str());
                continue;
            }
        }

        vlan_interface_config *msg = nullptr;
        try {
            msg = new vlan_interface_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }
        msg->vlan = vlan;
        msg->vrf = vrf;

        event_config event;
        event.type = DHCPv4_RELAY_VLAN_INTERFACE_UPDATE;
        event.msg = static_cast<void *>(msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send vlan interface update for vlan %s", vlan.c_str());
            delete msg;
        }

     }
}

/**
 * @brief Processes the dhcp_server table entry to form the dhcp_relay config.
 *
 * This method iterates over a deque of dhcp_server configuration entries, parses each entry,
 * If the operation is "SET" then based on the "state" value it will proceed entry,
 * it will adds the vlan and server IP to for the relay_config and send the event to main thread.
 * If the server IP is not updated then it will get the entry from DB and fill it.
 * related as it is the new configuration of the IP.
 * If the Vlan is not present in the VLAN table then it will not send the config event to main thread.
 * If the operation is "DEL" then it will send the delete entry event to the main thread.
 *
 * The method will handle the updating the vlan cache entries and  also logs relevant information
 * and errors using syslog.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing dhcp_server table notifications.
 */
void DHCPMgr::process_dhcp_server_ipv4_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
    swss::Table vlan_tbl(config_db.get(), "VLAN");

    for (auto &entry : entries) {
        std::string vlan = kfvKey(entry);
        std::string operation = kfvOp(entry);

       	relay_config *relay_msg = nullptr;
        try {
            relay_msg = new relay_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

        relay_msg->vlan = vlan;

        if (operation == "SET") {
            std::string state;
            for (auto &fv : kfvFieldsValues(entry)) {
                 if (fvField(fv) == STATE_FIELD) {
                     state = fvValue(fv);
                     break;
                 }
            }

            if (state == "enabled") {
              std::string server_ip;
              {
                  std::lock_guard<std::mutex> lk(m_config_mutex);
                  server_ip = global_dhcp_server_ip;
              }
              if (server_ip.empty()) {
                  std::shared_ptr<swss::DBConnector> state_db_ptr = std::make_shared<swss::DBConnector>("STATE_DB", 0);
                  swss::Table ip_tbl(state_db_ptr.get(), "DHCP_SERVER_IPV4_SERVER_IP");

                  std::string ip;
                  ip_tbl.hget("eth0", "ip", ip);
                  if (!ip.empty()) {
                     {
                         std::lock_guard<std::mutex> lk(m_config_mutex);
                         global_dhcp_server_ip = ip;
                         server_ip = ip;
                     }
                     SWSS_LOG_INFO("[DHCPV4_RELAY] Fetched DHCPv4 server IP from STATE_DB: %s", ip.c_str());
                  } else {
                     SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to get DHCPv4 server IP from STATE_DB");
                     delete relay_msg;
                     continue;
                  }
              }
              relay_msg->is_add = true;
              relay_msg->servers.push_back(server_ip);
              relay_msg->vrf = "default";
            } else if (state == "disabled") {
		relay_msg->is_add = false; //In case of modify in state field need to delete the entry
	    }
        } else {
	    relay_msg->is_add = false;
	}

	// Update the vlan cache entry
	if (relay_msg->is_add) {
	    vlans_copy[relay_msg->vlan] = *relay_msg;
	    resolve_addresses(*relay_msg);
	} else {
            vlans_copy.erase(relay_msg->vlan);
	}

	/*Validation to check vlan is present in VLAN table or not */
	/*If its a smartswitch, we are checking midplane_bridge details */
	std::string value;
        if ((!vlan_tbl.hget(vlan, "vlanid", value))
              && (!m_config.is_SmartSwitch || (!m_config.midplane_bridge.empty() && m_config.midplane_bridge != vlan))) {
            delete relay_msg;
            continue;
        }

	event_config event;
        event.type = DHCPv4_SERVER_RELAY_CONFIG_UPDATE;
        event.msg = static_cast<void *>(relay_msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send vlan table update for VLAN %s", vlan.c_str());
            delete relay_msg;
        }
    }
}

/**
 * @brief Processes the vlan table entry.
 *
 * This method iterates over a deque of vlan configuration entries, parses each entry,
 * If any dhcp_relay/dhcp_server entry exists in the vlan cache list then based on the
 *  operation "SET" or "DEL" it will send the update event to main thread to process that entry.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing vlan table notifications.
 */
void DHCPMgr::process_vlan_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        std::string vlan = kfvKey(entry);
        std::string operation = kfvOp(entry);

        //If the vlan is not configured in DHCPV4 table then skip the entry.
	if (vlans_copy.find(vlan) == vlans_copy.end()) {
            continue;
	}

        relay_config *relay_msg = nullptr;
        try {
            relay_msg = new relay_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

	relay_msg->vlan = vlan;

	if (operation == "SET") {
           *relay_msg = vlans_copy[relay_msg->vlan];
           relay_msg->is_add = true;
           resolve_addresses(*relay_msg);
	} else {
           relay_msg->is_add = false;
        }

        event_config event;
	if (feature_dhcp_server_enabled) {
            event.type = DHCPv4_SERVER_RELAY_CONFIG_UPDATE;
	} else {
            event.type = DHCPv4_RELAY_CONFIG_UPDATE;
	}
        event.msg = static_cast<void *>(relay_msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send vlan update event for vlan %s", vlan.c_str());
            delete relay_msg;
        }
    }
}

void DHCPMgr::process_port_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
     for (auto &entry : entries) {
        std::string interface = kfvKey(entry);
        std::string operation = kfvOp(entry);
        std::vector<swss::FieldValueTuple> fv = kfvFieldsValues(entry);
        port_config *port_msg = nullptr;
        try {
            port_msg = new port_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

        port_msg->phy_interface = interface;
        if (operation == "SET") {
            port_msg->is_add = true;
             for (auto &fv : kfvFieldsValues(entry)) {
                 if (fvField(fv) == "alias") {
                     port_msg->alias = fvValue(fv);
                     break;
                 } else if (fvField(fv) == "midplane_interface") {
                     port_msg->alias = fvValue(fv);
                     break;
                 }
            }
        } else {
            port_msg->is_add = false;
        }

        event_config event;
        event.type = DHCPv4_RELAY_PORT_UPDATE;
        event.msg = static_cast<void *>(port_msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send port table update for interface %s", interface.c_str());
            delete port_msg;
        }
     }
}

/**
 * @brief Translate VXLAN_TUNNEL_MAP CONFIG_DB events into VXLAN_NETDEV_UPDATE
 *        events on config_pipe.
 *
 * The kernel netdev name is "<tunnel_name>-<vlan_numeric_id>", derived from
 * the row key ("<tunnel>|<mapname>") and the row's "vlan" field ("Vlan<id>").
 *
 * On DEL, SubscriberStateTable delivers no field values (the row is already
 * gone from CONFIG_DB), so vxlan_tunnel_map_netdev_cache holds the netdev
 * name from the prior SET to allow eviction.
 */
void DHCPMgr::process_vxlan_tunnel_map_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    static const std::string kVlanPrefix = "Vlan";

    for (auto &entry : entries) {
        const std::string &key = kfvKey(entry);
        const std::string &operation = kfvOp(entry);
        bool is_add = (operation == "SET");

        std::string netdev_name;
        if (is_add) {
            auto bar = key.find('|');
            if (bar == std::string::npos || bar == 0 || bar == key.size() - 1) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] Skipping malformed VXLAN_TUNNEL_MAP key '%s'",
                              key.c_str());
                continue;
            }
            std::string tunnel_name = key.substr(0, bar);

            std::string vlan_field;
            for (const auto &fv : kfvFieldsValues(entry)) {
                if (fvField(fv) == "vlan") {
                    vlan_field = fvValue(fv);
                    break;
                }
            }
            if (vlan_field.size() <= kVlanPrefix.size() ||
                vlan_field.compare(0, kVlanPrefix.size(), kVlanPrefix) != 0) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] VXLAN_TUNNEL_MAP '%s' has unexpected vlan '%s'",
                              key.c_str(), vlan_field.c_str());
                continue;
            }
            std::string vlan_id = vlan_field.substr(kVlanPrefix.size());
            if (!std::all_of(vlan_id.begin(), vlan_id.end(), ::isdigit)) {
                SWSS_LOG_INFO("[DHCPV4_RELAY] VXLAN_TUNNEL_MAP '%s' non-numeric vlan id '%s'",
                              key.c_str(), vlan_id.c_str());
                continue;
            }
            netdev_name = tunnel_name + "-" + vlan_id;
            vxlan_tunnel_map_netdev_cache[key] = netdev_name;
        } else {
            auto it = vxlan_tunnel_map_netdev_cache.find(key);
            if (it == vxlan_tunnel_map_netdev_cache.end()) {
                continue;
            }
            netdev_name = it->second;
            vxlan_tunnel_map_netdev_cache.erase(it);
        }

        vxlan_tunnel_config *msg = nullptr;
        try {
            msg = new vxlan_tunnel_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }
        msg->netdev_name = netdev_name;
        msg->is_add = is_add;

        event_config event;
        event.type = DHCPv4_RELAY_VXLAN_TUNNEL_UPDATE;
        event.msg = static_cast<void *>(msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to send VXLAN netdev update for %s",
                           netdev_name.c_str());
            delete msg;
        }
    }
}

/**
 * @code                void DHCPMgr::stop_db_updates();
 *
 * @brief               Method to stop thread which will be listening to the DB updates..
 *
 * @return              none
 */

void DHCPMgr::stop_db_updates() {
    stop_thread = true;
    if (config_listener_thread.joinable()) {
        config_listener_thread.join();
    }
}

/**
 * @code                DHCPMgr::~DHCPMgr()
 *
 * @brief               Destructor.
 *
 * @return              none
 */
DHCPMgr::~DHCPMgr() {
    stop_db_updates();
}
