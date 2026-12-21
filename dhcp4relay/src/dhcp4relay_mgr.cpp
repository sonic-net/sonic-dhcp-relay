#include "dhcp4relay_mgr.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <memory>
#include <sstream>
constexpr auto DEFAULT_TIMEOUT_MSEC = 1000;

std::unordered_map<std::string, relay_config> vlans_copy;

// Source-interface IP events can arrive before the matching relay config.
static std::unordered_map<std::string, sockaddr_in> intf_to_addr_cache;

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
    config_listener_thread_ = std::thread(&DHCPMgr::handle_swss_notification, this);
}

/**
 * @brief Handles SWSS (Sonic Warehouse State Service) notifications for DHCPv4 relay manager.
 *
 * This method listens for configuration changes in various tables within the CONFIG_DB,
 * such as DHCPV4_RELAY, INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE,
 * VLAN_MEMBER, PORTCHANNEL_MEMBER, and DEVICE_METADATA.
 * It uses a select loop to wait for notifications from these tables and processes them accordingly.
 *
 * The function continues to run until the `stop_thread` flag is set. For each notification,
 * it determines the source table and invokes the appropriate handler to process the entries.
 * Errors and unknown return values from the select operation are logged.
 *
 * Tables monitored:
 * - DHCPV4_RELAY: Triggers relay notification processing.
 * - INTERFACE, LOOPBACK_INTERFACE, PORTCHANNEL_INTERFACE: Triggers interface notification processing.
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

    std::deque<swss::KeyOpFieldsValuesTuple> entries;
    swss::Select swss_select;
    swss_select.addSelectable(config_db_relaymgr_table_ptr.get());
    swss_select.addSelectable(&config_db_interface_table);
    swss_select.addSelectable(&config_db_loopback_table);
    swss_select.addSelectable(&config_db_portchannel_table);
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
     * before mux filtering is applied. The main thread predrains the
     * snapshots before arming pkt_in_callback.
     */
    {
        std::deque<swss::KeyOpFieldsValuesTuple> initial_entries;
        config_db_device_metadata_table.pops(initial_entries);
        process_device_metadata_notification(initial_entries);

        initial_entries.clear();
        state_db_mux_cable_table.pops(initial_entries);
        process_mux_cable_notification(initial_entries);

        initial_entries.clear();
        config_db_relaymgr_table_ptr->pops(initial_entries);
        if (!initial_entries.empty()) {
            SWSS_LOG_INFO("[DHCPV4_RELAY] Loading initial DHCPV4_RELAY snapshot: %zu entries",
                   initial_entries.size());
            process_relay_notification(initial_entries);
        } else {
            SWSS_LOG_INFO("[DHCPV4_RELAY] No DHCPV4_RELAY entries present at startup");
        }

        // Drain interface snapshots before barrier to apply cached source_interface IPs.
        std::deque<swss::KeyOpFieldsValuesTuple> intf_entries;
        config_db_loopback_table.pops(intf_entries);
        if (!intf_entries.empty()) {
            process_interface_notification(intf_entries);
        }
        intf_entries.clear();
        config_db_interface_table.pops(intf_entries);
        if (!intf_entries.empty()) {
            process_interface_notification(intf_entries);
        }
        intf_entries.clear();
        config_db_portchannel_table.pops(intf_entries);
        if (!intf_entries.empty()) {
            process_interface_notification(intf_entries);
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

        entries.clear();
        /* Always pops() whatever selectable fired so its keyspace-event buffer
           drains, then gate processing on feature_dhcp_server_enabled. Leaving a
           feature-gated selectable undrained keeps hasCachedData() true, which
           makes swss::Select re-queue it and spin at 100% CPU. */
        if (config_db_relaymgr_table_ptr && selectable == config_db_relaymgr_table_ptr.get()) {
            config_db_relaymgr_table_ptr->pops(entries);
            if (!feature_dhcp_server_enabled) {
                process_relay_notification(entries);
                if (!entries.empty()) {
                    // Keep replay scoped to this DHCPV4_RELAY batch.
                    dispatch_source_intf_from_cache(entries);
                }
            }
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_interface_table)) {
            config_db_interface_table.pops(entries);
            if (!feature_dhcp_server_enabled) {
                process_interface_notification(entries);
            }
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_loopback_table)) {
            config_db_loopback_table.pops(entries);
            if (!feature_dhcp_server_enabled) {
                process_interface_notification(entries);
            }
        } else if (selectable == static_cast<swss::Selectable *>(&config_db_portchannel_table)) {
            config_db_portchannel_table.pops(entries);
            if (!feature_dhcp_server_enabled) {
                process_interface_notification(entries);
            }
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
        std::shared_ptr<swss::DBConnector> config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
        swss::Table midplane_tbl(config_db.get(), "MID_PLANE_BRIDGE");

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

            if (subtype_value == "SmartSwitch") {
                new_config.is_SmartSwitch = true;
                std::string bridge_name;
                bool ok = midplane_tbl.hget("GLOBAL", "bridge", bridge_name);
                if (ok) {
                    new_config.midplane_bridge = bridge_name;
                } else {
                    SWSS_LOG_ERROR("Failed to read midplane bridge name");
                }
            } else {
                new_config.is_SmartSwitch = false;
            }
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
        {
            std::lock_guard<std::mutex> lk(m_config_mutex);
            m_config = std::move(new_config);
        }

        /* Publish the DualToR update only after m_config is committed, so the
         * main thread's prepare_relay_interface_config() observes the fresh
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
        }
    }
}

/**
 * @brief Processes interface notifications and updates DHCP relay configuration accordingly.
 *
 * This method iterates over a deque of interface notification entries, each containing
 * a key, operation, and associated values. For each entry, it parses the interface name
 * and IP address, checks if the interface is configured as a DHCP relay source interface,
 * and prepares a relay configuration update event. Depending on the operation ("SET" or "DEL"),
 * it sets up the relay configuration to add or remove the interface. The configuration update
 * event is then written to a pipe for further processing.
 *
 * Memory allocation failures and invalid IP addresses are logged as errors.
 *
 * @param entries A deque of KeyOpFieldsValuesTuple objects representing interface notifications.
 */
void DHCPMgr::process_interface_notification(std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    for (auto &entry : entries) {
        std::string key = kfvKey(entry);
        std::string operation = kfvOp(entry);

        size_t found = key.find("|");

        std::string intf_name;
        std::string ip_with_mask;
        std::string ip;
        if (found != std::string::npos) {
            intf_name = key.substr(0, found);
            ip_with_mask = key.substr(found + 1);
            ip = ip_with_mask.substr(0, ip_with_mask.find('/'));
        } else {
            continue;
        }

        if (ip.find(':') == std::string::npos) {
            if (operation == "SET") {
                sockaddr_in tmp{};
                if (inet_pton(AF_INET, ip.c_str(), &tmp.sin_addr) == 1) {
                    tmp.sin_family = AF_INET;
                    intf_to_addr_cache[intf_name] = tmp;
                }
            } else if (operation == "DEL") {
                intf_to_addr_cache.erase(intf_name);
            }
        }

        // Check the source interface is configured in dhcp relay config.
        for (auto &vlan : vlans_copy) {
            if (vlan.second.source_interface == intf_name) {
                relay_config *relay_msg = nullptr;
                try {
                    relay_msg = new relay_config();
                } catch (const std::bad_alloc &e) {
                    SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
                    return;
                }

                relay_msg->vlan = vlan.second.vlan;
                if (operation == "SET") {
                    relay_msg->is_add = true;
                    if (inet_pton(AF_INET, ip.c_str(), &relay_msg->src_intf_sel_addr.sin_addr) != 1) {
                        SWSS_LOG_ERROR("[DHCPV4_RELAY] Invalid IP address");
                        delete relay_msg;
                        return;
                    }

                    relay_msg->src_intf_sel_addr.sin_family = AF_INET;
                } else if (operation == "DEL") {
                    relay_msg->is_add = false;
                }

                event_config event;
                event.type = DHCPv4_RELAY_INTERFACE_UPDATE;
                event.msg = static_cast<void *>(relay_msg);
                // Write the pointer address to the pipe
                if (write(config_pipe[1], &event, sizeof(event)) == -1) {
                    SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write to config update pipe: %s", strerror(errno));
                    delete relay_msg;
                }
            }
        }
    }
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

void DHCPMgr::dispatch_source_intf_from_cache(const std::deque<swss::KeyOpFieldsValuesTuple> &entries) {
    if (entries.empty() || intf_to_addr_cache.empty()) {
        return;
    }

    for (const auto &entry : entries) {
        if (kfvOp(entry) != "SET") {
            continue;
        }

        auto vlan_entry = vlans_copy.find(kfvKey(entry));
        if (vlan_entry == vlans_copy.end()) {
            continue;
        }

        const std::string &intf = vlan_entry->second.source_interface;
        if (intf.empty()) {
            continue;
        }

        auto it = intf_to_addr_cache.find(intf);
        if (it == intf_to_addr_cache.end()) {
            continue;
        }

        relay_config *relay_msg = nullptr;
        try {
            relay_msg = new relay_config();
        } catch (const std::bad_alloc &e) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Memory allocation failed: %s", e.what());
            return;
        }

        relay_msg->vlan = vlan_entry->second.vlan;
        relay_msg->is_add = true;
        relay_msg->src_intf_sel_addr = it->second;

        event_config event;
        event.type = DHCPv4_RELAY_INTERFACE_UPDATE;
        event.msg = static_cast<void *>(relay_msg);

        if (write(config_pipe[1], &event, sizeof(event)) == -1) {
            SWSS_LOG_ERROR("[DHCPV4_RELAY] Failed to write to config update pipe: %s",
                           strerror(errno));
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
         if (key.rfind("Vlan", 0) != 0) {
             continue;
         }

         size_t pos = key.find('|');
         std::string vlan;
         std::string vrf;
         if (pos == std::string::npos) {
             vlan = key;
             for (auto &fv : kfvFieldsValues(entry)) {
                 if (fvField(fv) == STATE_DB_INTF_VRF_FIELD) {
                     // STATE_DB publishes an empty value for default VRF.
                     vrf = fvValue(fv).empty() ? "default" : fvValue(fv);
                     break;
                 }
             }
         } else {
             vlan = key.substr(0, pos);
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
 * gone from CONFIG_DB), so vxlan_tunnel_map_netdev_cache_ holds the netdev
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
            vxlan_tunnel_map_netdev_cache_[key] = netdev_name;
        } else {
            auto it = vxlan_tunnel_map_netdev_cache_.find(key);
            if (it == vxlan_tunnel_map_netdev_cache_.end()) {
                continue;
            }
            netdev_name = it->second;
            vxlan_tunnel_map_netdev_cache_.erase(it);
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
    if (config_listener_thread_.joinable()) {
        config_listener_thread_.join();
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
