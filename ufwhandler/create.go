package ufwhandler

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/docker/docker/api/types/container"
)

type requestedRule struct {
	address string
	family  int
	port    string
	comment string
}

type publishedPort struct {
	port  string
	proto string
}

// DesiredRules constructs a complete, deterministic snapshot without modifying
// the firewall. Invalid inspection data invalidates the entire snapshot so
// callers never remove working rules using incomplete discovery.
func DesiredRules(containers []container.InspectResponse) ([]Rule, error) {
	rules := make(map[string]Rule)
	for index, inspected := range containers {
		if inspected.ContainerJSONBase == nil || inspected.State == nil {
			return nil, fmt.Errorf("container inspection %d has no identity or state", index)
		}
		if !inspected.State.Running || inspected.State.Restarting || inspected.State.Dead || inspected.State.Status == "restarting" {
			continue
		}
		if inspected.Config == nil {
			return nil, fmt.Errorf("running container %q has no configuration", inspected.ID)
		}
		managed := strings.TrimSpace(inspected.Config.Labels["UFW_MANAGED"])
		if managed == "" || strings.EqualFold(managed, "false") {
			continue
		}
		if !strings.EqualFold(managed, "true") {
			return nil, fmt.Errorf("container %q: UFW_MANAGED must be TRUE or FALSE (got %q)", inspected.Name, managed)
		}
		containerRules, err := desiredContainerRules(inspected)
		if err != nil {
			return nil, fmt.Errorf("container %q: %w", inspected.Name, err)
		}
		for _, rule := range containerRules {
			normalized, err := NormalizeRule(rule)
			if err != nil {
				return nil, fmt.Errorf("container %q: %w", inspected.Name, err)
			}
			// UFW updates the comment of an existing identical selector. Keep
			// one stable comment when labels describe the same match twice.
			key := normalized.MatchKey()
			if previous, found := rules[key]; !found || normalized.Comment < previous.Comment {
				rules[key] = normalized
			}
		}
	}
	result := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, rule)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key() < result[j].Key() })
	return result, nil
}

func desiredContainerRules(inspected container.InspectResponse) ([]Rule, error) {
	if !containerIDPattern.MatchString(inspected.ID) {
		return nil, fmt.Errorf("invalid container ID %q", inspected.ID)
	}
	name := strings.TrimPrefix(inspected.Name, "/")
	if !containerNamePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid container name %q", inspected.Name)
	}
	comment := "ufw-docker-automated:" + inspected.ID[:12] + " " + name
	if err := validateComment(comment); err != nil {
		return nil, err
	}
	addresses, err := containerAddresses(inspected)
	if err != nil {
		return nil, err
	}
	ports, err := containerPublishedPorts(inspected)
	if err != nil {
		return nil, err
	}
	labels := inspected.Config.Labels
	inbound, err := parseRequestedRules(labels["UFW_ALLOW_FROM"])
	if err != nil {
		return nil, fmt.Errorf("UFW_ALLOW_FROM: %w", err)
	}
	outbound, err := parseRequestedRules(labels["UFW_ALLOW_TO"])
	if err != nil {
		return nil, fmt.Errorf("UFW_ALLOW_TO: %w", err)
	}
	denyValue := strings.TrimSpace(labels["UFW_DENY_OUT"])
	denyOutbound := strings.EqualFold(denyValue, "true")
	if denyValue != "" && !denyOutbound && !strings.EqualFold(denyValue, "false") {
		return nil, fmt.Errorf("UFW_DENY_OUT must be TRUE or FALSE")
	}
	// Validate comments even when their explicit port is not published.
	for _, requested := range append(append([]requestedRule{}, inbound...), outbound...) {
		if err := validateComment(ruleComment(comment, requested.comment)); err != nil {
			return nil, err
		}
	}
	if len(inbound) == 0 {
		inbound = []requestedRule{{address: "any"}}
	}
	var result []Rule
	for _, address := range addresses {
		family := address.BitLen()
		for _, port := range ports {
			for _, requested := range inbound {
				if requested.family != 0 && requested.family != family || requested.port != "" && requested.port != port.port {
					continue
				}
				result = append(result, Rule{Action: "allow", From: requested.address, To: address.String(), Port: port.port, Proto: port.proto, Comment: ruleComment(comment, requested.comment)})
			}
		}
		if !denyOutbound {
			continue
		}
		for _, requested := range outbound {
			if requested.family == family {
				result = append(result, Rule{Action: "allow", From: address.String(), To: requested.address, Port: requested.port, Comment: ruleComment(comment, requested.comment)})
			}
		}
		result = append(result, Rule{Action: "deny", From: address.String(), To: "any", Comment: comment})
	}
	return result, nil
}

func ruleComment(base, requested string) string {
	if requested == "" {
		return base
	}
	return base + " " + requested
}

func parseRequestedRules(value string) ([]requestedRule, error) {
	for _, ch := range value {
		if unicode.IsControl(ch) || ch == '\'' {
			return nil, fmt.Errorf("label contains a control character or apostrophe")
		}
	}
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var result []requestedRule
	for _, entry := range strings.Split(value, ";") {
		parts := strings.SplitN(strings.TrimSpace(entry), "-", 3)
		address, family, err := normalizeAddress(parts[0], false)
		if err != nil {
			return nil, err
		}
		requested := requestedRule{address: address, family: family}
		if len(parts) > 1 {
			if parts[1] == "" {
				return nil, fmt.Errorf("empty port or comment in %q", entry)
			}
			digits := true
			for _, ch := range parts[1] {
				if ch < '0' || ch > '9' {
					digits = false
				}
			}
			if digits {
				requested.port, err = normalizePort(parts[1])
				if err != nil {
					return nil, err
				}
				if len(parts) == 3 {
					requested.comment = strings.TrimSpace(parts[2])
					if requested.comment == "" {
						return nil, fmt.Errorf("empty comment in %q", entry)
					}
				}
			} else {
				requested.comment = strings.TrimSpace(strings.Join(parts[1:], "-"))
				if requested.comment == "" {
					return nil, fmt.Errorf("empty comment in %q", entry)
				}
			}
		}
		result = append(result, requested)
	}
	return result, nil
}

func containerAddresses(inspected container.InspectResponse) ([]netip.Addr, error) {
	if inspected.HostConfig != nil {
		mode := inspected.HostConfig.NetworkMode
		if mode.IsHost() || mode.IsContainer() || mode.IsNone() {
			return nil, fmt.Errorf("network mode %q has no independently managed routed address", mode)
		}
	}
	if inspected.NetworkSettings == nil {
		return nil, fmt.Errorf("missing network settings")
	}
	addresses := make(map[netip.Addr]bool)
	add := func(value string, family int) error {
		if value == "" {
			return nil
		}
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" {
			return fmt.Errorf("invalid container address %q", value)
		}
		address = address.Unmap()
		if address.BitLen() != family || address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() {
			return fmt.Errorf("invalid container address %q", value)
		}
		addresses[address] = true
		return nil
	}
	for _, endpoint := range inspected.NetworkSettings.Networks {
		if endpoint == nil {
			continue
		}
		if err := add(endpoint.IPAddress, 32); err != nil {
			return nil, err
		}
		if err := add(endpoint.GlobalIPv6Address, 128); err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		if err := add(inspected.NetworkSettings.IPAddress, 32); err != nil {
			return nil, err
		}
		if err := add(inspected.NetworkSettings.GlobalIPv6Address, 128); err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("running managed container has no routed IP address")
	}
	result := make([]netip.Addr, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Less(result[j]) })
	return result, nil
}

func containerPublishedPorts(inspected container.InspectResponse) ([]publishedPort, error) {
	bindings := inspected.NetworkSettings.Ports
	if bindings == nil && inspected.HostConfig != nil {
		bindings = inspected.HostConfig.PortBindings
	}
	var result []publishedPort
	for port, mappings := range bindings {
		if len(mappings) == 0 {
			continue
		}
		publicBinding := false
		for _, binding := range mappings {
			if binding.HostIP == "" {
				publicBinding = true
				continue
			}
			address, err := netip.ParseAddr(binding.HostIP)
			if err != nil || address.Zone() != "" {
				return nil, fmt.Errorf("invalid published host address %q", binding.HostIP)
			}
			if !address.Unmap().IsLoopback() {
				publicBinding = true
			}
		}
		// Local-only publication must not grant general routed access. A
		// public host binding may proxy across address families, so its family
		// does not restrict the container destination family.
		if !publicBinding {
			continue
		}
		parts := strings.Split(string(port), "/")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid published port %q", port)
		}
		parsedPort, err := normalizePort(parts[0])
		if err != nil {
			return nil, err
		}
		proto := "tcp"
		if len(parts) == 2 {
			proto = parts[1]
		}
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("unsupported published port protocol %q", proto)
		}
		result = append(result, publishedPort{port: parsedPort, proto: proto})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].port != result[j].port {
			return result[i].port < result[j].port
		}
		return result[i].proto < result[j].proto
	})
	return result, nil
}
