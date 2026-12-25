package virtaxclient

import (
	"context"
	"strings"

	networkpb "github.com/kabirrajsingh/kiln/gen/virtax/control/network"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
)

// CreateNetwork creates a new Virtax virtual network.
func (c *Client) CreateNetwork(ctx context.Context, name string, labels map[string]string) (*machinemodelpb.Network, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.networkClient().Create(ctx, &networkpb.CreateRequest{
		Described: makeDescribed(name, labels, nil),
	})
}

// GetNetwork fetches a network by ID.
func (c *Client) GetNetwork(ctx context.Context, id string) (*machinemodelpb.Network, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.networkClient().Get(ctx, &networkpb.GetRequest{Network: id})
}

// ListNetworks lists all networks in the cluster.
func (c *Client) ListNetworks(ctx context.Context) ([]*machinemodelpb.Network, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	ans, err := c.networkClient().List(ctx, &networkpb.ListRequest{})
	if err != nil {
		return nil, err
	}
	return ans.GetNetworks(), nil
}

// RemoveNetwork deletes a network by ID.
func (c *Client) RemoveNetwork(ctx context.Context, id string) error {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	_, err := c.networkClient().Remove(ctx, &networkpb.RemoveRequest{Network: id})
	return err
}

// ZeroEgressNetDevice builds a NetDevice with explicit egress deny-all rules.
// If allowHostServiceIP is non-empty, an ACTION_ALLOW rule for <ip>/32 is placed
// FIRST so the guest can still reach the host service before the ACTION_DENY
// rule for 0.0.0.0/0 drops all other egress traffic.
func ZeroEgressNetDevice(name, networkID, ip, allowHostServiceIP string) *machinemodelpb.NetDevice {
	rules := make([]*machinemodelpb.Rule, 0, 2)
	if hostIP := strings.TrimSpace(allowHostServiceIP); hostIP != "" {
		cidr := hostIP
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}
		rules = append(rules, &machinemodelpb.Rule{
			Action: machinemodelpb.Rule_ACTION_ALLOW,
			To:     cidr,
		})
	}
	rules = append(rules, &machinemodelpb.Rule{
		Action: machinemodelpb.Rule_ACTION_DENY,
		To:     "0.0.0.0/0",
	})

	dev := &machinemodelpb.NetDevice{
		Name:    name,
		Network: networkID,
		Egress: &machinemodelpb.Egress{
			Egress: &machinemodelpb.Egress_Rules{
				Rules: &machinemodelpb.Rules{Rules: rules},
			},
		},
	}
	if addr := strings.TrimSpace(ip); addr != "" {
		dev.Address = &addr
	}
	return dev
}

// FullEgressNetDevice builds a NetDevice permitting all outbound egress traffic.
func FullEgressNetDevice(name, networkID, ip string) *machinemodelpb.NetDevice {
	dev := &machinemodelpb.NetDevice{
		Name:    name,
		Network: networkID,
		Egress: &machinemodelpb.Egress{
			Egress: &machinemodelpb.Egress_Everything{
				Everything: true,
			},
		},
	}
	if addr := strings.TrimSpace(ip); addr != "" {
		dev.Address = &addr
	}
	return dev
}
