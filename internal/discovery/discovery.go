package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"syscall"
	"time"

	"mims/internal/peer"
)

const Probe = "MIMS_DISCOVER_V1"

type response struct {
	Proto       string `json:"proto"`
	User        string `json:"user"`
	DeviceID    string `json:"device_id"`
	TCPPort     int    `json:"tcp_port"`
	UIPort      int    `json:"ui_port"`
	Fingerprint string `json:"fingerprint"`
	PubKeyB64   string `json:"pubkey_b64"`
	TS          int64  `json:"ts"`
}

func listenPacketReuse(port int) (net.PacketConn, error) {
	addr := fmt.Sprintf(":%d", port)
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var ctrlErr error
			err := c.Control(func(fd uintptr) {
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); e != nil {
					ctrlErr = e
					return
				}
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
			})
			if err != nil {
				return err
			}
			return ctrlErr
		},
	}
	return lc.ListenPacket(context.Background(), "udp4", addr)
}

func RunResponder(ctx context.Context, user, fingerprint, pubKeyB64 string, discoveryPort, tcpPort, uiPort int) error {
	conn, err := listenPacketReuse(discoveryPort)
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if string(buf[:n]) != Probe {
			continue
		}
		resp := response{
			Proto:       Probe,
			User:        user,
			DeviceID:    fingerprint,
			TCPPort:     tcpPort,
			UIPort:      uiPort,
			Fingerprint: fingerprint,
			PubKeyB64:   pubKeyB64,
			TS:          time.Now().Unix(),
		}
		b, _ := json.Marshal(resp)
		_, _ = conn.WriteTo(b, addr)
	}
}

func broadcastTargets(port int) []*net.UDPAddr {
	targets := map[string]*net.UDPAddr{}
	addTarget := func(ip net.IP) {
		k := ip.String()
		targets[k] = &net.UDPAddr{IP: ip, Port: port}
	}
	addTarget(net.IPv4(255, 255, 255, 255))
	ifs, _ := net.Interfaces()
	for _, iface := range ifs {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil || ipnet.Mask == nil {
				continue
			}
			ip4 := ipnet.IP.To4()
			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^ipnet.Mask[i]
			}
			addTarget(bcast)
		}
	}
	out := make([]*net.UDPAddr, 0, len(targets))
	for _, t := range targets {
		out = append(out, t)
	}
	return out
}

func ProbePeers(discoveryPort int, timeout time.Duration) ([]peer.DiscoveredPeer, error) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if udp, ok := conn.(*net.UDPConn); ok {
		_ = udp.SetWriteBuffer(64 * 1024)
		_ = udp.SetReadBuffer(64 * 1024)
		_ = udp.SetDeadline(time.Now().Add(timeout))
	}
	for _, t := range broadcastTargets(discoveryPort) {
		_, _ = conn.WriteTo([]byte(Probe), t)
	}

	seen := map[string]peer.DiscoveredPeer{}
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			return nil, err
		}
		var r response
		if err := json.Unmarshal(buf[:n], &r); err != nil {
			continue
		}
		if r.Proto != Probe || r.Fingerprint == "" {
			continue
		}
		host, _, _ := net.SplitHostPort(addr.String())
		now := time.Now().Unix()
		d := peer.DiscoveredPeer{
			User:        r.User,
			IP:          host,
			DeviceID:    r.DeviceID,
			TCPPort:     r.TCPPort,
			UIPort:      r.UIPort,
			Fingerprint: r.Fingerprint,
			PubKeyB64:   r.PubKeyB64,
			TS:          r.TS,
			LastSeen:    now,
		}
		cur, ok := seen[d.Fingerprint]
		if !ok || d.TS >= cur.TS {
			seen[d.Fingerprint] = d
		}
	}
	out := make([]peer.DiscoveredPeer, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}
