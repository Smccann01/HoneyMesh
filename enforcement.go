package main

import (
	"encoding/binary"
	"log"
	"net"

	"github.com/cilium/ebpf/link"
)

// ─────────────────────────────────────────────
// INTERFACE MODE CONTROL (SINGLE SOURCE OF TRUTH)
// ─────────────────────────────────────────────

func applyInterfaceMode(ifName string, mode IfaceMode) {
	switch mode {

	case IfaceOff:
		if l, ok := xdpLinks[ifName]; ok {
			l.Close()
			delete(xdpLinks, ifName)
			log.Printf("[XDP] Detached from %s", ifName)
		}
		SetIfaceMode(ifName, IfaceOff)

	case IfaceMonitor, IfaceEnforce:
		iface, err := net.InterfaceByName(ifName)
		if err != nil {
			log.Printf("[XDP] Interface not found: %s", ifName)
			return
		}

		// prevent duplicate attach
		if _, exists := xdpLinks[ifName]; exists {
			SetIfaceMode(ifName, mode)
			return
		}

		l, err := link.AttachXDP(link.XDPOptions{
			Program:   bpfObjs.XdpProgFunc,
			Interface: iface.Index,
			Flags:     link.XDPGenericMode,
		})
		if err != nil {
			log.Printf("[XDP] Attach failed on %s: %v", ifName, err)
			return
		}

		xdpLinks[ifName] = l
		SetIfaceMode(ifName, mode)

		log.Printf("[XDP] Attached to %s (%s)", ifName, mode)
	}
}

// ─────────────────────────────────────────────
// FIREWALL DETACH
// ─────────────────────────────────────────────

func detachFirewall() {
	for iface, l := range xdpLinks {
		l.Close()
		delete(xdpLinks, iface)
	}
	log.Println("[XDP] Firewall fully detached")
}

// ─────────────────────────────────────────────
// BAN / UNBAN (IPv4 + IPv6)
// ─────────────────────────────────────────────

func banIP(ipStr string) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return
	}

	// IPv4
	if ip4 := ip.To4(); ip4 != nil {
		if bpfObjs.BanMap == nil {
			return
		}
		key := binary.BigEndian.Uint32(ip4)
		if err := bpfObjs.BanMap.Put(key, uint8(1)); err != nil {
			log.Printf("[BAN] IPv4 insert failed for %s: %v", ipStr, err)
		}
		return
	}

	// IPv6
	var key [16]byte
	copy(key[:], ip.To16())
	if bpfObjs.BanMapV6 == nil {
		return
	}
	if err := bpfObjs.BanMapV6.Put(key, uint8(1)); err != nil {
		log.Printf("[BAN] IPv6 insert failed for %s: %v", ipStr, err)
	}
}

func unbanIP(ipStr string) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return
	}

	if ip4 := ip.To4(); ip4 != nil {
		if bpfObjs.BanMap == nil {
			return
		}
		key := binary.BigEndian.Uint32(ip4)
		_ = bpfObjs.BanMap.Delete(key)
		return
	}

	var key [16]byte
	copy(key[:], ip.To16())
	if bpfObjs.BanMapV6 == nil {
		return
	}
	_ = bpfObjs.BanMapV6.Delete(key)
}

func applyRemoteBanKernelOnly(ip string) {
	banIP(ip)
}

// ─────────────────────────────────────────────
// WHITELIST → LPM TRIE
// ─────────────────────────────────────────────

type lpmKey struct {
	PrefixLen uint32
	IP        uint32
}

type lpmKey6 struct {
	PrefixLen uint32
	IP        [16]byte
}

func syncWhitelist() {
	count := 0
	count6 := 0

	for _, cidr := range config.Security.Whitelist {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}

		ip4 := ipNet.IP.To4()
		if ip4 != nil {
			ones, _ := ipNet.Mask.Size()

			key := lpmKey{
				PrefixLen: uint32(ones),
				IP:        binary.BigEndian.Uint32(ip4),
			}

			if err := bpfObjs.WhitelistCidr.Put(key, uint8(1)); err != nil {
				log.Printf("[WHITELIST] Failed to insert %s: %v", cidr, err)
				continue
			}

			count++
			continue
		}

		ip6 := ipNet.IP.To16()
		if ip6 == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		var key6 lpmKey6
		key6.PrefixLen = uint32(ones)
		copy(key6.IP[:], ip6)
		if err := bpfObjs.WhitelistCidrV6.Put(key6, uint8(1)); err != nil {
			log.Printf("[WHITELIST] Failed to insert %s: %v", cidr, err)
			continue
		}
		count6++
	}

	log.Printf("[WHITELIST] Synced %d IPv4 and %d IPv6 CIDRs into kernel LPM trie", count, count6)
}
