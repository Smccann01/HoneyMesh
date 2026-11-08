package main

import (
	"log"
	"time"

	"honeymesh/internal/license"
)

func premiumFeaturesEnabled() bool {
	return license.PremiumEnabled()
}

func localEnforcementEnabled() bool {
	return license.CanEnforce()
}

func trustedNetworkSharingEnabled() bool {
	return premiumFeaturesEnabled() && config.TrustedNetworkSharingEnabled
}

func trustedMeshNetworkEnabled() bool {
	return premiumFeaturesEnabled() && config.TrustedMeshNetworkEnabled
}

func effectiveLicenseTier() string {
	if premiumFeaturesEnabled() {
		return license.TierPro
	}
	if localEnforcementEnabled() && license.Tier() == license.TierFirewall {
		return license.TierFirewall
	}
	return license.TierFree
}

func licenseDisplayName() string {
	if effectiveLicenseTier() == license.TierPro {
		return "Pro"
	}
	if effectiveLicenseTier() == license.TierFirewall {
		return "Firewall"
	}
	return "Community"
}

func syncLicenseConfigState() {
	changed := false
	tier := effectiveLicenseTier()
	if config.LicenseTier != tier {
		config.LicenseTier = tier
		changed = true
	}
	if !premiumFeaturesEnabled() && config.TrustedNetworkSharingEnabled {
		config.TrustedNetworkSharingEnabled = false
		changed = true
	}
	if !premiumFeaturesEnabled() && config.TrustedMeshNetworkEnabled {
		config.TrustedMeshNetworkEnabled = false
		changed = true
	}
	if changed {
		saveConfig()
	}
}

func setTrustedNetworkSharing(enabled bool) bool {
	if !premiumFeaturesEnabled() {
		enabled = false
	}
	if enabled && exchangeConfigured() {
		config.Exchange.Enabled = true
	}
	if config.TrustedNetworkSharingEnabled == enabled {
		return false
	}
	config.TrustedNetworkSharingEnabled = enabled
	saveConfig()
	return true
}

func setTrustedMeshNetwork(enabled bool) bool {
	if !premiumFeaturesEnabled() {
		enabled = false
	}
	if config.TrustedMeshNetworkEnabled == enabled {
		applyTrustedMeshNetworkState()
		return false
	}
	config.TrustedMeshNetworkEnabled = enabled
	saveConfig()
	applyTrustedMeshNetworkState()
	return true
}

func applyTrustedMeshNetworkState() {
	if trustedMeshNetworkEnabled() {
		if scp != nil {
			for _, peer := range config.Mesh.Peers {
				if peer == "" {
					continue
				}
				go scp.ConnectToPeer(peer)
			}
		}
		return
	}

	clearRemoteNetworkState()
}

func clearRemoteNetworkState() {
	remoteBanMu.Lock()
	remoteBanCache = make(map[string]time.Time, 4096)
	remoteBanSources = make(map[string]map[string]struct{}, 4096)
	remoteBanMu.Unlock()
	if scp != nil {
		scp.ClearPeerState()
	}
	broadcastBans()
	broadcastPeers()
}

func handleLicenseRuntimeStateChange() {
	if !localEnforcementEnabled() && Mode() != ModeTest {
		if err := SetMode(ModeTest); err != nil {
			log.Printf("[LICENSE] could not return to TEST after entitlement loss: %v", err)
		}
	}
	if !premiumFeaturesEnabled() {
		if config.TrustedNetworkSharingEnabled {
			log.Printf("[LICENSE] Pro inactive; disabling NetTools Cloud Sharing")
		}
		if config.TrustedMeshNetworkEnabled {
			log.Printf("[LICENSE] Pro inactive; disabling Trusted Mesh Networks")
		}
		config.TrustedNetworkSharingEnabled = false
		config.TrustedMeshNetworkEnabled = false
	}
	syncLicenseConfigState()
	applyTrustedMeshNetworkState()
}
