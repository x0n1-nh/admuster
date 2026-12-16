package model

import "time"

// ProtectionState is the verdict of the startup protection check.
type ProtectionState string

const (
	// ProtectionActive: at least one product reports real-time protection on.
	ProtectionActive ProtectionState = "active"
	// ProtectionInactive: every query answered, and no product is on.
	ProtectionInactive ProtectionState = "inactive"
	// ProtectionUnknown: a query failed or an answer could not be interpreted.
	// It is treated like active.
	ProtectionUnknown ProtectionState = "unknown"
)

// ProtectionProduct is one antivirus product registered with Windows Security
// Center. Realtime is "on", "off" or "unknown"; Signatures is "current",
// "stale" or "unknown".
type ProtectionProduct struct {
	Name         string  `json:"name"`
	ProductState *uint32 `json:"product_state,omitempty"` // raw value, as read
	Realtime     string  `json:"realtime"`
	Signatures   string  `json:"signatures"`
}

// DefenderState is what Get-MpComputerStatus reported. Module is "present",
// "absent" or "unknown"; the other fields are "true", "false" or "unknown".
type DefenderState struct {
	Module           string `json:"module"`
	RealtimeEnabled  string `json:"realtime_protection_enabled"`
	AntivirusEnabled string `json:"antivirus_enabled"`
	TamperProtected  string `json:"tamper_protected"`
}

// ProtectionOverride records that the operator chose to continue although
// protection was active or unknown.
type ProtectionOverride struct {
	Method string    `json:"method"` // "typed-confirmation" or "--protection-ack"
	At     time.Time `json:"at"`
	Phrase string    `json:"phrase,omitempty"` // what was typed
}

// ProtectionRecord is the protection state read at one program start.
type ProtectionRecord struct {
	CheckedAt time.Time           `json:"checked_at"`
	State     ProtectionState     `json:"state"`
	Products  []ProtectionProduct `json:"products"`
	Defender  DefenderState       `json:"defender"`
	Errors    []string            `json:"errors,omitempty"`
	DemoMode  bool                `json:"demo_mode,omitempty"`
	Override  *ProtectionOverride `json:"override,omitempty"`
}

// ProtectionSession is the record of one program start, as kept in a campaign:
// Actions lists what that start did with the campaign.
type ProtectionSession struct {
	ProtectionRecord
	Actions []string `json:"actions"`
}

// ProtectionOverridden reports whether any session that touched the campaign
// was started with an override.
func (c *Campaign) ProtectionOverridden() bool {
	for _, s := range c.Protection {
		if s.Override != nil {
			return true
		}
	}
	return false
}
