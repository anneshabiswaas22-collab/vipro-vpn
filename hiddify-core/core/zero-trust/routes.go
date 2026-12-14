package zerotrust

import (
	"net/netip"
	"regexp"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

var outboundTag = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// RouteRules builds a destination policy for individual resolved IPs. Pin one
// unzoned, unmapped IP at a time since sing-box can match any address in a
// multi-answer result. Bind tags to trusted outbounds and abort on error.
func (p Plan) RouteRules(tunnelTag, directTag string) ([]option.Rule, error) {
	if tunnelTag == directTag || !outboundTag.MatchString(tunnelTag) || !outboundTag.MatchString(directTag) {
		return nil, ErrInvalid
	}
	verified, err := p.verified()
	if err != nil {
		return nil, err
	}
	reject := option.RuleAction{
		Action:        C.RuleActionTypeReject,
		RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault},
	}
	rules := make([]option.Rule, 0, len(verified.Rules)+1)
	for _, rule := range verified.Rules {
		action := reject
		if rule.Action == "tunnel" || rule.Action == "direct" {
			tag := tunnelTag
			if rule.Action == "direct" {
				tag = directTag
			}
			action = option.RuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{Outbound: tag},
			}
		}
		prefix := badoption.Prefixable(netip.MustParsePrefix(rule.CIDR))
		rules = append(rules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{IPCIDR: []*badoption.Prefixable{&prefix}},
				RuleAction:     action,
			},
		})
	}
	return append(rules, option.Rule{
		Type:           C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{RuleAction: reject},
	}), nil
}
