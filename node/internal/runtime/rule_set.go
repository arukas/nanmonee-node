package runtime

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

var ruleSetTag = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func parseRemoteRuleSets(raw string, rules []outboundRule) ([]option.RuleSet, error) {
	required := make(map[string]bool)
	for _, rule := range rules {
		for _, tag := range rule.RuleSet {
			required[tag] = true
		}
	}
	if raw == "" && len(required) == 0 {
		return nil, nil
	}
	var definitions []struct {
		Type   string `json:"type"`
		Tag    string `json:"tag"`
		Format string `json:"format"`
		URL    string `json:"url"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&definitions); err != nil || definitions == nil ||
		decoder.Decode(new(any)) != io.EOF || len(definitions) != len(required) {
		return nil, fmt.Errorf("%w: rule-set definitions must match the referenced tags", ErrInvalidArgument)
	}
	sets := make([]option.RuleSet, 0, len(definitions))
	for _, value := range definitions {
		address, err := url.Parse(value.URL)
		if err != nil || address.Scheme != "https" || address.Hostname() == "" ||
			address.User != nil || strings.Contains(value.URL, "#") || len(value.URL) > 1024 ||
			!required[value.Tag] || value.Type != C.RuleSetTypeRemote || value.Format != C.RuleSetFormatBinary {
			return nil, fmt.Errorf("%w: invalid remote binary rule-set definition", ErrInvalidArgument)
		}
		delete(required, value.Tag)
		sets = append(sets, option.RuleSet{
			Type: value.Type, Tag: []string{value.Tag}, Format: value.Format,
			RemoteOptions: option.RemoteRuleSet{URL: value.URL},
		})
	}
	return sets, nil
}
