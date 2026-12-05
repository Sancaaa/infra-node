package ansible

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func yamlKey(k string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}
}

func yamlPlain(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func yamlQuoted(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: v}
}

func yamlText(v string) *yaml.Node {
	norm := strings.ReplaceAll(v, "\r\n", "\n")
	if !strings.Contains(norm, "\n") {
		return yamlQuoted(norm)
	}
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.LiteralStyle, Value: norm}
}

func yamlBool(b bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(b)}
}

func yamlInt(n int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(n)}
}

func yamlMap(kv ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Content: kv}
}

func yamlSeq(items ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Content: items}
}

func yamlFlowQuotedSeq(items []string) *yaml.Node {
	nodes := make([]*yaml.Node, len(items))
	for i, s := range items {
		nodes[i] = yamlQuoted(s)
	}
	return &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle, Content: nodes}
}

func yamlVarNode(v string) *yaml.Node {
	if intRe.MatchString(v) {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: v}
	}
	if v == "true" || v == "false" {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: v}
	}
	if name, ok := SecretRef(v); ok {
		return yamlQuoted("{{ " + SecretVar(name) + " }}")
	}
	return yamlQuoted(v)
}

func yamlParamNode(v any) *yaml.Node {
	switch t := v.(type) {
	case bool:
		return yamlBool(t)
	case int:
		return yamlInt(t)
	case string:
		if name, ok := SecretRef(t); ok {
			return yamlQuoted("{{ " + SecretVar(name) + " }}")
		}
		return yamlQuoted(t)
	case []string:
		return yamlFlowQuotedSeq(t)
	}
	return yamlQuoted(fmt.Sprint(v))
}

func yamlEncode(n *yaml.Node) string {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return ""
	}
	_ = enc.Close()
	return buf.String()
}
