package ufwhandler

import (
	"bytes"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// decodeComposeYAML handles rendered output from Compose versions that ignore
// config --format json. It never reads source files or reimplements interpolation.
// Decoder errors can quote configuration secrets, so all errors returned here
// describe only the format or a known schema field.
func decodeComposeYAML(output []byte) (composeProject, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(output))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return composeProject{}, fmt.Errorf("invalid or empty YAML document")
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); err != io.EOF {
		return composeProject{}, fmt.Errorf("expected exactly one YAML document with no trailing content")
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return composeProject{}, fmt.Errorf("expected a YAML document containing a mapping")
	}
	root := document.Content[0]
	if err := validateComposeYAMLNode(root); err != nil {
		return composeProject{}, err
	}
	if root.Kind != yaml.MappingNode || root.Tag != "!!map" {
		return composeProject{}, fmt.Errorf("top-level YAML value must be a mapping")
	}
	services := composeYAMLField(root, "services")
	if services == nil {
		return composeProject{}, fmt.Errorf("YAML document has no services")
	}
	if services.Kind != yaml.MappingNode || services.Tag != "!!map" {
		return composeProject{}, fmt.Errorf("YAML services must be a mapping")
	}
	project := composeProject{Services: make(map[string]composeService, len(services.Content)/2)}
	for i := 0; i < len(services.Content); i += 2 {
		name, service := services.Content[i], services.Content[i+1]
		if service.Kind != yaml.MappingNode || service.Tag != "!!map" {
			return composeProject{}, fmt.Errorf("each YAML service must be a mapping")
		}
		parsedService := composeService{}
		labels := composeYAMLField(service, "labels")
		if labels != nil && !(labels.Kind == yaml.ScalarNode && labels.Tag == "!!null") {
			if labels.Kind != yaml.MappingNode || labels.Tag != "!!map" {
				return composeProject{}, fmt.Errorf("YAML labels must be a mapping or null")
			}
			parsedService.Labels = make(map[string]string, len(labels.Content)/2)
			for j := 0; j < len(labels.Content); j += 2 {
				key, value := labels.Content[j], labels.Content[j+1]
				if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
					return composeProject{}, fmt.Errorf("YAML label values must be strings")
				}
				parsedService.Labels[key.Value] = value.Value
			}
		}
		project.Services[name.Value] = parsedService
	}
	return project, nil
}

// Rendered Compose output consists of ordinary mappings with string keys. Check
// every node, including unrelated fields, so duplicate keys and YAML references
// cannot hide a conflicting policy. No unrelated configuration is decoded into
// application values or included in diagnostics.
func validateComposeYAMLNode(node *yaml.Node) error {
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return fmt.Errorf("YAML aliases and anchors are not supported in rendered Compose output")
	}
	if node.Kind == yaml.MappingNode {
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("invalid YAML mapping")
		}
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Tag == "!!merge" {
				return fmt.Errorf("YAML merge keys are not supported in rendered Compose output")
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("YAML mapping keys must be strings")
			}
			if _, exists := seen[key.Value]; exists {
				return fmt.Errorf("duplicate YAML mapping keys are not allowed")
			}
			seen[key.Value] = struct{}{}
		}
	}
	for _, child := range node.Content {
		if err := validateComposeYAMLNode(child); err != nil {
			return err
		}
	}
	return nil
}

// composeYAMLField receives only validated mappings with unique string keys.
func composeYAMLField(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}
