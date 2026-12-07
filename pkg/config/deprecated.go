package config

import (
	"log"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// A config field tagged `deprecated:"<what to use instead>"` is a setting kept
// only so older configuration files load. Setting it logs a warning when the
// configuration is post-processed; MigrateLegacy methods move it to its
// replacement.

// DeprecatedSetting is a deprecated setting a configuration sets.
type DeprecatedSetting struct {
	// Path is the setting's config key, such as token.jwt.additionalPublicKeyPaths.
	Path string
	// Replacement is the deprecated tag: what to use instead.
	Replacement string
}

// DeprecatedSettings lists the deprecated settings c sets, registered
// sections included, in path order.
func (c *MeilingConfig) DeprecatedSettings() []DeprecatedSetting {
	var found []DeprecatedSetting
	findDeprecated(reflect.ValueOf(c).Elem(), "", &found)
	for path, section := range c.Sections {
		if section != nil {
			findDeprecated(reflect.ValueOf(section), path, &found)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found
}

// WarnDeprecated logs a warning for each deprecated setting c sets.
func (c *MeilingConfig) WarnDeprecated() {
	for _, setting := range c.DeprecatedSettings() {
		log.Printf("WARNING: config %s is deprecated: %s", setting.Path, setting.Replacement)
	}
}

func findDeprecated(v reflect.Value, path string, found *[]DeprecatedSetting) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}

	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}

			fieldPath := path
			if !(field.Anonymous && name == "") {
				// An embedded struct without a key of its own lends its keys
				// to the parent; any other field adds a path segment.
				if name == "" {
					name = field.Name
				}
				fieldPath = joinConfigPath(path, name)
			}

			value := v.Field(i)
			if replacement, ok := field.Tag.Lookup("deprecated"); ok && !value.IsZero() {
				*found = append(*found, DeprecatedSetting{Path: fieldPath, Replacement: replacement})
			}
			findDeprecated(value, fieldPath, found)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			findDeprecated(v.Index(i), path+"["+strconv.Itoa(i)+"]", found)
		}
	}
}

func joinConfigPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}
