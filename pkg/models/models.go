package models

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var validTableName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

var validColumnTypes = map[string]bool{
	"uuid":        true,
	"varchar":     true,
	"text":        true,
	"int":         true,
	"bigint":      true,
	"boolean":     true,
	"timestamptz": true,
	"decimal":     true,
}

type Column struct {
	Name         string `json:"name"`
	Type         string `json:"type"` // uuid, varchar, text, int, bigint, boolean, timestamptz, decimal
	Length       int    `json:"length,omitempty"`
	IsPrimary    bool   `json:"is_primary"`
	IsUnique     bool   `json:"is_unique"`
	IsNullable   bool   `json:"is_nullable"`
	IsForeignKey bool   `json:"is_foreign_key"`
	References   string `json:"references,omitempty"` // e.g. "users(id)"
	IsSensitive  bool   `json:"is_sensitive"`
	Default      string `json:"default,omitempty"`
}

type Table struct {
	Name     string   `json:"name"`
	Columns  []Column `json:"columns"`
	HasAudit bool     `json:"has_audit"`
}

type Project struct {
	Name      string  `json:"name"`
	DB        string  `json:"db"` // postgres, mysql, sqlite
	Tables    []Table `json:"tables"`
	CreatedAt string  `json:"created_at"`
}

func (p *Project) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("project name cannot be empty")
	}
	switch p.DB {
	case "postgres", "mysql", "sqlite":
	default:
		return fmt.Errorf("unsupported database: %s", p.DB)
	}
	if len(p.Tables) == 0 {
		return errors.New("project must have at least one table")
	}
	tableNames := map[string]bool{}
	for _, t := range p.Tables {
		if !validTableName.MatchString(t.Name) {
			return fmt.Errorf("invalid table name %q: use lowercase snake_case", t.Name)
		}
		if tableNames[t.Name] {
			return fmt.Errorf("duplicate table name: %s", t.Name)
		}
		tableNames[t.Name] = true

		if len(t.Columns) == 0 {
			return fmt.Errorf("table %s has no columns", t.Name)
		}
		hasPK := false
		colNames := map[string]bool{}
		for _, c := range t.Columns {
			if strings.TrimSpace(c.Name) == "" {
				return fmt.Errorf("table %s has empty column name", t.Name)
			}
			if colNames[c.Name] {
				return fmt.Errorf("table %s has duplicate column %s", t.Name, c.Name)
			}
			colNames[c.Name] = true
			if !validColumnTypes[c.Type] {
				return fmt.Errorf("table %s column %s has invalid type %q", t.Name, c.Name, c.Type)
			}
			if c.IsPrimary {
				hasPK = true
			}
			if c.IsForeignKey && strings.TrimSpace(c.References) == "" {
				return fmt.Errorf("table %s column %s is foreign key but references is empty", t.Name, c.Name)
			}
		}
		if !hasPK {
			return fmt.Errorf("table %s has no primary key", t.Name)
		}
	}
	return nil
}

func (p *Project) GetSensitiveTables() []Table {
	var out []Table
	for _, t := range p.Tables {
		for _, c := range t.Columns {
			if c.IsSensitive {
				out = append(out, t)
				break
			}
		}
	}
	return out
}
