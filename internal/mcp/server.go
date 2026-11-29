// Package mcp serves tor-exit-lookup's cached exit list as Model Context
// Protocol tools over stdio. The protocol — both eras, framing, versions,
// cancellation — is nlink-jp/mcp's (organization ADR-030, ADR-0001); the tool
// conventions — argument decoding, structured errors, results, serving — are
// nlink-jp/mcptool's (organization ADR-031, ADR-0002). This package holds the
// tools, their schemas, their error codes and the list cache.
package mcp

import (
	"os"
	"time"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/tor-exit-lookup/internal/engine"
	"github.com/nlink-jp/tor-exit-lookup/internal/exitlist"
)

// server holds the engine and a modtime-keyed list cache so repeated tool calls
// do not reparse the store, while still picking up update_list changes. The
// cache has no lock: the server runs one call at a time (Workers 1, the
// mcptool default).
type server struct {
	e      *engine.Engine
	set    *exitlist.Set
	setMod time.Time
}

// New returns the MCP server for e, its tools registered in their listed
// order. Serve it with mcptool/serve's Run.
func New(e *engine.Engine, version string) (*mcptool.Server, error) {
	s := &server{e: e}
	ms, err := mcptool.New(mcptool.Info{Name: "tor-exit-lookup", Version: version, Instructions: Instructions}, mcptool.Options{})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}

// list returns the cached exit-list set, reloading it when the store changed on
// disk (e.g. after update_list).
func (s *server) list() (*exitlist.Set, error) {
	fi, err := os.Stat(s.e.Cfg.StorePath)
	if err != nil {
		// Fall through to LoadList so the caller gets the wrapped ErrNoList message.
		return s.e.LoadList()
	}
	if s.set != nil && fi.ModTime().Equal(s.setMod) {
		return s.set, nil
	}
	set, err := s.e.LoadList()
	if err != nil {
		return nil, err
	}
	s.set, s.setMod = set, fi.ModTime()
	return set, nil
}
