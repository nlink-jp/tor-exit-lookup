package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/tor-exit-lookup/internal/config"
	"github.com/nlink-jp/tor-exit-lookup/internal/engine"
)

const (
	sampleBulk = "1.2.3.4\n5.6.7.8\n2001:db8::1\n"

	sampleMeta = `ExitNode AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555
Published 2026-07-14 10:00:00
LastStatus 2026-07-15 02:00:00
ExitAddress 1.2.3.4 2026-07-15 02:05:00
`
)

type fakeFetcher struct {
	bulk    string
	meta    string
	failURL string
}

func (f fakeFetcher) Fetch(_ context.Context, url string) (io.ReadCloser, error) {
	if f.failURL != "" && strings.Contains(url, f.failURL) {
		return nil, errors.New("fetch failed")
	}
	if strings.Contains(url, "exit-addresses") {
		return io.NopCloser(strings.NewReader(f.meta)), nil
	}
	return io.NopCloser(strings.NewReader(f.bulk)), nil
}

func newEngine(t *testing.T, seed bool) *engine.Engine {
	t.Helper()
	cfg := &config.Config{
		BulkURL:          "https://x.test/torbulkexitlist",
		ExitAddressesURL: "https://x.test/exit-addresses",
		StorePath:        filepath.Join(t.TempDir(), "exitlist.json"),
		TTL:              time.Hour,
		AutoUpdate:       true,
	}
	e := engine.New(cfg, fakeFetcher{bulk: sampleBulk, meta: sampleMeta})
	e.Now = func() time.Time { return time.Unix(1720000000, 0) }
	if seed {
		if _, err := e.Update(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestToolsOverTheProtocol(t *testing.T) {
	cl := open(t, newEngine(t, true))
	if name := cl.Server().Name; name != "tor-exit-lookup" {
		t.Errorf("serverInfo.name = %q", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := cl.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	// The listing keeps toolsList's order (get_usage first).
	if got := strings.Join(names, ","); got != "get_usage,check_ip,update_list,list_status" {
		t.Errorf("tools = %s", got)
	}
	if text, isErr := call(t, cl, "check_ip", `{"ip":"1.2.3.4"}`); isErr || !strings.Contains(text, `"is_exit":true`) || !strings.Contains(text, "AAAA1111") {
		t.Errorf("check_ip text = %s (isErr=%v)", text, isErr)
	}
	if text, _ := call(t, cl, "list_status", ""); !strings.Contains(text, `"exit_nodes":3`) {
		t.Errorf("list_status text = %s", text)
	}
}

func TestCheckIPNotExit(t *testing.T) {
	text, isErr := call(t, open(t, newEngine(t, true)), "check_ip", `{"ips":["9.9.9.9","bad-ip"]}`)
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"is_exit":false`) || !strings.Contains(text, "invalid address") {
		t.Errorf("check_ip text = %s", text)
	}
}

// With no list, check_ip and list_status are no_list, with today's message
// pointing at update_list (ADR-0002).
func TestNoListIsNoList(t *testing.T) {
	e := newEngine(t, false) // store not written
	_, loadErr := e.LoadList()
	cl := open(t, e)
	for _, tc := range [][2]string{{"check_ip", `{"ip":"1.2.3.4"}`}, {"list_status", ``}} {
		e := toolErr(t, cl, tc[0], tc[1])
		if e.Code != CodeNoList || e.Message != loadErr.Error()+"\nCall the update_list tool to download the Tor exit list." {
			t.Errorf("%s: %+v, want no_list hinting update_list", tc[0], e)
		}
	}
}

// A store that exists but cannot be read is list_error (ADR-0002).
func TestAnUnreadableStoreIsListError(t *testing.T) {
	e := newEngine(t, false)
	if err := os.WriteFile(e.Cfg.StorePath, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, loadErr := e.LoadList()
	cl := open(t, e)
	for _, tc := range [][2]string{{"check_ip", `{"ip":"1.2.3.4"}`}, {"list_status", ``}} {
		if te := toolErr(t, cl, tc[0], tc[1]); te.Code != CodeListError || te.Message != loadErr.Error() {
			t.Errorf("%s: %+v, want list_error", tc[0], te)
		}
	}
}

// A download that fails is update_failed, and the stored list stays as it was
// (ADR-0002).
func TestAFailedDownloadIsUpdateFailed(t *testing.T) {
	e := newEngine(t, true)
	before, err := os.ReadFile(e.Cfg.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	e.Fetcher = fakeFetcher{failURL: "torbulkexitlist"}
	te := toolErr(t, open(t, e), "update_list", "")
	// The engine fails the same way again, and says the same thing.
	_, updErr := e.Update(context.Background())
	if te.Code != CodeUpdateFailed || updErr == nil || te.Message != "update failed: "+updErr.Error() {
		t.Errorf("%+v (engine: %v)", te, updErr)
	}
	if after, _ := os.ReadFile(e.Cfg.StorePath); !bytes.Equal(before, after) {
		t.Error("the store changed although the update failed")
	}
}

func TestUpdateListThenStatus(t *testing.T) {
	cl := open(t, newEngine(t, false))
	if text, isErr := call(t, cl, "update_list", ""); isErr || !strings.Contains(text, `"updated":true`) || !strings.Contains(text, `"meta_count":1`) {
		t.Errorf("update_list text = %s (isErr=%v)", text, isErr)
	}
	if text, isErr := call(t, cl, "list_status", ""); isErr || !strings.Contains(text, `"exit_nodes":3`) {
		t.Errorf("list_status after update = %s (isErr=%v)", text, isErr)
	}
}

// The client that opens the server receives the instructions — the hint that
// points it at get_usage — whichever era it opens in, and get_usage answers
// the manual as plain text.
func TestInitializeInstructionsAndGetUsage(t *testing.T) {
	cl := open(t, newEngine(t, true))
	if got := cl.Instructions(); got != Instructions || !strings.Contains(got, "get_usage") {
		t.Errorf("instructions = %q, want the package's Instructions", got)
	}
	text, isErr := call(t, cl, "get_usage", "")
	if isErr || text != usageMarkdown {
		t.Errorf("get_usage did not answer the manual (isErr=%v)", isErr)
	}
}

// A call refused for its arguments does nothing: update_list with an unknown
// argument downloads nothing and leaves the store as it was.
func TestARefusedCallDoesNothing(t *testing.T) {
	e := newEngine(t, true)
	before, err := os.ReadFile(e.Cfg.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	e.Fetcher = countingFetcher{n: &calls}
	if te := toolErr(t, open(t, e), "update_list", `{"force":true}`); te.Code != mcptool.CodeInvalidArguments {
		t.Fatalf("%+v", te)
	}
	after, _ := os.ReadFile(e.Cfg.StorePath)
	if calls != 0 || !bytes.Equal(before, after) {
		t.Errorf("a refused update_list fetched %d times; store changed: %v", calls, !bytes.Equal(before, after))
	}
}

// countingFetcher counts the downloads it is asked for.
type countingFetcher struct{ n *int }

func (c countingFetcher) Fetch(ctx context.Context, url string) (io.ReadCloser, error) {
	*c.n++
	return fakeFetcher{bulk: sampleBulk, meta: sampleMeta}.Fetch(ctx, url)
}
