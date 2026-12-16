package toolmgr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedUpdateCheckComparesUpstream(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	m.Offline = false

	up := func(body string) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
	}

	same := up("# stand-in script") // identical to the embedded pin
	defer same.Close()
	m.HTTP = same.Client()
	def.Source.CheckURL = same.URL + "/juliet.py"
	if r := m.CheckUpdate(context.Background(), def); r.State != UpdateUpToDate {
		t.Fatalf("identical upstream should be up to date: %+v", r)
	}

	diff := up("# newer upstream")
	defer diff.Close()
	m.HTTP = diff.Client()
	def.Source.CheckURL = diff.URL + "/juliet.py"
	// Not "newer version available": that state offers a review that only release
	// downloads can complete. The advice says what to do instead.
	r := m.CheckUpdate(context.Background(), def)
	if r.State != UpdateReimport {
		t.Fatalf("changed upstream should ask for a re-import: %+v", r)
	}
	if !strings.Contains(r.Detail, "Import a portable copy") {
		t.Fatalf("the advice does not say how: %q", r.Detail)
	}

	def.Source.CheckURL = ""
	if r := m.CheckUpdate(context.Background(), def); r.State != UpdateFrozen {
		t.Fatalf("no check_url stays frozen: %+v", r)
	}
}

// Only a release download can be reviewed and approved; every other source that
// reports something newer says so without that action.
func TestOnlyReleaseDownloadsAreReviewable(t *testing.T) {
	for _, s := range []UpdateState{UpdateUpToDate, UpdateOlder, UpdateManualCheck, UpdateNotApplicable,
		UpdateElsewhere, UpdateFailed, UpdateFrozen, UpdateReimport} {
		if (UpdateReport{State: s}).Reviewable() {
			t.Errorf("%q is offered a review", s)
		}
	}
	if !(UpdateReport{State: UpdateAvailable}).Reviewable() {
		t.Error("a newer release is not offered a review")
	}
}

func TestEmbeddedUpdateCheckRefusesPlainHTTP(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	m.Offline = false
	def.Source.CheckURL = "http://example.invalid/juliet.py"
	if r := m.CheckUpdate(context.Background(), def); r.State != UpdateFailed || !strings.Contains(r.Detail, "https") {
		t.Fatalf("plain http accepted: %+v", r)
	}

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# stand-in script"))
	}))
	defer plain.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/juliet.py", http.StatusFound)
	}))
	defer redirect.Close()
	m.HTTP = redirect.Client()
	def.Source.CheckURL = redirect.URL + "/juliet.py"
	if r := m.CheckUpdate(context.Background(), def); r.State != UpdateFailed || !strings.Contains(r.Detail, "https") {
		t.Fatalf("plain http redirect followed: %+v", r)
	}
	assertNothingKept(t, m)
}

func TestEmbeddedUpdateCheckStopsAtTheSizeCap(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	m.Offline = false
	big := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("x", 64<<10))
		for sent := int64(0); sent <= checkMaxBytes; sent += int64(len(chunk)) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer big.Close()
	m.HTTP = big.Client()
	def.Source.CheckURL = big.URL + "/juliet.py"
	r := m.CheckUpdate(context.Background(), def)
	if r.State != UpdateFailed || !strings.Contains(r.Detail, "larger than") {
		t.Fatalf("an oversized answer was hashed: %+v", r)
	}
	assertNothingKept(t, m)
}

// assertNothingKept: the check leaves no file behind, whatever happened.
func assertNothingKept(t *testing.T, m *Manager) {
	t.Helper()
	entries, err := os.ReadDir(m.CacheDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("left in the cache: %s", filepath.Join(m.CacheDir, e.Name()))
	}
}
