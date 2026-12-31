package routing

import (
	"os"
	"strings"
	"testing"
)

// The Compose deployment copies deploy/routes.compose.yaml into the image, so it
// must stay identical to the documented local demo config except for the
// upstream host name.
func TestDemoRouteConfigsStayInSync(t *testing.T) {
	local, err := os.ReadFile("../../config/routes.yaml")
	if err != nil {
		t.Fatalf("read config/routes.yaml: %v", err)
	}
	compose, err := os.ReadFile("../../deploy/routes.compose.yaml")
	if err != nil {
		t.Fatalf("read deploy/routes.compose.yaml: %v", err)
	}
	converted := strings.ReplaceAll(string(compose), "http://mock-upstream:9001", "http://localhost:9001")
	if converted != string(local) {
		t.Fatal("deploy/routes.compose.yaml drifted from config/routes.yaml; regenerate it by replacing http://localhost:9001 with http://mock-upstream:9001")
	}
	if strings.Contains(string(compose), "localhost:9001") {
		t.Fatal("deploy/routes.compose.yaml still points at localhost")
	}
}

// Both shipped demo configs must parse and contain the documented routes.
func TestDemoRouteConfigsParse(t *testing.T) {
	for _, path := range []string{"../../config/routes.yaml", "../../deploy/routes.compose.yaml"} {
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load(%s): %v", path, err)
		}
		want := []string{"echo", "orders", "flaky", "slow", "unreliable", "limited"}
		if len(cfg.Routes) != len(want) {
			t.Fatalf("%s: got %d routes, want %d", path, len(cfg.Routes), len(want))
		}
		for i, id := range want {
			if cfg.Routes[i].ID != id {
				t.Errorf("%s: routes[%d].ID = %q, want %q", path, i, cfg.Routes[i].ID, id)
			}
		}
		if got := cfg.Match("GET", "/api/orders"); got.Status != MatchOK || got.Route.ID != "orders" || got.Route.Auth.Mode != AuthModeJWT {
			t.Errorf("%s: GET /api/orders = %+v, want the JWT-protected orders route", path, got)
		}
		if got := cfg.Match("DELETE", "/api/orders"); got.Status != MatchMethodNotAllowed {
			t.Errorf("%s: DELETE /api/orders status = %v, want method not allowed", path, got.Status)
		}
		if got := cfg.Match("GET", "/healthz"); got.Status != MatchNoRoute {
			t.Errorf("%s: /healthz must not be proxied", path)
		}
		if cfg.Match("GET", "/").Status != MatchNoRoute {
			t.Errorf("%s: GET / should not match any route (no root route by design)", path)
		}
	}
}
