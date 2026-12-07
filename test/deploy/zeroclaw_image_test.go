package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The ZeroClaw recipe pins its image by semver tag AND digest, and the -debian
// variant named in the compose comment and in the recipe doc must be the same
// release as the pinned tag, so an upgrade cannot leave a stale variant behind.
func TestZeroclawImagePinnedAndVariantsAgree(t *testing.T) {
	root := filepath.Join("..", "..")
	compose, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.zeroclaw.yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(root, "docs", "recipes", "zeroclaw.md"))
	if err != nil {
		t.Fatal(err)
	}

	pin := regexp.MustCompile(`(?m)^\s+image: ghcr\.io/zeroclaw-labs/zeroclaw:(v\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}$`).FindSubmatch(compose)
	if pin == nil {
		t.Fatal("zeroclaw image must be pinned as ghcr.io/zeroclaw-labs/zeroclaw:vX.Y.Z@sha256:<digest>")
	}
	tag := string(pin[1])

	variant := regexp.MustCompile(`zeroclaw:(v\d+\.\d+\.\d+)-debian`)
	for name, body := range map[string][]byte{"compose": compose, "recipe doc": doc} {
		m := variant.FindAllSubmatch(body, -1)
		if len(m) == 0 {
			t.Errorf("%s: no -debian variant mentioned", name)
		}
		for _, x := range m {
			if string(x[1]) != tag {
				t.Errorf("%s names zeroclaw %s-debian but the pinned image is %s", name, x[1], tag)
			}
		}
	}
}
