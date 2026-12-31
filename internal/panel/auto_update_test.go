package panel

import (
	"reflect"
	"testing"
)

func TestBuildRecreateArgsDiffsOldImageDefaults(t *testing.T) {
	initTrue := true
	info := dockerInspectFull{
		ID:   "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
		Name: "/myapp",
	}
	info.Config.User = "1000:1000"
	info.Config.WorkingDir = "/app"
	info.Config.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"APP_MODE=prod",
	}
	info.Config.Entrypoint = []string{"/sbin/tini", "--", "/usr/local/bin/app"}
	info.Config.Cmd = []string{"serve"}
	info.Config.Labels = map[string]string{
		"org.opencontainers.image.title": "base",
		"com.docker.compose.project":     "demo",
	}
	info.HostConfig.NetworkMode = "demo_default"
	info.HostConfig.RestartPolicy.Name = "unless-stopped"
	info.HostConfig.GroupAdd = []string{"999"}
	info.HostConfig.Init = &initTrue
	info.HostConfig.Sysctls = map[string]string{"net.core.somaxconn": "1024"}
	info.NetworkSettings.Networks = map[string]struct {
		Aliases []string `json:"Aliases"`
	}{
		"demo_default": {Aliases: []string{"myapp", "web", "abcdef123456"}},
	}

	oldImg := &dockerImageInspectConfig{}
	oldImg.Config.User = "1000:1000"
	oldImg.Config.WorkingDir = "/app"
	oldImg.Config.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	oldImg.Config.Entrypoint = []string{"/sbin/tini", "--", "/usr/local/bin/app"}
	oldImg.Config.Cmd = []string{"serve"}
	oldImg.Config.Labels = map[string]string{"org.opencontainers.image.title": "base"}

	args := buildRecreateArgs(info, oldImg, "myapp", "ghcr.io/example/app:latest")

	containsPair := func(flag, val string) bool {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag && args[i+1] == val {
				return true
			}
		}
		return false
	}
	containsSingle := func(flag string) bool {
		for _, a := range args {
			if a == flag {
				return true
			}
		}
		return false
	}

	if containsSingle("--entrypoint") {
		t.Fatalf("expected default Entrypoint not to be overridden, got args: %v", args)
	}
	if containsSingle("--user") || containsSingle("--workdir") {
		t.Fatalf("expected default User/WorkingDir not to be overridden, got args: %v", args)
	}
	if containsPair("-e", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatalf("expected inherited image PATH env to be skipped, got args: %v", args)
	}
	if !containsPair("-e", "APP_MODE=prod") {
		t.Fatalf("expected custom env APP_MODE=prod to be preserved, got args: %v", args)
	}
	if !containsPair("--network-alias", "web") {
		t.Fatalf("expected primary Compose network alias 'web' to be preserved, got args: %v", args)
	}
	if !containsPair("--group-add", "999") {
		t.Fatalf("expected --group-add 999 to be preserved, got args: %v", args)
	}
	if !containsPair("--sysctl", "net.core.somaxconn=1024") {
		t.Fatalf("expected --sysctl to be preserved, got args: %v", args)
	}
	if !containsSingle("--init") {
		t.Fatalf("expected --init to be preserved, got args: %v", args)
	}
	if args[len(args)-1] != "ghcr.io/example/app:latest" {
		t.Fatalf("expected image ref as final arg when Cmd matches image default, got tail: %v", args[len(args)-1])
	}
}

func TestCollectComposeBindDirs(t *testing.T) {
	dirs, ok := collectComposeBindDirs("/opt/stacks/demo", []string{
		"/opt/stacks/demo/docker-compose.yml",
		"/opt/stacks/demo/sub/override.yml",
		"/opt/shared/common.yml",
	})
	if !ok {
		t.Fatalf("expected valid bind dirs")
	}
	want := []string{"/opt/shared", "/opt/stacks/demo"}
	if !reflect.DeepEqual(dirs, want) {
		t.Fatalf("collectComposeBindDirs = %v, want %v", dirs, want)
	}

	if _, ok := collectComposeBindDirs("/etc", []string{"/etc/docker-compose.yml"}); ok {
		t.Fatalf("expected protected system dir /etc to be rejected")
	}
	if _, ok := collectComposeBindDirs("/opt/bad,dir", []string{"/opt/bad,dir/docker-compose.yml"}); ok {
		t.Fatalf("expected comma in bind dir to be rejected")
	}
}
