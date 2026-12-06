// Command mcp-audit-proxy runs the MCP audit proxy and its helper commands.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"mcp-audit-proxy/internal/auditlog"
	"mcp-audit-proxy/internal/config"
	"mcp-audit-proxy/internal/fakeupstream"
	"mcp-audit-proxy/internal/proxy"
)

const version = "mcp-audit-proxy 0.1.0"

const usage = `usage: mcp-audit-proxy <command> [flags]
commands:
  serve --config C.json [--new-log]
  verify --log FILE
  check-config --config C.json
  fake-upstream --listen 127.0.0.1:9000 [--sse]
  version`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "serve":
		cfgPath := fs.String("config", "", "config file")
		newLog := fs.Bool("new-log", false, "rename a broken log and start a new one")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		return serve(*cfgPath, *newLog, stdout, stderr)
	case "verify":
		logPath := fs.String("log", "", "log file")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		return verify(*logPath, stdout, stderr)
	case "check-config":
		cfgPath := fs.String("config", "", "config file")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if _, ok := loadConfig(*cfgPath, stdout); !ok {
			return 2
		}
		fmt.Fprintln(stdout, "OK")
		return 0
	case "fake-upstream":
		listen := fs.String("listen", "127.0.0.1:9000", "listen address")
		useSSE := fs.Bool("sse", false, "answer as text/event-stream")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		fmt.Fprintf(stdout, "fake upstream on http://%s/mcp\n", *listen)
		srv := &http.Server{Addr: *listen, Handler: fakeupstream.New(*useSSE), ReadHeaderTimeout: 10 * time.Second}
		if err := srv.ListenAndServe(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

// loadConfig prints one CFG line per problem to out.
func loadConfig(path string, out io.Writer) (*config.Config, bool) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, true
	}
	var errs config.Errors
	if errors.As(err, &errs) {
		for _, e := range errs {
			fmt.Fprintln(out, e.String())
		}
	} else {
		fmt.Fprintln(out, "CFG001 cannot read config:", err)
	}
	return nil, false
}

func serve(cfgPath string, newLog bool, stdout, stderr io.Writer) int {
	cfg, ok := loadConfig(cfgPath, stderr)
	if !ok {
		return 2
	}
	if !cfg.AllowNonLoopback && !config.IsLoopback(cfg.Listen) {
		fmt.Fprintf(stderr, "listen %s is not a loopback address; set \"allow_non_loopback\": true to allow it\n", cfg.Listen)
		return 2
	}
	lg, err := auditlog.Open(cfg.Log, cfg.Sync)
	var broken *auditlog.BrokenError
	if errors.As(err, &broken) && newLog {
		moved, mvErr := moveAside(cfg.Log)
		if mvErr != nil {
			fmt.Fprintln(stderr, mvErr)
			return 2
		}
		fmt.Fprintf(stderr, "log %s: %v; moved to %s\n", cfg.Log, broken, moved)
		lg, err = auditlog.Open(cfg.Log, cfg.Sync)
	}
	if err != nil {
		fmt.Fprintf(stderr, "log %s: %v (use --new-log to start a new log)\n", cfg.Log, err)
		return 2
	}
	defer lg.Close()
	h, err := proxy.New(cfg, lg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		srv.Shutdown(context.Background())
		close(done)
	}()
	fmt.Fprintf(stdout, "proxy on http://%s%s -> %s\n", ln.Addr(), cfg.Path, cfg.Upstream)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, err)
		return 1
	}
	<-done
	return 0
}

// moveAside renames a broken log to <log>.broken-<n> with the first free n.
func moveAside(path string) (string, error) {
	for n := 1; ; n++ {
		target := fmt.Sprintf("%s.broken-%d", path, n)
		_, err := os.Stat(target)
		if errors.Is(err, os.ErrNotExist) {
			return target, os.Rename(path, target)
		}
		if err != nil {
			return "", err
		}
	}
}

func verify(path string, stdout, stderr io.Writer) int {
	res, err := auditlog.VerifyFile(path)
	var broken *auditlog.BrokenError
	if errors.As(err, &broken) {
		fmt.Fprintln(stdout, broken.Error())
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "OK %d records, head %s\n", res.Records, res.Head)
	return 0
}
