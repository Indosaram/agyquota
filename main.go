// Command agyquota rotates agy accounts by remaining quota and syncs clients.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"agyquota/internal/client"
	"agyquota/internal/daemon"
	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/policy"
	"agyquota/internal/probe"
	"agyquota/internal/store"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usageExit()
	}
	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "export":
		cmdExport(os.Args[2:])
	case "add":
		cmdAdd(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "probe":
		cmdProbe(os.Args[2:])
	case "use":
		cmdUse(os.Args[2:])
	case "unuse":
		cmdUnuse(os.Args[2:])
	case "remove":
		cmdRemove(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "set-policy":
		cmdSetPolicy(os.Args[2:])
	case "client":
		cmdClient(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("agyquota " + version)
	case "help", "--help", "-h":
		usageExit()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usageExit()
	}
}

func usageExit() {
	fmt.Fprintln(os.Stderr, `usage: agyquota <command> [flags]
commands:
  serve       run the rotation daemon (--once for one tick)
  export      run one tick without serving
  add         register an account (--from FILE | --from-default | --login)
  list        show accounts and remaining quota
  probe       probe one account (or all)
  use/unuse   pin an account / clear pin
  remove      delete an account
  status      show current state
  set-policy  update rotation policy
  client      setup | sync | check
  version`)
	os.Exit(2)
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func exportPathFor(st *store.Store, exportDir string) string {
	if exportDir != "" {
		return filepath.Join(exportDir, "antigravity-oauth-token")
	}
	return st.ExportPath()
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, time.Now().Format("2006-01-02 15:04:05 ")+format+"\n", args...)
}

// probeTimeoutFor resolves the probe timeout: an explicit --probe-timeout flag
// wins, otherwise the persisted policy's probe_timeout_seconds is used.
func probeTimeoutFor(st *store.Store, fs *flag.FlagSet, flagTimeout time.Duration) time.Duration {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "probe-timeout" {
			explicit = true
		}
	})
	if explicit && flagTimeout > 0 {
		return flagTimeout
	}
	if st != nil {
		if stt, err := st.LoadState(); err == nil && stt.Policy.ProbeTimeoutSeconds > 0 {
			return time.Duration(stt.Policy.ProbeTimeoutSeconds) * time.Second
		}
	}
	if flagTimeout > 0 {
		return flagTimeout
	}
	return 15 * time.Second
}

func probeEnv(home string) []string {
	env := []string{"HOME=" + home}
	for _, k := range []string{"PATH", "TMPDIR", "USER", "LANG", "LC_ALL", "TERM"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	agyPath := fs.String("agy", "agy", "agy binary")
	timeout := fs.Duration("probe-timeout", 15*time.Second, "probe timeout")
	once := fs.Bool("once", false, "run one tick and exit")
	targetGroup := fs.String("target-group", "", "target quota group")
	poll := fs.Int("poll", 0, "poll interval in seconds")
	_ = fs.Parse(args)

	st := store.New(*stateDir)
	if *targetGroup != "" || *poll > 0 {
		unlock, err := st.Lock()
		fatal(err)
		stt, err := st.LoadState()
		fatal(err)
		if *targetGroup != "" {
			stt.Policy.TargetGroup = *targetGroup
		}
		if *poll > 0 {
			stt.Policy.PollSeconds = *poll
		}
		fatal(st.SaveState(stt))
		unlock()
	}
	d := &daemon.Daemon{
		Store:      st,
		Runner:     &probe.Runner{AgyPath: *agyPath, Timeout: probeTimeoutFor(st, fs, *timeout)},
		ExportPath: exportPathFor(st, *exportDir),
		Logf:       logf,
	}
	if *once {
		res, err := d.Tick()
		fatal(err)
		fmt.Printf("probed=%d skipped=%d exported=%v current=%s next=%s\n",
			res.Probed, res.Skipped, res.Exported, res.Decision.TargetID, res.NextTick.Format(time.RFC3339))
		if res.Rotation != nil {
			fmt.Printf("rotation: %s -> %s (%s)\n", res.Rotation.From, res.Rotation.To, res.Rotation.Reason)
		}
		for _, e := range res.Errors {
			fmt.Fprintln(os.Stderr, "warning:", e)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fatal(d.Serve(ctx))
}

func cmdExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	agyPath := fs.String("agy", "agy", "agy binary")
	timeout := fs.Duration("probe-timeout", 15*time.Second, "probe timeout")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	d := &daemon.Daemon{
		Store:      st,
		Runner:     &probe.Runner{AgyPath: *agyPath, Timeout: probeTimeoutFor(st, fs, *timeout)},
		ExportPath: exportPathFor(st, *exportDir),
		Logf:       logf,
	}
	res, err := d.Tick()
	fatal(err)
	fmt.Printf("probed=%d skipped=%d exported=%v current=%s next=%s\n",
		res.Probed, res.Skipped, res.Exported, res.Decision.TargetID, res.NextTick.Format(time.RFC3339))
	if res.Rotation != nil {
		fmt.Printf("rotation: %s -> %s (%s)\n", res.Rotation.From, res.Rotation.To, res.Rotation.Reason)
	}
	for _, e := range res.Errors {
		fmt.Fprintln(os.Stderr, "warning:", e)
	}
}

func cmdAdd(args []string) {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	agyPath := fs.String("agy", "agy", "agy binary")
	timeout := fs.Duration("probe-timeout", 15*time.Second, "probe timeout")
	name := fs.String("name", "", "account id")
	from := fs.String("from", "", "token JSON file to import")
	fromDefault := fs.Bool("from-default", false, "import the default local agy token")
	login := fs.Bool("login", false, "run agy login in an isolated HOME")
	_ = fs.Parse(args)

	if *name == "" {
		fatal(errors.New("--name is required"))
	}
	sources := 0
	if *from != "" {
		sources++
	}
	if *fromDefault {
		sources++
	}
	if *login {
		sources++
	}
	if sources != 1 {
		fatal(errors.New("exactly one of --from, --from-default, --login is required"))
	}

	st := store.New(*stateDir)
	runner := &probe.Runner{AgyPath: *agyPath, Timeout: probeTimeoutFor(st, fs, *timeout)}

	if *login {
		probeHome := st.ProbeDir(*name)
		fatal(os.MkdirAll(filepath.Join(probeHome, ".gemini", "antigravity-cli"), 0o700))
		cmd := exec.Command(*agyPath, "login", "--no-browser")
		cmd.Env = probeEnv(probeHome)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fatal(fmt.Errorf("agy login: %w", err))
		}
		*from = filepath.Join(probeHome, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	}
	if *fromDefault {
		*from = client.DefaultTokenPath()
	}
	raw, err := os.ReadFile(*from)
	fatal(err)
	if err := domain.ValidateToken(raw); err != nil {
		fatal(err)
	}

	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	if _, err := st.LoadAccount(*name); err == nil {
		fatal(fmt.Errorf("account %q already exists", *name))
	}
	now := time.Now()
	a := &domain.Account{
		ID:      *name,
		Email:   domain.TokenEmail(raw),
		Token:   append([]byte(nil), raw...),
		AddedAt: now.UTC().Format(time.RFC3339),
		Health:  domain.HealthOK,
	}
	d := &daemon.Daemon{Store: st, Runner: runner, Logf: logf}
	fatal(d.ProbeAccount(a, stt.Policy.MaxConsecutiveFailures, now))
	fatal(st.AppendAudit(map[string]any{"at": now.UTC().Format(time.RFC3339), "event": "add", "account": a.ID, "email": a.Email}))
	fmt.Printf("added %s email=%s health=%s probe_ok=%v\n", a.ID, a.Email, a.Health, a.LastProbeOK)
	if a.LastError != "" {
		fmt.Fprintln(os.Stderr, "probe warning:", a.LastError)
	}
}

func shortTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("01-02 15:04")
}

func fmtQuotaCell(g domain.QuotaGroup, ok bool) string {
	if !ok {
		return "?"
	}
	if !g.Enabled {
		return "disabled"
	}
	w, f := "-", "-"
	if g.Weekly != nil {
		w = fmt.Sprintf("%d%%", *g.Weekly)
	}
	if g.FiveHour != nil {
		f = fmt.Sprintf("%d%%", *g.FiveHour)
	}
	s := w + "/" + f
	if g.WeeklyReset != "" {
		s += " W@" + shortTime(g.WeeklyReset)
	}
	if g.FiveHourReset != "" {
		s += " F@" + shortTime(g.FiveHourReset)
	}
	return s
}

func cmdList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	stt, err := st.LoadState()
	fatal(err)
	accounts, err := st.ListAccounts()
	fatal(err)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID	EMAIL	HEALTH	GEMINI (w/f)	CLAUDE (w/f)	LAST PROBE	FLAGS")
	for _, a := range accounts {
		flags := []string{}
		if a.ID == stt.Current {
			flags = append(flags, "current")
		}
		if a.ID == stt.Pin {
			flags = append(flags, "pin")
		}
		gg, gok := a.Quota[domain.GroupGemini]
		cg, cok := a.Quota[domain.GroupClaude]
		fmt.Fprintf(w, "%s	%s	%s	%s	%s	%s	%s\n",
			a.ID, a.Email, a.Health,
			fmtQuotaCell(gg, gok), fmtQuotaCell(cg, cok),
			shortTime(a.LastProbeAt), strings.Join(flags, ","))
	}
	_ = w.Flush()
}

func cmdProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	agyPath := fs.String("agy", "agy", "agy binary")
	timeout := fs.Duration("probe-timeout", 15*time.Second, "probe timeout")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	var accounts []*domain.Account
	if fs.NArg() > 0 {
		a, err := st.LoadAccount(fs.Arg(0))
		fatal(err)
		accounts = []*domain.Account{a}
	} else {
		accounts, err = st.ListAccounts()
		fatal(err)
	}
	exportPath := exportPathFor(st, *exportDir)
	d := &daemon.Daemon{
		Store:      st,
		Runner:     &probe.Runner{AgyPath: *agyPath, Timeout: probeTimeoutFor(st, fs, *timeout)},
		ExportPath: exportPath,
		Logf:       logf,
	}
	now := time.Now()
	for _, a := range accounts {
		fatal(d.ProbeAccount(a, stt.Policy.MaxConsecutiveFailures, now))
		fmt.Printf("%s health=%s email=%s probe_ok=%v", a.ID, a.Health, a.Email, a.LastProbeOK)
		if a.LastError != "" {
			fmt.Printf(" error=%q", a.LastError)
		}
		fmt.Println()
		if a.ID == stt.Current && a.LastProbeOK {
			if err := export.Token(exportPath, a.Token); err != nil {
				fatal(fmt.Errorf("export token: %w", err))
			}
			fmt.Printf("  export updated for current account %s\n", a.ID)
		}
	}
}

func cmdUse(args []string) {
	fs := flag.NewFlagSet("use", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fatal(errors.New("usage: agyquota use <account-id>"))
	}
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	a, err := st.LoadAccount(fs.Arg(0))
	fatal(err)
	now := time.Now()
	prev := stt.Current
	stt.Pin = a.ID
	if err := export.Token(exportPathFor(st, *exportDir), a.Token); err != nil {
		fatal(err)
	}
	if prev != a.ID {
		stt.Current = a.ID
		stt.LastRotation = &domain.LastRotation{At: now.UTC().Format(time.RFC3339), From: prev, To: a.ID, Reason: "manual pin"}
		fatal(st.AppendAudit(map[string]any{"at": stt.LastRotation.At, "event": "rotate", "from": prev, "to": a.ID, "reason": "manual pin"}))
	}
	fatal(st.SaveState(stt))
	fmt.Printf("pinned %s (export=%s)\n", a.ID, exportPathFor(st, *exportDir))
}

func cmdUnuse(args []string) {
	fs := flag.NewFlagSet("unuse", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	stt.Pin = ""
	fatal(st.SaveState(stt))
	fmt.Println("pin cleared")
}

func cmdRemove(args []string) {
	fs := flag.NewFlagSet("remove", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fatal(errors.New("usage: agyquota remove <account-id>"))
	}
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	id := fs.Arg(0)
	if err := st.DeleteAccount(id); err != nil {
		fatal(err)
	}
	if stt.Pin == id {
		stt.Pin = ""
	}
	if stt.Current == id {
		accounts, err := st.ListAccounts()
		fatal(err)
		dec := policy.Decide(stt, accounts, time.Now())
		var target *domain.Account
		for _, a := range accounts {
			if a.ID == dec.TargetID {
				target = a
				break
			}
		}
		if target != nil {
			if err := export.Token(exportPathFor(st, *exportDir), target.Token); err != nil {
				fatal(err)
			}
			now := time.Now().UTC().Format(time.RFC3339)
			stt.Current = target.ID
			stt.LastRotation = &domain.LastRotation{At: now, From: id, To: target.ID, Reason: "current account removed"}
			fatal(st.AppendAudit(map[string]any{"at": now, "event": "rotate", "from": id, "to": target.ID, "reason": "current account removed"}))
		} else {
			stt.Current = ""
		}
	}
	fatal(st.AppendAudit(map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "event": "remove", "account": id}))
	fatal(st.SaveState(stt))
	fmt.Printf("removed %s (current=%s)\n", id, stt.Current)
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	exportDir := fs.String("export-dir", "", "shared export directory")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	stt, err := st.LoadState()
	fatal(err)
	accounts, err := st.ListAccounts()
	fatal(err)
	ep := exportPathFor(st, *exportDir)
	fmt.Printf("state_dir:     %s\n", st.Dir)
	fmt.Printf("export_path:   %s", ep)
	if fi, err := os.Stat(ep); err == nil {
		fmt.Printf(" (%d bytes, mtime %s)\n", fi.Size(), fi.ModTime().Format(time.RFC3339))
	} else {
		fmt.Println(" (missing)")
	}
	fmt.Printf("current:       %s\n", stt.Current)
	fmt.Printf("pin:           %s\n", stt.Pin)
	if stt.LastRotation != nil {
		fmt.Printf("last_rotation: %s %s -> %s (%s)\n", stt.LastRotation.At, stt.LastRotation.From, stt.LastRotation.To, stt.LastRotation.Reason)
	} else {
		fmt.Println("last_rotation: (none)")
	}
	fmt.Printf("next_tick:     %s\n", stt.NextTick)
	fmt.Printf("accounts:      %d\n", len(accounts))
	b, _ := json.Marshal(stt.Policy)
	fmt.Printf("policy:        %s\n", b)
}

func cmdSetPolicy(args []string) {
	fs := flag.NewFlagSet("set-policy", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "state directory")
	targetGroup := fs.String("target-group", "", "target quota group")
	poll := fs.Int("poll", 0, "poll interval seconds")
	rotateBelow := fs.Int("rotate-below", -1, "rotate below percent")
	stickyAbove := fs.Int("sticky-above", -1, "sticky above percent")
	margin := fs.Int("margin", -1, "rotation margin")
	probeTimeout := fs.Int("probe-timeout", 0, "probe timeout seconds")
	maxFailures := fs.Int("max-failures", 0, "max consecutive failures")
	_ = fs.Parse(args)
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if visited["poll"] && *poll <= 0 {
		fatal(errors.New("--poll must be greater than 0"))
	}
	if visited["rotate-below"] && (*rotateBelow < 0 || *rotateBelow > 100) {
		fatal(errors.New("--rotate-below must be between 0 and 100"))
	}
	if visited["sticky-above"] && (*stickyAbove < 0 || *stickyAbove > 100) {
		fatal(errors.New("--sticky-above must be between 0 and 100"))
	}
	if visited["margin"] && *margin < 0 {
		fatal(errors.New("--margin must be 0 or greater"))
	}
	if visited["probe-timeout"] && *probeTimeout <= 0 {
		fatal(errors.New("--probe-timeout must be greater than 0"))
	}
	if visited["max-failures"] && *maxFailures <= 0 {
		fatal(errors.New("--max-failures must be greater than 0"))
	}
	if visited["target-group"] {
		stt.Policy.TargetGroup = *targetGroup
	}
	if visited["poll"] {
		stt.Policy.PollSeconds = *poll
	}
	if visited["rotate-below"] {
		stt.Policy.RotateBelow = *rotateBelow
	}
	if visited["sticky-above"] {
		stt.Policy.StickyAbove = *stickyAbove
	}
	if visited["margin"] {
		stt.Policy.Margin = *margin
	}
	if visited["probe-timeout"] {
		stt.Policy.ProbeTimeoutSeconds = *probeTimeout
	}
	if visited["max-failures"] {
		stt.Policy.MaxConsecutiveFailures = *maxFailures
	}
	fatal(st.SaveState(stt))
	b, _ := json.MarshalIndent(stt.Policy, "", "  ")
	fmt.Println(string(b))
}

func loadOrDefaultConfig(configPath, mount string, noKeychain bool, poll int) *client.Config {
	cfg, err := client.LoadConfig(configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fatal(fmt.Errorf("load client config %s: %w", configPath, err))
		}
		if mount == "" {
			fatal(fmt.Errorf("no client config at %s; pass --mount: %w", configPath, err))
		}
		cfg = &client.Config{
			Mode:        client.ModeSync,
			Mount:       mount,
			LocalToken:  client.DefaultTokenPath(),
			PollSeconds: 2,
		}
	} else if cfg == nil {
		fatal(fmt.Errorf("client config %s is empty", configPath))
	}
	if mount != "" {
		cfg.Mount = mount
	}
	if noKeychain {
		cfg.NoKeychain = true
	}
	if cfg.Mode == client.ModeFile {
		cfg.NoKeychain = true
	}
	if poll > 0 {
		cfg.PollSeconds = poll
	}
	if cfg.LocalToken == "" {
		cfg.LocalToken = client.DefaultTokenPath()
	}
	if cfg.PollSeconds <= 0 {
		cfg.PollSeconds = 2
	}
	return cfg
}

func clientKeychain(cfg *client.Config) client.Keychain {
	if cfg.NoKeychain || cfg.Mode == client.ModeFile {
		return nil
	}
	return &client.SecurityKeychain{Service: domain.KeychainService, Account: domain.KeychainAccount}
}

func cmdClient(args []string) {
	if len(args) < 1 {
		fatal(errors.New("usage: agyquota client <setup|sync|check> [flags]"))
	}
	switch args[0] {
	case "setup":
		fs := flag.NewFlagSet("client setup", flag.ExitOnError)
		mount := fs.String("mount", "", "path to mounted token file")
		link := fs.Bool("link", false, "file mode: copy-sync local token without keychain (legacy flag name)")
		noAgent := fs.Bool("no-agent", false, "do not install the macOS LaunchAgent")
		noKeychain := fs.Bool("no-keychain", false, "do not touch the macOS keychain")
		configPath := fs.String("config", "", "client config path")
		localToken := fs.String("local-token", "", "local token path override")
		_ = fs.Parse(args[1:])
		if *mount == "" {
			fatal(errors.New("--mount is required"))
		}
		mode := client.ModeSync
		if *link {
			mode = client.ModeFile
		}
		exe, err := os.Executable()
		fatal(err)
		cfg, summary, err := client.Setup(client.Options{
			Mount:        *mount,
			Mode:         mode,
			LocalToken:   *localToken,
			ConfigPath:   *configPath,
			NoKeychain:   *noKeychain,
			InstallAgent: !*noAgent,
			BinaryPath:   exe,
		})
		fatal(err)
		fmt.Print(summary)
		if cfg != nil {
			cp := *configPath
			if cp == "" {
				cp = client.DefaultConfigPath()
			}
			fmt.Printf("\nconfig: %s (mode=%s mount=%s)\n", cp, cfg.Mode, cfg.Mount)
		}
	case "sync":
		fs := flag.NewFlagSet("client sync", flag.ExitOnError)
		mount := fs.String("mount", "", "mount path override")
		configPath := fs.String("config", "", "client config path")
		once := fs.Bool("once", false, "sync once and exit")
		poll := fs.Int("poll", 0, "poll interval seconds override")
		noKeychain := fs.Bool("no-keychain", false, "do not touch the keychain")
		_ = fs.Parse(args[1:])
		cfgPath := *configPath
		if cfgPath == "" {
			cfgPath = client.DefaultConfigPath()
		}
		cfg := loadOrDefaultConfig(cfgPath, *mount, *noKeychain, *poll)
		kc := clientKeychain(cfg)
		s := &client.Syncer{Config: cfg, Keychain: kc, Logf: logf}
		if *once {
			changed, err := s.SyncOnce()
			fatal(err)
			fmt.Printf("sync once: changed=%v mount=%s\n", changed, cfg.Mount)
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fatal(s.SyncLoop(ctx))
	case "check":
		fs := flag.NewFlagSet("client check", flag.ExitOnError)
		mount := fs.String("mount", "", "mount path override")
		configPath := fs.String("config", "", "client config path")
		noKeychain := fs.Bool("no-keychain", false, "do not check the keychain")
		agyPath := fs.String("agy", "agy", "agy binary")
		_ = fs.Parse(args[1:])
		cfgPath := *configPath
		if cfgPath == "" {
			cfgPath = client.DefaultConfigPath()
		}
		cfg := loadOrDefaultConfig(cfgPath, *mount, *noKeychain, 0)
		res := client.Check(cfg, clientKeychain(cfg), *agyPath)
		for _, d := range res.Details {
			fmt.Println(d)
		}
		if !res.OK {
			os.Exit(1)
		}
	default:
		fatal(fmt.Errorf("unknown client command %q", args[0]))
	}
}
