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

	"agyquota/internal/atomicfile"
	"agyquota/internal/auth"
	"agyquota/internal/client"
	"agyquota/internal/daemon"
	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/httpapi"
	"agyquota/internal/policy"
	"agyquota/internal/pool"
	"agyquota/internal/probe"
	"agyquota/internal/store"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usageExit(2)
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
	case "key":
		cmdKey(os.Args[2:])
	case "client":
		cmdClient(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("agyquota " + version)
	case "help", "--help", "-h":
		usageExit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usageExit(2)
	}
}

func usageExit(code int) {
	out := os.Stderr
	if code == 0 {
		out = os.Stdout
	}
	fmt.Fprintln(out, `usage: agyquota <command> [flags]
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
  key         create | list | revoke (server API keys)
  client      setup | sync | check | pool
  version`)
	os.Exit(code)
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

type boolFlag interface {
	IsBoolFlag() bool
}

// parseFlagsInterspersed parses args while allowing flags after positional
// arguments. It supports -flag, --flag, -flag=value, --flag=value, bool flags,
// and "--" to terminate flag parsing.
func parseFlagsInterspersed(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	missingArg := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			posArgs = append(posArgs, arg)
			continue
		}
		dashes := 1
		if arg[1] == '-' {
			dashes = 2
		}
		name, _, hasEq := strings.Cut(arg[dashes:], "=")
		flagArgs = append(flagArgs, arg)
		if hasEq {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			flagArgs = append(flagArgs, args[i+1])
			i++
		} else {
			// Avoid inserting "--" right after a flag awaiting a value, which
			// would cause flag.FlagSet.Parse to consume "--" as the value.
			missingArg = true
		}
	}
	reordered := flagArgs
	if !missingArg && len(posArgs) > 0 {
		reordered = make([]string, 0, len(flagArgs)+1+len(posArgs))
		reordered = append(reordered, flagArgs...)
		reordered = append(reordered, "--")
		reordered = append(reordered, posArgs...)
	}
	return fs.Parse(reordered)
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return visited
}

func validateTargetGroup(group string) error {
	switch group {
	case domain.GroupGemini, domain.GroupClaude:
		return nil
	default:
		return fmt.Errorf("invalid --target-group %q (want %q or %q)", group, domain.GroupGemini, domain.GroupClaude)
	}
}

func validatePoll(poll int) error {
	if poll <= 0 {
		return errors.New("--poll must be greater than 0")
	}
	return nil
}

// validateProbeTimeout enforces a 1s minimum so durations can be persisted as
// positive whole seconds in Policy.ProbeTimeoutSeconds.
func validateProbeTimeout(d time.Duration) error {
	if d < time.Second {
		return fmt.Errorf("--probe-timeout must be at least 1s (got %s)", d)
	}
	return nil
}

func validatePolicyFlags(visited map[string]bool, targetGroup string, poll int) error {
	if visited["target-group"] {
		if err := validateTargetGroup(targetGroup); err != nil {
			return err
		}
	}
	if visited["poll"] {
		if err := validatePoll(poll); err != nil {
			return err
		}
	}
	return nil
}

func applyPolicyOverrides(st *store.Store, visited map[string]bool, targetGroup string, poll int) error {
	if !visited["target-group"] && !visited["poll"] {
		return nil
	}
	unlock, err := st.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	stt, err := st.LoadState()
	if err != nil {
		return err
	}
	if visited["target-group"] {
		stt.Policy.TargetGroup = targetGroup
	}
	if visited["poll"] {
		stt.Policy.PollSeconds = poll
	}
	return st.SaveState(stt)
}

type fileSnapshot struct {
	existed bool
	data    []byte
	perm    os.FileMode
}

func snapshotFile(path string) (fileSnapshot, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileSnapshot{}, nil
		}
		return fileSnapshot{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSnapshot{}, err
	}
	return fileSnapshot{existed: true, data: data, perm: fi.Mode().Perm()}, nil
}

func restoreFile(path string, snap fileSnapshot) error {
	if !snap.existed {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	perm := snap.perm
	if perm == 0 {
		perm = 0o600
	}
	return atomicfile.WriteFile(path, snap.data, perm)
}

func appendAuditWarn(st *store.Store, entry map[string]any) {
	if err := st.AppendAudit(entry); err != nil {
		fmt.Fprintf(os.Stderr, "warning: audit append failed: %v\n", err)
	}
}

// probeTimeoutFor resolves the probe timeout: an explicit --probe-timeout flag
// wins, otherwise the persisted policy's probe_timeout_seconds is used.
func probeTimeoutFor(st *store.Store, visited map[string]bool, flagTimeout time.Duration) time.Duration {
	if visited["probe-timeout"] {
		if flagTimeout <= 0 {
			fatal(errors.New("--probe-timeout must be greater than 0"))
		}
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

type tickFlags struct {
	stateDir    *string
	exportDir   *string
	agyPath     *string
	timeout     *time.Duration
	targetGroup *string
	poll        *int
}

func registerTickFlags(fs *flag.FlagSet) tickFlags {
	return tickFlags{
		stateDir:    fs.String("state-dir", "", "state directory"),
		exportDir:   fs.String("export-dir", "", "shared export directory"),
		agyPath:     fs.String("agy", "agy", "agy binary"),
		timeout:     fs.Duration("probe-timeout", 15*time.Second, "probe timeout"),
		targetGroup: fs.String("target-group", "", "target quota group"),
		poll:        fs.Int("poll", 0, "poll interval in seconds"),
	}
}

func buildTickDaemon(fs *flag.FlagSet, tf tickFlags) *daemon.Daemon {
	visited := visitedFlags(fs)
	fatal(validatePolicyFlags(visited, *tf.targetGroup, *tf.poll))
	st := store.New(*tf.stateDir)
	timeout := probeTimeoutFor(st, visited, *tf.timeout)
	fatal(applyPolicyOverrides(st, visited, *tf.targetGroup, *tf.poll))
	return &daemon.Daemon{
		Store:      st,
		Runner:     &probe.Runner{AgyPath: *tf.agyPath, Timeout: timeout},
		ExportPath: exportPathFor(st, *tf.exportDir),
		Logf:       logf,
	}
}

func runTickOnce(d *daemon.Daemon) {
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
	if len(res.Errors) > 0 {
		os.Exit(1)
	}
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
	tf := registerTickFlags(fs)
	once := fs.Bool("once", false, "run one tick and exit")
	listen := fs.String("listen", "", "HTTP/HTTPS listen address for remote clients (e.g. :8080)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate PEM path (requires --tls-key)")
	tlsKey := fs.String("tls-key", "", "TLS private key PEM path (requires --tls-cert)")
	_ = fs.Parse(args)

	d := buildTickDaemon(fs, tf)
	if *once {
		runTickOnce(d)
		return
	}
	if (*tlsCert != "" || *tlsKey != "") && strings.TrimSpace(*listen) == "" {
		fatal(errors.New("--tls-cert and --tls-key require --listen"))
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fatal(errors.New("both --tls-cert and --tls-key must be set together"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if strings.TrimSpace(*listen) == "" {
		fatal(d.Serve(ctx))
		return
	}

	// Ensure at least one active API key exists before exposing the HTTP server.
	unlock, err := d.Store.Lock()
	fatal(err)
	rec, plain, created, err := auth.EnsureActive(d.Store.AuthKeysPath(), "default", time.Now())
	unlock()
	fatal(err)
	if created {
		appendAuditWarn(d.Store, map[string]any{
			"at":     rec.CreatedAt,
			"event":  "key_create",
			"key_id": rec.ID,
			"name":   rec.Name,
		})
		fmt.Printf("issued default API key (save now, shown once):\n  id=%s name=%s\n  key=%s\n", rec.ID, rec.Name, plain)
	}

	apiSrv := &httpapi.Server{
		Addr:       strings.TrimSpace(*listen),
		ExportPath: d.ExportPath,
		KeysPath:   d.Store.AuthKeysPath(),
		Store:      d.Store,
		TLSCert:    *tlsCert,
		TLSKey:     *tlsKey,
		Logf:       logf,
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	go func() {
		err := d.Serve(runCtx)
		cancel()
		errCh <- err
	}()
	go func() {
		err := apiSrv.ListenAndServe(runCtx)
		cancel()
		errCh <- err
	}()

	var firstErr error
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	fatal(firstErr)
}

func cmdKey(args []string) {
	if len(args) < 1 {
		fatal(errors.New("usage: agyquota key <create|list|revoke> [flags]"))
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("key create", flag.ExitOnError)
		stateDir := fs.String("state-dir", "", "state directory")
		name := fs.String("name", "", "optional label for the key (e.g. macbook)")
		_ = parseFlagsInterspersed(fs, args[1:])
		st := store.New(*stateDir)
		unlock, err := st.Lock()
		fatal(err)
		defer unlock()
		rec, plain, err := auth.Create(st.AuthKeysPath(), *name, time.Now())
		fatal(err)
		appendAuditWarn(st, map[string]any{
			"at":     rec.CreatedAt,
			"event":  "key_create",
			"key_id": rec.ID,
			"name":   rec.Name,
		})
		fmt.Printf("id:     %s\n", rec.ID)
		if rec.Name != "" {
			fmt.Printf("name:   %s\n", rec.Name)
		}
		fmt.Printf("key:    %s\n", plain)
		fmt.Println("note:   save this key now; only its SHA-256 hash is stored on the server")
	case "list":
		fs := flag.NewFlagSet("key list", flag.ExitOnError)
		stateDir := fs.String("state-dir", "", "state directory")
		_ = fs.Parse(args[1:])
		st := store.New(*stateDir)
		keys, err := auth.Load(st.AuthKeysPath())
		fatal(err)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tPREFIX\tSTATUS\tCREATED")
		for _, k := range keys {
			status := "active"
			if !k.Active() {
				status = "revoked@" + shortTime(k.RevokedAt)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", k.ID, k.Name, k.Prefix, status, shortTime(k.CreatedAt))
		}
		_ = w.Flush()
	case "revoke":
		fs := flag.NewFlagSet("key revoke", flag.ExitOnError)
		stateDir := fs.String("state-dir", "", "state directory")
		_ = parseFlagsInterspersed(fs, args[1:])
		if fs.NArg() != 1 {
			fatal(errors.New("usage: agyquota key revoke <key-id>"))
		}
		st := store.New(*stateDir)
		unlock, err := st.Lock()
		fatal(err)
		defer unlock()
		rec, err := auth.Revoke(st.AuthKeysPath(), fs.Arg(0), time.Now())
		fatal(err)
		appendAuditWarn(st, map[string]any{
			"at":     rec.RevokedAt,
			"event":  "key_revoke",
			"key_id": rec.ID,
			"name":   rec.Name,
		})
		fmt.Printf("revoked %s (%s)\n", rec.ID, rec.Prefix)
	default:
		fatal(fmt.Errorf("unknown key command %q", args[0]))
	}
}

func cmdExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	tf := registerTickFlags(fs)
	_ = fs.Parse(args)
	d := buildTickDaemon(fs, tf)
	runTickOnce(d)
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
	fatal(store.ValidateAccountID(*name))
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
	runner := &probe.Runner{AgyPath: *agyPath, Timeout: probeTimeoutFor(st, visitedFlags(fs), *timeout)}
	if _, err := st.LoadAccount(*name); err == nil {
		fatal(fmt.Errorf("account %q already exists", *name))
	}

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
	_ = parseFlagsInterspersed(fs, args)
	st := store.New(*stateDir)
	runnerTimeout := probeTimeoutFor(st, visitedFlags(fs), *timeout)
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
		Runner:     &probe.Runner{AgyPath: *agyPath, Timeout: runnerTimeout},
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
	_ = parseFlagsInterspersed(fs, args)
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
	exportPath := exportPathFor(st, *exportDir)
	now := time.Now().UTC().Format(time.RFC3339)
	prev := stt.Current
	stt.Pin = a.ID
	rotated := prev != a.ID
	if rotated {
		stt.Current = a.ID
		stt.LastRotation = &domain.LastRotation{At: now, From: prev, To: a.ID, Reason: "manual pin"}
	}
	prevExport, err := snapshotFile(exportPath)
	fatal(err)
	fatal(export.Token(exportPath, a.Token))
	if err := st.SaveState(stt); err != nil {
		if rerr := restoreFile(exportPath, prevExport); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: restore export %s failed: %v\n", exportPath, rerr)
		}
		fatal(err)
	}
	if rotated {
		appendAuditWarn(st, map[string]any{"at": stt.LastRotation.At, "event": "rotate", "from": prev, "to": a.ID, "reason": "manual pin"})
	}
	fmt.Printf("pinned %s (export=%s)\n", a.ID, exportPath)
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
	_ = parseFlagsInterspersed(fs, args)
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
	if _, err := st.LoadAccount(id); err != nil {
		fatal(err)
	}
	prevState := *stt
	if stt.Pin == id {
		stt.Pin = ""
	}
	exportPath := exportPathFor(st, *exportDir)
	wasCurrent := stt.Current == id
	var prevExport fileSnapshot
	var rotateAudit map[string]any
	if wasCurrent {
		accounts, err := st.ListAccounts()
		fatal(err)
		remaining := make([]*domain.Account, 0, len(accounts))
		for _, a := range accounts {
			if a.ID != id {
				remaining = append(remaining, a)
			}
		}
		dec := policy.Decide(stt, remaining, time.Now())
		var target *domain.Account
		for _, a := range remaining {
			if a.ID == dec.TargetID {
				target = a
				break
			}
		}
		prevExport, err = snapshotFile(exportPath)
		fatal(err)
		if target != nil {
			fatal(export.Token(exportPath, target.Token))
			now := time.Now().UTC().Format(time.RFC3339)
			stt.Current = target.ID
			stt.LastRotation = &domain.LastRotation{At: now, From: id, To: target.ID, Reason: "current account removed"}
			rotateAudit = map[string]any{"at": now, "event": "rotate", "from": id, "to": target.ID, "reason": "current account removed"}
		} else {
			if err := os.Remove(exportPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				fatal(err)
			}
			stt.Current = ""
		}
	}
	if err := st.SaveState(stt); err != nil {
		if wasCurrent {
			if rerr := restoreFile(exportPath, prevExport); rerr != nil {
				fmt.Fprintf(os.Stderr, "warning: restore export %s failed: %v\n", exportPath, rerr)
			}
		}
		fatal(err)
	}
	if err := st.DeleteAccount(id); err != nil {
		if rerr := st.SaveState(&prevState); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: rollback state failed: %v\n", rerr)
		}
		if wasCurrent {
			if rerr := restoreFile(exportPath, prevExport); rerr != nil {
				fmt.Fprintf(os.Stderr, "warning: restore export %s failed: %v\n", exportPath, rerr)
			}
		}
		fatal(err)
	}
	if err := os.RemoveAll(st.ProbeDir(id)); err != nil {
		fmt.Fprintf(os.Stderr, "warning: remove probe dir %s: %v\n", st.ProbeDir(id), err)
	}
	if rotateAudit != nil {
		appendAuditWarn(st, rotateAudit)
	}
	appendAuditWarn(st, map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "event": "remove", "account": id})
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
	probeTimeout := fs.Duration("probe-timeout", 0, "probe timeout (duration >= 1s; truncated to whole seconds)")
	maxFailures := fs.Int("max-failures", 0, "max consecutive failures")
	prefer := fs.String("prefer", "", "account choice: score (most quota left) or earliest_reset (weekly reset soonest first)")
	_ = fs.Parse(args)
	visited := visitedFlags(fs)
	fatal(validatePolicyFlags(visited, *targetGroup, *poll))
	if visited["rotate-below"] && (*rotateBelow < 0 || *rotateBelow > 100) {
		fatal(errors.New("--rotate-below must be between 0 and 100"))
	}
	if visited["sticky-above"] && (*stickyAbove < 0 || *stickyAbove > 100) {
		fatal(errors.New("--sticky-above must be between 0 and 100"))
	}
	if visited["margin"] && *margin < 0 {
		fatal(errors.New("--margin must be 0 or greater"))
	}
	if visited["probe-timeout"] {
		fatal(validateProbeTimeout(*probeTimeout))
	}
	if visited["max-failures"] && *maxFailures <= 0 {
		fatal(errors.New("--max-failures must be greater than 0"))
	}
	if visited["prefer"] && *prefer != domain.PreferScore && *prefer != domain.PreferEarliestReset {
		fatal(fmt.Errorf("invalid --prefer %q (want %q or %q)", *prefer, domain.PreferScore, domain.PreferEarliestReset))
	}
	st := store.New(*stateDir)
	unlock, err := st.Lock()
	fatal(err)
	defer unlock()
	stt, err := st.LoadState()
	fatal(err)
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
		// Policy stores probe_timeout_seconds as an int, so sub-second
		// fractions are truncated toward zero (values < 1s are rejected above).
		stt.Policy.ProbeTimeoutSeconds = int(*probeTimeout / time.Second)
	}
	if visited["max-failures"] {
		stt.Policy.MaxConsecutiveFailures = *maxFailures
	}
	if visited["prefer"] {
		stt.Policy.Prefer = *prefer
		if *prefer == domain.PreferScore {
			stt.Policy.Prefer = ""
		}
	}
	fatal(st.SaveState(stt))
	b, _ := json.MarshalIndent(stt.Policy, "", "  ")
	fmt.Println(string(b))
}

func resolveAPIKey(flagVal string) string {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal)
	}
	return strings.TrimSpace(os.Getenv("AGYQUOTA_API_KEY"))
}

func loadOrDefaultConfig(configPath, mount, server, apiKey string, noKeychain bool, poll int) *client.Config {
	cfg, err := client.LoadConfig(configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fatal(fmt.Errorf("load client config %s: %w", configPath, err))
		}
		if mount == "" && server == "" {
			fatal(fmt.Errorf("no client config at %s; pass --mount or --server: %w", configPath, err))
		}
		cfg = &client.Config{
			Mode:        client.ModeSync,
			Mount:       mount,
			Server:      server,
			APIKey:      strings.TrimSpace(apiKey),
			LocalToken:  client.DefaultTokenPath(),
			PollSeconds: 2,
		}
	} else if cfg == nil {
		fatal(fmt.Errorf("client config %s is empty", configPath))
	}
	if mount != "" && server != "" {
		fatal(errors.New("cannot specify both --mount and --server"))
	}
	if mount != "" {
		cfg.Mount = mount
		cfg.Server = ""
		cfg.APIKey = ""
	}
	if server != "" {
		cfg.Server = server
		cfg.Mount = ""
	}
	if strings.TrimSpace(apiKey) != "" {
		cfg.APIKey = strings.TrimSpace(apiKey)
	}
	if cfg.Server != "" && cfg.APIKey == "" {
		cfg.APIKey = resolveAPIKey("")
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
		fatal(errors.New("usage: agyquota client <setup|sync|check|pool> [flags]"))
	}
	switch args[0] {
	case "setup":
		fs := flag.NewFlagSet("client setup", flag.ExitOnError)
		mount := fs.String("mount", "", "path to mounted token file")
		server := fs.String("server", "", "remote agyquota HTTP/HTTPS server URL")
		apiKey := fs.String("api-key", "", "server-issued API key (or set AGYQUOTA_API_KEY)")
		link := fs.Bool("link", false, "file mode: copy-sync local token without keychain (legacy flag name)")
		noAgent := fs.Bool("no-agent", false, "do not install the macOS LaunchAgent")
		noKeychain := fs.Bool("no-keychain", false, "do not touch the macOS keychain")
		configPath := fs.String("config", "", "client config path")
		localToken := fs.String("local-token", "", "local token path override")
		_ = fs.Parse(args[1:])
		if (*mount == "") == (*server == "") {
			fatal(errors.New("exactly one of --mount or --server is required"))
		}
		key := resolveAPIKey(*apiKey)
		if *server != "" && key == "" {
			fatal(errors.New("--api-key (or AGYQUOTA_API_KEY) is required when using --server"))
		}
		mode := client.ModeSync
		if *link {
			mode = client.ModeFile
		}
		exe, err := os.Executable()
		fatal(err)
		cfg, summary, err := client.Setup(client.Options{
			Mount:        *mount,
			Server:       *server,
			APIKey:       key,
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
			if cfg.Server != "" {
				fmt.Printf("\nconfig: %s (mode=%s server=%s)\n", cp, cfg.Mode, cfg.Server)
			} else {
				fmt.Printf("\nconfig: %s (mode=%s mount=%s)\n", cp, cfg.Mode, cfg.Mount)
			}
		}
	case "sync":
		fs := flag.NewFlagSet("client sync", flag.ExitOnError)
		mount := fs.String("mount", "", "mount path override")
		server := fs.String("server", "", "remote server URL override")
		apiKey := fs.String("api-key", "", "API key override (or AGYQUOTA_API_KEY)")
		configPath := fs.String("config", "", "client config path")
		once := fs.Bool("once", false, "sync once and exit")
		poll := fs.Int("poll", 0, "poll interval seconds override")
		noKeychain := fs.Bool("no-keychain", false, "do not touch the keychain")
		_ = fs.Parse(args[1:])
		cfgPath := *configPath
		if cfgPath == "" {
			cfgPath = client.DefaultConfigPath()
		}
		cfg := loadOrDefaultConfig(cfgPath, *mount, *server, *apiKey, *noKeychain, *poll)
		kc := clientKeychain(cfg)
		s := &client.Syncer{Config: cfg, Keychain: kc, Logf: logf}
		if *once {
			changed, err := s.SyncOnce()
			fatal(err)
			if cfg.Server != "" {
				fmt.Printf("sync once: changed=%v server=%s\n", changed, cfg.Server)
			} else {
				fmt.Printf("sync once: changed=%v mount=%s\n", changed, cfg.Mount)
			}
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fatal(s.SyncLoop(ctx))
	case "check":
		fs := flag.NewFlagSet("client check", flag.ExitOnError)
		mount := fs.String("mount", "", "mount path override")
		server := fs.String("server", "", "remote server URL override")
		apiKey := fs.String("api-key", "", "API key override (or AGYQUOTA_API_KEY)")
		configPath := fs.String("config", "", "client config path")
		noKeychain := fs.Bool("no-keychain", false, "do not check the keychain")
		agyPath := fs.String("agy", "agy", "agy binary")
		_ = fs.Parse(args[1:])
		cfgPath := *configPath
		if cfgPath == "" {
			cfgPath = client.DefaultConfigPath()
		}
		cfg := loadOrDefaultConfig(cfgPath, *mount, *server, *apiKey, *noKeychain, 0)
		res := client.Check(cfg, clientKeychain(cfg), *agyPath)
		for _, d := range res.Details {
			fmt.Println(d)
		}
		if !res.OK {
			os.Exit(1)
		}
	case "pool":
		fs := flag.NewFlagSet("client pool", flag.ExitOnError)
		server := fs.String("server", "", "remote server URL override")
		apiKey := fs.String("api-key", "", "API key override (or AGYQUOTA_API_KEY)")
		configPath := fs.String("config", "", "client config path")
		asJSON := fs.Bool("json", false, "print the raw JSON snapshot")
		_ = fs.Parse(args[1:])
		cfgPath := *configPath
		if cfgPath == "" {
			cfgPath = client.DefaultConfigPath()
		}
		cfg := loadOrDefaultConfig(cfgPath, "", *server, *apiKey, false, 0)
		if cfg.Server == "" {
			fatal(fmt.Errorf("client pool needs a remote server: %s has no server; pass --server", cfgPath))
		}
		if cfg.APIKey == "" {
			fatal(errors.New("--api-key (or AGYQUOTA_API_KEY) is required"))
		}
		snap, err := client.FetchRemotePool(context.Background(), nil, cfg.Server, cfg.APIKey)
		fatal(err)
		if *asJSON {
			b, err := json.MarshalIndent(snap, "", "  ")
			fatal(err)
			fmt.Println(string(b))
			return
		}
		fatal(pool.Render(os.Stdout, snap, time.Now()))
	default:
		fatal(fmt.Errorf("unknown client command %q", args[0]))
	}
}
