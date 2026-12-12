// Command relay runs the friend relay management service.
//
// Subcommands:
//
//	relay serve      -config config.json
//	relay admin-init -config config.json -username admin
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"goward/internal/config"
	"goward/internal/gost"
	"goward/internal/reconciler"
	"goward/internal/store"
	"goward/internal/web"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: relay <serve|admin-init> -config <file>")
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "admin-init":
		return adminInit(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q (want serve or admin-init)", args[0])
	}
}

func loadRuntime(path string) (*config.Runtime, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return cfg.Normalize()
}

func openStore(ctx context.Context, rt *config.Runtime) (*store.Store, error) {
	return store.Open(ctx, rt.DBPath, store.Config{
		PortMin:             rt.PortMin,
		PortMax:             rt.PortMax,
		AllowPrivateTargets: rt.AllowPrivateTargets,
		SelfIPs:             rt.SelfIPs,
		PublicHost:          rt.PublicHost,
	})
}

func adminInit(args []string) error {
	fs := flag.NewFlagSet("admin-init", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to the configuration file")
	username := fs.String("username", "admin", "administrator username")
	password := fs.String("password", "", "administrator password (prefer RELAY_ADMIN_PASSWORD)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}
	pw := *password
	if pw == "" {
		pw = os.Getenv("RELAY_ADMIN_PASSWORD")
	}
	if pw == "" {
		return errors.New("a password is required (-password or RELAY_ADMIN_PASSWORD)")
	}

	rt, err := loadRuntime(*configPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, rt)
	if err != nil {
		return err
	}
	defer st.Close()

	user, err := st.BootstrapAdmin(ctx, *username, pw)
	if err != nil {
		return err
	}
	fmt.Printf("administrator %q created (id %d)\n", user.Username, user.ID)
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to the configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	rt, err := loadRuntime(*configPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, rt)
	if err != nil {
		return err
	}
	defer st.Close()

	passwordPath, err := filepath.Abs(rt.DBPath + ".initial-admin-password")
	if err != nil {
		return err
	}
	pending, err := st.EnsureInitialAdmin(ctx, func() (string, error) {
		return initialAdminPassword(passwordPath)
	})
	if err != nil {
		return fmt.Errorf("initialize administrator: %w", err)
	}
	if pending {
		logger.Info("initial administrator setup required", "username", store.InitialAdminUsername, "password_file", passwordPath)
	}

	client, err := gost.NewHTTPClient(gost.HTTPConfig{
		BaseURL:  rt.GostBaseURL,
		Username: rt.GostUsername,
		Password: rt.GostPassword,
		Timeout:  rt.GostTimeout,
	})
	if err != nil {
		return fmt.Errorf("gost client: %w", err)
	}

	rec := reconciler.New(st, client, reconciler.Config{
		Interval:     rt.ReconcileInterval,
		ListenHost:   rt.ListenHost,
		UDPKeepalive: rt.UDPKeepalive,
		UDPIdleTTL:   rt.UDPIdleTTL,
		Logger:       logger,
	})

	site, err := web.New(st, web.Config{
		PublicHost:     rt.PublicHost,
		CookieSecure:   rt.CookieSecure,
		TrustedProxies: rt.TrustedProxies,
		SessionTTL:     rt.SessionTTL,
		Waker:          rec,
		InitialAdminFinished: func() {
			if err := os.Remove(passwordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				logger.Warn("remove expired initial administrator password file", "error", err)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("web: %w", err)
	}

	srv := &http.Server{
		Addr:              rt.HTTPAddr,
		Handler:           site.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	go rec.Run(ctx)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", rt.HTTPAddr, "production", rt.Production)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	}
}
