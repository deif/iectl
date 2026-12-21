package bsp

import (
	"context"
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/deif/iectl/auth"
	"github.com/deif/iectl/cmd/bsp/debug"
	"github.com/deif/iectl/cmd/bsp/service"
	"github.com/deif/iectl/cmd/bsp/sshkey"
	"github.com/deif/iectl/mdns"
	sshc "github.com/deif/iectl/ssh"
	"github.com/deif/iectl/target"
	"github.com/deif/iectl/tui"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var RootCmd = &cobra.Command{
	Use:   "bsp",
	Short: "Collection of commands relating to the bsp rest api",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		err := cmd.ValidateRequiredFlags()
		if err != nil {
			return err
		}
		err = cmd.ValidateFlagGroups()
		if err != nil {
			return err
		}

		if cmd == changePasswordCmd {
			// This command authenticates with the current password itself, without
			// falling through to automatic renewal or ordinary credential saving.
			return nil
		}

		targets, err := targetsFromFlags(cmd)
		if err != nil {
			return fmt.Errorf("could not get targets from flags: %w", err)
		}
		options, err := bspConnectionOptions(cmd)
		if err != nil {
			return err
		}

		user, _ := cmd.Flags().GetString("username")
		pass, _ := cmd.Flags().GetString("password")

		collection := target.Collection{}
		for _, host := range targets {
			endpoint, err := connectTarget(cmd, host, user, pass, options)
			if err != nil {
				return fmt.Errorf("connect %s: %w", host, err)
			}
			collection = append(collection, endpoint)
		}

		cmd.SetContext(target.NewContext(cmd.Context(), collection))

		return nil
	},
}

func bspConnectionOptions(cmd *cobra.Command) ([]auth.Option, error) {
	options := make([]auth.Option, 0)
	insecure, _ := cmd.Flags().GetBool("insecure")
	if insecure {
		options = append(options, auth.WithInsecure)
	}

	sshProxyJumps, _ := cmd.Flags().GetStringSlice("ssh-proxyjump")
	sshProxyJumpInsecure, _ := cmd.Flags().GetBool("ssh-proxyjump-insecure")

	sshOpts := make([]sshc.Option, 0)
	if sshProxyJumpInsecure {
		sshOpts = append(sshOpts, sshc.WithInsecureIgnoreHostkey)
	}

	sshProxyJumpIdentity, _ := cmd.Flags().GetString("ssh-proxyjump-identity")
	if sshProxyJumpIdentity != "" {
		opt, err := sshc.WithIdentityFile(sshProxyJumpIdentity)
		if err != nil {
			return nil, fmt.Errorf("unable to create ssh client config for proxyjump identity %s: %w", sshProxyJumpIdentity, err)
		}
		sshOpts = append(sshOpts, opt)
	}

	for _, v := range sshProxyJumps {
		c, err := sshc.ClientConfig(sshOpts...)
		if err != nil {
			return nil, fmt.Errorf("unable to create ssh client config for proxyjump %s: %w", v, err)
		}
		opt, err := auth.WithSSHTunnel(v, c)
		if err != nil {
			return nil, fmt.Errorf("unable to create ssh tunnel for proxyjump %s: %w", v, err)
		}
		options = append(options, opt)
	}

	return options, nil
}

func targetsFromFlags(cmd *cobra.Command) ([]string, error) {
	// if targets where directly specified, use them
	t, _ := cmd.Flags().GetStringSlice("target")
	if len(t) != 0 {
		return expandTargets(t)
	}

	timeout, _ := cmd.Flags().GetDuration("target-timeout")
	pickAny, _ := cmd.Flags().GetBool("target-any")
	if pickAny {
		return firstTarget(timeout)
	}

	pickAll, _ := cmd.Flags().GetBool("target-all")
	if pickAll {
		return allTargets(timeout)
	}

	// if we reached this far, there where no --target's specified
	// and --target-any and target-all where both off. If we have an interactive
	// terminal - let the user choose though the browser
	interactive, _ := cmd.Flags().GetBool("interactive")
	if interactive {
		return browseTargets()
	}

	return nil, fmt.Errorf("no targets specified, and terminal is not interactive")
}

func firstTarget(timeout time.Duration) ([]string, error) {
	q := dns.Question{Name: dns.Fqdn("_base-unit-deif._tcp.local"), Qtype: dns.TypePTR}
	browser := mdns.Browser{Question: q}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	updates, err := browser.Run(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to browse mdns: %w", err)
	}

	t, ok := <-updates
	if !ok {
		return nil, fmt.Errorf("found no targets within deadline")
	}

	return []string{t[0].Hostname}, nil
}

func allTargets(timeout time.Duration) ([]string, error) {
	q := dns.Question{Name: dns.Fqdn("_base-unit-deif._tcp.local"), Qtype: dns.TypePTR}
	browser := mdns.Browser{Question: q}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	updates, err := browser.Run(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to browse mdns: %w", err)
	}

	// we are looking for the last update.
	var found []*mdns.Target
	for {
		t, ok := <-updates
		if !ok {
			break
		}
		found = t
	}

	if len(found) == 0 {
		return nil, fmt.Errorf("found no targets within deadline")
	}

	targets := make([]string, 0)
	for _, v := range found {
		targets = append(targets, v.Hostname)
	}

	return targets, nil
}

func browseTargets() ([]string, error) {
	q := dns.Question{Name: dns.Fqdn("_base-unit-deif._tcp.local"), Qtype: dns.TypePTR}

	browser := mdns.Browser{Question: q}

	var err error
	updates, err := browser.Run(context.Background())
	if err != nil {
		return nil, fmt.Errorf("unable to browse mdns: %w", err)
	}

	m := tui.BrowserModel(updates)

	p := tea.NewProgram(m, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		return nil, fmt.Errorf("unable to run tui: %w", err)
	}

	targets := make([]string, 0)
	for _, v := range m.Selected {
		targets = append(targets, v.Hostname)
	}

	return targets, nil
}

func init() {
	RootCmd.PersistentFlags().StringSliceP("target", "t", []string{}, "hostname or address of a target (IPv6 link-local: [fe80::1%interface]); multiple targets via repeating (-t a -t b), commas (-t a,b), spaces (-t \"a b\") or an IPv4 last-octet range (-t 172.29.3.11-13)")
	RootCmd.PersistentFlags().Bool("target-any", false, "any target, first answer picked - for networks with exactly one controller")
	RootCmd.PersistentFlags().Bool("target-all", false, "search for targets, operate on all found within timeout")
	RootCmd.MarkFlagsMutuallyExclusive("target", "target-any", "target-all")

	RootCmd.PersistentFlags().String("ssh-proxyjump-identity", "", "specify private key file for ssh-proxyjump authentication")
	RootCmd.PersistentFlags().Bool("ssh-proxyjump-insecure", false, "skip host verification of ssh-proxyjump")
	RootCmd.PersistentFlags().StringSliceP("ssh-proxyjump", "J", []string{}, "establish a connection to the target host by first SSH-ing into the jump host(s), then setting up TCP forwarding from there to the final destination")
	RootCmd.MarkFlagsMutuallyExclusive("ssh-proxyjump", "target-any", "target-all")

	RootCmd.PersistentFlags().Duration("target-timeout", time.Second, "timeout for --target-all and --target-any")

	RootCmd.PersistentFlags().StringP("username", "u", "admin", "specify username")
	RootCmd.PersistentFlags().StringP("password", "p", "admin", "explicit bootstrap password (otherwise use saved credentials, then factory default)")
	RootCmd.PersistentFlags().Bool("yes-generate-password", false, "generate and securely save a new password without prompting when renewal is required")
	RootCmd.PersistentFlags().Bool("insecure", false, "do not verify connection certificates or saved device pins")
	RootCmd.PersistentFlags().String("tofu", "false", "ask to trust unknown TLS public keys, or use --tofu=SHA256:<base64> to require and enroll a known fingerprint without prompting")
	RootCmd.PersistentFlags().Lookup("tofu").NoOptDefVal = "true"
	RootCmd.MarkFlagsMutuallyExclusive("tofu", "insecure")
	RootCmd.AddCommand(service.RootCmd)
	RootCmd.AddCommand(sshkey.RootCmd)
	RootCmd.AddCommand(debug.RootCmd)
}
