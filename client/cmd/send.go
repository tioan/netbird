package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/netbirdio/netbird/client/internal/filesend"
)

var (
	sendPort     int
	sendTimeout  time.Duration
	receiveInbox string
	receiveTo    string
)

var sendCmd = &cobra.Command{
	Use:   "send <peer> <file>...",
	Short: "Send files to a peer's inbox over the NetBird network (prototype)",
	Long: `Send files to another peer over the NetBird network.

The receiving peer must have opted in (` + filesend.InboxDirEnv + ` on its daemon) and an
access-control policy must allow TCP port ` + fmt.Sprint(filesend.DefaultPort) + ` from this peer to it.
<peer> is the peer's NetBird IP or DNS name.`,
	Example: "  netbird send laptop.netbird.cloud report.pdf photo.jpg",
	Args:    cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		host := args[0]
		var failed int
		for _, path := range args[1:] {
			ctx, cancel := context.WithTimeout(cmd.Context(), sendTimeout)
			got, err := filesend.Send(ctx, nil, host, sendPort, path)
			cancel()
			if err != nil {
				failed++
				cmd.PrintErrf("%s: %v\n", path, err)
				continue
			}
			cmd.Printf("%s: sent to %s as %q (%d bytes)\n", path, host, got.Name, got.Size)
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d files not sent", failed, len(args)-1)
		}
		return nil
	},
}

var receiveCmd = &cobra.Command{
	Use:   "receive",
	Short: "List files received from peers, or move them out of the inbox (prototype)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		inbox := receiveInbox
		if inbox == "" {
			inbox = os.Getenv(filesend.InboxDirEnv)
		}
		if inbox == "" {
			return errors.New("no inbox: pass --inbox or set " + filesend.InboxDirEnv)
		}
		entries, err := os.ReadDir(inbox)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			// Uploads in progress are hidden dot files.
			if strings.HasPrefix(entry.Name(), ".") || !entry.Type().IsRegular() {
				continue
			}
			src := filepath.Join(inbox, entry.Name())
			if receiveTo == "" {
				cmd.Println(entry.Name())
				continue
			}
			dst := filepath.Join(receiveTo, entry.Name())
			if _, err := os.Lstat(dst); err == nil {
				cmd.PrintErrf("%s: %s exists, left in the inbox\n", entry.Name(), dst)
				continue
			}
			if err := os.Rename(src, dst); err != nil {
				return fmt.Errorf("move %s: %w", entry.Name(), err)
			}
			cmd.Printf("%s -> %s\n", entry.Name(), dst)
		}
		return nil
	},
}

func init() {
	sendCmd.Flags().IntVar(&sendPort, "port", filesend.DefaultPort, "receiver port")
	sendCmd.Flags().DurationVar(&sendTimeout, "timeout", 30*time.Minute, "time limit per file")
	receiveCmd.Flags().StringVar(&receiveInbox, "inbox", "", "inbox directory (default $"+filesend.InboxDirEnv+")")
	receiveCmd.Flags().StringVar(&receiveTo, "to", "", "move received files into this directory")
}
