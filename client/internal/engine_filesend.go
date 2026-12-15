package internal

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/filesend"
	nftypes "github.com/netbirdio/netbird/client/internal/netflow/types"
)

// fileSendInboxDir returns the inbox directory this peer opted into, or "".
// Prototype only: read from the environment instead of the profile config.
func fileSendInboxDir() string {
	return os.Getenv(filesend.InboxDirEnv)
}

// updateFileSend starts or stops the file receiver to match the local opt-in.
// Called on every network map, like updateVNC.
func (e *Engine) updateFileSend() error {
	inbox := fileSendInboxDir()
	if inbox == "" {
		return e.stopFileSend()
	}
	if e.config.BlockInbound {
		log.Info("file receiver disabled because inbound connections are blocked")
		return e.stopFileSend()
	}
	if e.fileSendSrv != nil {
		return nil
	}
	return e.startFileSend(inbox)
}

func (e *Engine) startFileSend(inbox string) error {
	if e.wgInterface == nil {
		return errors.New("wg interface not initialized")
	}
	wgAddr := e.wgInterface.Address()

	srv, err := filesend.New(filesend.Config{
		InboxDir: inbox,
		Network:  wgAddr,
		Resolve: func(ip netip.Addr) (string, bool) {
			state, ok := e.statusRecorder.PeerStateByIP(ip.String())
			if !ok {
				return "", false
			}
			return state.FQDN, true
		},
	})
	if err != nil {
		return fmt.Errorf("file receiver: %w", err)
	}

	addrs := []netip.Addr{wgAddr.IP}
	if wgAddr.HasIPv6() {
		addrs = append(addrs, wgAddr.IPv6)
	}
	var lns []net.Listener
	for _, ip := range addrs {
		ap := netip.AddrPortFrom(ip, filesend.DefaultPort)
		var ln net.Listener
		if nsNet := e.wgInterface.GetNet(); nsNet != nil {
			ln, err = nsNet.ListenTCPAddrPort(ap)
		} else {
			ln, err = net.Listen("tcp", ap.String())
		}
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return fmt.Errorf("file receiver listen on %s: %w", ap, err)
		}
		lns = append(lns, ln)
		go func(ln net.Listener) {
			if err := srv.Serve(ln); err != nil {
				log.Warnf("file receiver on %s stopped: %v", ln.Addr(), err)
			}
		}(ln)
		log.Infof("file receiver listening on %s, inbox %s", ap, inbox)
	}

	if e.wgInterface.GetNet() != nil {
		if registrar, ok := e.firewall.(interface {
			RegisterNetstackService(protocol nftypes.Protocol, port uint16)
		}); ok {
			registrar.RegisterNetstackService(nftypes.TCP, filesend.DefaultPort)
		}
	}

	e.fileSendSrv = srv
	e.fileSendInbox = inbox
	return nil
}

func (e *Engine) stopFileSend() error {
	if e.fileSendSrv == nil {
		return nil
	}
	err := e.fileSendSrv.Close()
	e.fileSendSrv = nil
	e.fileSendInbox = ""
	if err != nil {
		return fmt.Errorf("stop file receiver: %w", err)
	}
	log.Info("file receiver stopped")
	return nil
}

// restartFileSend rebinds the file receiver after the overlay sockets were
// renewed. See Engine.rebindOverlayListeners.
func (e *Engine) restartFileSend() error {
	if e.fileSendSrv == nil {
		return nil
	}
	inbox := e.fileSendInbox
	if err := e.stopFileSend(); err != nil {
		return err
	}
	return e.startFileSend(inbox)
}
