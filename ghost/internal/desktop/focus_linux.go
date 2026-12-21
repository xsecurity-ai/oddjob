package desktop

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// Bare Xvfb does not transfer keyboard focus when Chromium maps a separate
// GTK chooser. Follow visible top-level windows on this recording's own X
// socket. Chromium still owns window placement, menus and pointer input.
func startDisplayFocus(ctx context.Context, socket, cookie string) (func(), error) {
	transport, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	_ = transport.SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := xgb.NewConnNetWithCookieHex(transport, cookie)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	screen := xproto.Setup(conn).DefaultScreen(conn)
	if screen == nil {
		_ = transport.Close()
		return nil, fmt.Errorf("private X server has no screen")
	}
	root := screen.Root
	err = xproto.ChangeWindowAttributesChecked(conn, root, xproto.CwEventMask,
		[]uint32{xproto.EventMaskSubstructureNotify}).Check()
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	_ = transport.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var active xproto.Window
		for {
			event, err := conn.WaitForEvent()
			if event == nil && err == nil {
				return
			}
			switch event.(type) {
			case xproto.MapNotifyEvent, xproto.UnmapNotifyEvent, xproto.DestroyNotifyEvent:
				if next := focusWindow(conn, root); next != active {
					if next == 0 || xproto.SetInputFocusChecked(conn, xproto.InputFocusParent, next, xproto.TimeCurrentTime).Check() == nil {
						active = next
					}
				}
			}
		}
	}()
	return func() {
		// Give the final X round trip a bound even if the display is dying.
		_ = transport.SetDeadline(time.Now().Add(time.Second))
		conn.Close()
		<-done
	}, nil
}

func focusWindow(conn *xgb.Conn, root xproto.Window) xproto.Window {
	tree, err := xproto.QueryTree(conn, root).Reply()
	if err != nil || tree == nil {
		return 0
	}
	// X returns children bottom-to-top. Ignore override-redirect menus and
	// tiny helper windows used by Chromium for clipboard and X events.
	for i := len(tree.Children) - 1; i >= 0; i-- {
		window := tree.Children[i]
		attrs, err := xproto.GetWindowAttributes(conn, window).Reply()
		if err != nil || attrs == nil || attrs.OverrideRedirect || attrs.MapState != xproto.MapStateViewable || attrs.Class != xproto.WindowClassInputOutput {
			continue
		}
		geometry, err := xproto.GetGeometry(conn, xproto.Drawable(window)).Reply()
		if err == nil && geometry != nil && geometry.Width >= 32 && geometry.Height >= 32 {
			return window
		}
	}
	return 0
}
