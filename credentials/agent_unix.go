//go:build !windows

package credentials

import (
	"fmt"
	"net"
	"os"
	"time"
)

func dialAgent() (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, fmt.Errorf("SSH_AUTH_SOCK is not set")
	}

	return net.DialTimeout("unix", sock, 5*time.Second)
}
