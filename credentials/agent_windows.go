package credentials

import (
	"net"
	"os"
	"time"

	"github.com/Microsoft/go-winio"
)

func dialAgent() (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		sock = `\\.\pipe\openssh-ssh-agent`
	}

	timeout := 5 * time.Second
	return winio.DialPipe(sock, &timeout)
}
