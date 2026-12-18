package naive

import (
	"net/http"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/shenaba/2s-ui/core/proxyheader"
	"github.com/shenaba/2s-ui/core/transport"
)

func (n *Inbound) source(request *http.Request) M.Socksaddr {
	return transport.FromRequest(request, func(peer M.Socksaddr, forwarded []string) M.Socksaddr {
		return proxyheader.Forwarded(n.logger, peer, forwarded, false)
	})
}
