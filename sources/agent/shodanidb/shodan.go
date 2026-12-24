package shodanidb

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"errors"
	"net"

	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/uncover/sources"
	iputil "github.com/projectdiscovery/utils/ip"
)

var (
	URL = "https://internetdb.shodan.io/%s"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "shodan-idb"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	results := make(chan sources.Result)

	if !iputil.IsIP(query.Query) && !iputil.IsCIDR(query.Query) {
		return nil, errors.New("only ip/cidr are accepted")
	}

	go func() {
		defer close(results)

		shodanRequest := &ShodanRequest{Query: query.Query}
		agent.query(ctx, URL, session, shodanRequest, results, query.Limit)
	}()

	return results, nil
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string, shodanRequest *ShodanRequest) (*http.Response, error) {
	shodanURL := fmt.Sprintf(URL, url.QueryEscape(shodanRequest.Query))
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, shodanURL, nil)
	if err != nil {
		return nil, err
	}
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, shodanRequest *ShodanRequest, results chan sources.Result, limit int) {
	var query string
	if iputil.IsIP(shodanRequest.Query) {
		if iputil.IsIPv4(shodanRequest.Query) {
			query = iputil.AsIPV4CIDR(shodanRequest.Query)
		} else if iputil.IsIPv6(shodanRequest.Query) {
			query = iputil.AsIPV6CIDR(shodanRequest.Query)
		}
	} else {
		query = shodanRequest.Query
	}
	_, network, err := net.ParseCIDR(query)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return
	}
	// an IPv4-mapped range (::ffff:a.b.c.d/n) is walked as the IPv4 range it holds
	if ip4 := network.IP.To4(); ip4 != nil {
		if ones, bits := network.Mask.Size(); bits == 128 && ones >= 96 {
			network = &net.IPNet{IP: ip4, Mask: net.CIDRMask(ones-96, 32)}
		}
	}
	firstIP, lastIP, err := mapcidr.AddressRange(network)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return
	}
	numberOfResults := 0
	for ip, done := firstIP, false; !done; ip, done = mapcidr.GetNextIP(ip), ip.Equal(lastIP) {
		if ctx.Err() != nil {
			return
		}
		resp, err := agent.queryURL(ctx, session, URL, &ShodanRequest{Query: ip.String()})
		if err != nil {
			if !sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err}) {
				return
			}
			continue
		}

		shodanResponse := &ShodanResponse{}
		// one response per address: close it here, a deferred close would hold
		// every connection open until the whole range is done
		decodeErr := json.NewDecoder(resp.Body).Decode(shodanResponse)
		_ = resp.Body.Close()
		if err := decodeErr; err != nil {
			if !sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err}) {
				return
			}
			continue
		}

		result := sources.Result{Source: agent.Name(), IP: shodanResponse.IP}
		result.Raw, _ = json.Marshal(shodanResponse)
		for _, port := range shodanResponse.Ports {
			result.Port = port
			result.Host = ""
			if !sources.SendResult(ctx, results, result) {
				return
			}
			for _, hostname := range shodanResponse.Hostnames {
				result.Host = hostname
				if !sources.SendResult(ctx, results, result) {
					return
				}
			}
			// the rows of one port differ only in the hostname, count them once
			numberOfResults++
			if sources.LimitReached(limit, numberOfResults) {
				return
			}
		}
	}
}

type ShodanRequest struct {
	Query string
}
