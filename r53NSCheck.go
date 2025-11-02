package r53nscheck

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/miekg/dns"
)

type Options struct {
	Domain    string
	Expected  []string
	Resolvers []string
	Timeout   time.Duration
	Region    string
}

type Result struct {
	Domain      string
	Expected    []string
	Route53NS   []string
	PublicViews map[string][]string
	OK          bool
}

const defaultTimeout = 5 * time.Second

var defaultResolvers = []string{"8.8.8.8:53", "1.1.1.1:53"}

func Run(ctx context.Context, opt Options) (Result, error) {
	if opt.Domain == "" {
		return Result{}, fmt.Errorf("Illegal Argument: domain is required.")
	}
	if len(opt.Resolvers) == 0 {
		opt.Resolvers = defaultResolvers
	}
	if opt.Timeout <= 0 {
		opt.Timeout = defaultTimeout
	}

	var loaders []func(*config.LoadOptions) error
	if opt.Region != "" {
		loaders = append(loaders, config.WithRegion(opt.Region))
	}

	awsCfg, err := config.LoadDefaultConfig(ctx, loaders...)
	if err != nil {
		return Result{}, fmt.Errorf("Load aws config: %w", err)
	}

	r53client := route53.NewFromConfig(awsCfg)
	route53NS, err := route53NameServers(ctx, r53client, opt.Domain)
	if err != nil {
		return Result{}, fmt.Errorf("Route53 Error: %w.", err)
	}

	pubRes := map[string][]string{}
	for _, res := range opt.Resolvers {
		ns, err := resolveNS(ctx, opt.Domain, res, opt.Timeout)
		if err != nil {
			return Result{}, fmt.Errorf("Resolve NS error, %s: %w.", res, err)
		}
		pubRes[res] = ns
	}

	exp := normalizeAll(opt.Expected)

	ok := true
	if len(exp) > 0 {
		ok = equal(exp, route53NS)
		for _, v := range pubRes {
			ok = ok && equal(route53NS, v)
		}
	} else {
		for _, v := range pubRes {
			ok = ok && equal(route53NS, v)
		}
	}
	return Result{
		Domain:      opt.Domain,
		Expected:    exp,
		Route53NS:   route53NS,
		PublicViews: pubRes,
		OK:          ok,
	}, nil
}

func route53NameServers(ctx context.Context, client *route53.Client, domain string) ([]string, error) {
	listZonesResponse, err := client.ListHostedZonesByName(ctx, &route53.ListHostedZonesByNameInput{
		DNSName: aws.String(domain),
	})
	if err != nil {
		return nil, err
	}

	if len(listZonesResponse.HostedZones) == 0 {
		return nil, fmt.Errorf("No hosted zones for %s.", domain)
	}

	hZones, err := client.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: listZonesResponse.HostedZones[0].Id})
	if err != nil {
		return nil, err
	}

	return normalizeAll(hZones.DelegationSet.NameServers), nil
}

func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(s, ".")
}

func normalizeAll(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, norm(t))
		}
	}
	sort.Strings(out)
	return out
}

func resolveNS(ctx context.Context, domain, server string, timeout time.Duration) ([]string, error) {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	m := &dns.Msg{}
	m.SetQuestion(dns.Fqdn(domain), dns.TypeNS)
	in, _, err := c.ExchangeContext(ctx, m, server)
	if err != nil {
		return nil, err
	}

	if in.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS look-up error, rcode=%s.", dns.RcodeToString[in.Rcode])
	}

	var out []string

	for _, ans := range in.Answer {
		if ns, ok := ans.(*dns.NS); ok {
			out = append(out, norm(ns.Ns))
		}
	}
	sort.Strings(out)
	return out, nil
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
