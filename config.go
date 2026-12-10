package main

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

const (
	defaultPort    = "5000"
	hookPathPrefix = "/open-apis/bot/v2/hook/"
)

type config struct {
	webhookURL string
	token      string
	port       string
	tls        *tlsSettings
}

var allowedWebhookHosts = map[string]struct{}{
	"open.feishu.cn":     {},
	"open.larksuite.com": {},
}

// webhookKey returns the secret portion of a Lark webhook URL, or "".
func webhookKey(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	key := strings.TrimPrefix(parsed.Path, hookPathPrefix)
	if key == parsed.Path {
		return ""
	}
	return key
}

func validateWebhookURL(raw string) error {
	if raw == "" {
		return errors.New("FEISHU_WEBHOOK_URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("FEISHU_WEBHOOK_URL is not a valid URL")
	}
	if parsed.Scheme != "https" {
		return errors.New("FEISHU_WEBHOOK_URL must use https")
	}
	if parsed.User != nil {
		return errors.New("FEISHU_WEBHOOK_URL must not contain credentials")
	}
	if parsed.Port() != "" {
		return errors.New("FEISHU_WEBHOOK_URL must not contain a port")
	}
	if _, ok := allowedWebhookHosts[strings.ToLower(parsed.Hostname())]; !ok {
		return errors.New("FEISHU_WEBHOOK_URL host must be open.feishu.cn or open.larksuite.com")
	}
	if !strings.HasPrefix(parsed.Path, hookPathPrefix) || len(parsed.Path) == len(hookPathPrefix) {
		return errors.New("FEISHU_WEBHOOK_URL path must start with " + hookPathPrefix)
	}
	return nil
}

func loadConfig(getenv func(string) string) (config, error) {
	webhookURL := getenv("FEISHU_WEBHOOK_URL")
	if err := validateWebhookURL(webhookURL); err != nil {
		return config{}, err
	}
	token := getenv("WEBHOOK_TOKEN")
	if token == "" || token == "<no value>" {
		return config{}, errors.New("WEBHOOK_TOKEN is required")
	}
	port := getenv("PORT")
	if port == "" {
		port = defaultPort
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return config{}, errors.New("PORT must be an integer between 1 and 65535")
	}
	tlsSettings, err := loadTLSSettings(getenv)
	if err != nil {
		return config{}, err
	}
	return config{
		webhookURL: webhookURL,
		token:      token,
		port:       strconv.Itoa(portNumber),
		tls:        tlsSettings,
	}, nil
}
