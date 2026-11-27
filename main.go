package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/joho/godotenv"
	"gopkg.in/yaml.v3"
)

type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type JWTClaims struct {
	AppDisplayName string   `json:"app_displayname" yaml:"app_displayname"`
	TID            string   `json:"tid" yaml:"tid"`
	Roles          []string `json:"roles" yaml:"roles"`
}

func decodeJWTClaims(token string) (JWTClaims, error) {
	var claims JWTClaims
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return claims, fmt.Errorf("invalid JWT token")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, err
	}

	err = json.Unmarshal(payload, &claims)
	return claims, err
}

func requestAccessToken(clientID, clientSecret, scope, endpoint string) (TokenResponse, error) {
	var tokenResp TokenResponse

	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {scope},
		"grant_type":    {"client_credentials"},
	}

	resp, err := http.PostForm(endpoint, form)
	if err != nil {
		return tokenResp, err
	}
	defer resp.Body.Close()

	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return tokenResp, err
	}

	if tokenResp.Error != "" {
		return tokenResp, fmt.Errorf("token error (%s): %s", tokenResp.Error, strings.TrimSpace(tokenResp.ErrorDescription))
	}

	if resp.StatusCode != http.StatusOK || tokenResp.AccessToken == "" {
		return tokenResp, fmt.Errorf("unexpected token response (HTTP %d): empty access_token", resp.StatusCode)
	}
	return tokenResp, nil
}

func main() {
	_ = godotenv.Load()

	tenantID := os.Getenv("AZURE_TENANT_ID")
	endpoint := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenantID)

	tokenResp, err := requestAccessToken(
		os.Getenv("AZURE_CLIENT_ID"),
		os.Getenv("AZURE_CLIENT_SECRET"),
		os.Getenv("AZURE_SCOPE"),
		endpoint,
	)
	if err != nil {
		log.Fatal(err)
	}
	claims, err := decodeJWTClaims(tokenResp.AccessToken)
	if err != nil {
		log.Fatal(err)
	}

	out, err := yaml.Marshal(claims)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Print(string(out))
}