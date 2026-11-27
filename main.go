package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"gopkg.in/yaml.v3"
)

type TokenResponse struct {
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	ExtExpiresIn int    `json:"ext_expires_in"`
	AccessToken  string `json:"access_token"`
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
		return claims, fmt.Errorf("token JWT inválido")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, fmt.Errorf("error decodificando base64: %w", err)
	}

	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return claims, fmt.Errorf("error parseando claims: %w", err)
	}

	return claims, nil
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Fatalf("error cargando archivo .env: %v", err)
	}

	tenantID := os.Getenv("AZURE_TENANT_ID")
	clientID := os.Getenv("AZURE_CLIENT_ID")
	clientSecret := os.Getenv("AZURE_CLIENT_SECRET")
	scope := os.Getenv("AZURE_SCOPE")

	if tenantID == "" || clientID == "" || clientSecret == "" || scope == "" {
		log.Fatal("faltan variables de entorno requeridas en el archivo .env")
	}

	endpoint := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenantID)

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", scope)
	form.Set("grant_type", "client_credentials")

	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		log.Fatalf("error creando la petición: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("error enviando la petición: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		log.Fatalf("error HTTP %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		log.Fatalf("error decodificando JSON: %v", err)
	}

	claims, err := decodeJWTClaims(tokenResp.AccessToken)
	if err != nil {
		log.Fatalf("error decodificando claims del token: %v", err)
	}

	yamlBytes, err := yaml.Marshal(claims)
	if err != nil {
		log.Fatalf("error generando YAML: %v", err)
	}

	fmt.Print(string(yamlBytes))
}