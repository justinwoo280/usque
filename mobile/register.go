//go:build android

package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
)

// RegisterAccount registers a new WARP account and returns a FullConfig JSON string.
//
// Parameters:
//   - jwt: Cloudflare ZeroTrust team token (empty string for regular WARP)
//   - deviceName: name for this device (empty string for auto-generated)
//
// Returns JSON config string on success, or "error: <message>" on failure.
func RegisterAccount(jwt string, deviceName string) string {
	return registerAccount(jwt, "", deviceName)
}

// RegisterAccountWithServiceToken obtains a short-lived Zero Trust enrollment
// JWT from the team's /warp endpoint using an Access Service Token, then
// registers the device. The service-token secret and the enrollment JWT are
// held only in memory and are not written to the returned config.
//
// Parameters:
//   - team: Zero Trust team name or https://<team>.cloudflareaccess.com.
//   - clientID: Access Service Token client ID.
//   - clientSecret: Access Service Token client secret.
//   - deviceName: name for this device (empty string for auto-generated).
//
// Returns JSON config string on success, or "error: <message>" on failure.
func RegisterAccountWithServiceToken(team string, clientID string, clientSecret string, deviceName string) string {
	provider, err := api.NewZeroTrustServiceTokenProvider(team, clientID, clientSecret)
	if err != nil {
		return "error: zero trust authentication setup failed: " + err.Error()
	}
	token, err := provider.Token(context.Background())
	if err != nil {
		return "error: zero trust JWT acquisition failed: " + err.Error()
	}
	result := registerAccount(token.Value, team, deviceName)
	if isZeroTrustAuthError(result) {
		refreshed, refreshErr := provider.Refresh(context.Background())
		if refreshErr != nil {
			return "error: zero trust JWT refresh failed: " + refreshErr.Error()
		}
		result = registerAccount(refreshed.Value, team, deviceName)
	}
	return result
}

func isZeroTrustAuthError(result string) bool {
	message := strings.ToLower(result)
	return strings.Contains(message, "401") ||
		strings.Contains(message, "403") ||
		strings.Contains(message, "jwt") ||
		strings.Contains(message, "access denied")
}

func registerAccount(jwt string, zeroTrustTeam string, deviceName string) string {
	acceptTos := true

	accountData, err := api.Register(internal.DefaultModel, internal.DefaultLocale, jwt, acceptTos)
	if err != nil {
		return "error: register failed: " + err.Error()
	}

	privKey, pubKey, err := internal.GenerateEcKeyPair()
	if err != nil {
		return "error: key generation failed: " + err.Error()
	}

	updatedAccountData, apiErr, err := api.EnrollKey(accountData, pubKey, deviceName)
	if err != nil {
		if apiErr != nil {
			return "error: enroll failed: " + err.Error() + " (" + apiErr.ErrorsAsString("; ") + ")"
		}
		return "error: enroll failed: " + err.Error()
	}

	acct := config.AccountConfig{
		PrivateKey:     base64.StdEncoding.EncodeToString(privKey),
		ZeroTrustTeam:  zeroTrustTeam,
		EndpointV4:     updatedAccountData.Config.Peers[0].Endpoint.V4[:len(updatedAccountData.Config.Peers[0].Endpoint.V4)-2],
		EndpointV6:     updatedAccountData.Config.Peers[0].Endpoint.V6[1 : len(updatedAccountData.Config.Peers[0].Endpoint.V6)-3],
		EndpointH2V4:   config.DefaultEndpointH2V4,
		EndpointPubKey: updatedAccountData.Config.Peers[0].PublicKey,
		License:        updatedAccountData.Account.License,
		ID:             updatedAccountData.ID,
		AccessToken:    accountData.Token,
		IPv4:           updatedAccountData.Config.Interface.Addresses.V4,
		IPv6:           updatedAccountData.Config.Interface.Addresses.V6,
	}

	fc := config.NewDefaultFullConfig(acct)
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return "error: marshal config failed: " + err.Error()
	}

	return string(data)
}
