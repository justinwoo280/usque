package cmd

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
)

var registerCmd = &cobra.Command{
	Use:   "register",
	Short: "Register a new client and enroll a device key",
	Long: "Registers a new account and enrolls a device key. Also makes sure that it switches to" +
		" MASQUE mode. Saves the config to a file.",
	Run: func(cmd *cobra.Command, args []string) {
		configPath, _ := cmd.Flags().GetString("config")
		if configPath == "" {
			log.Fatalf("Config path is required")
		}

		if existing, err := config.LoadFullConfig(configPath); err == nil && existing.Account.PrivateKey != "" {
			fmt.Printf("You already have a config at %s. Do you want to overwrite it? (y/n) ", configPath)
			var response string
			if _, err := fmt.Scanln(&response); err != nil {
				log.Fatalf("Failed to read response: %v", err)
			}
			if response != "y" {
				return
			}
		}

		deviceName, _ := cmd.Flags().GetString("name")
		locale, _ := cmd.Flags().GetString("locale")
		model, _ := cmd.Flags().GetString("model")
		jwt, _ := cmd.Flags().GetString("jwt")
		jwtFile, _ := cmd.Flags().GetString("jwt-file")
		zeroTrustTeam, _ := cmd.Flags().GetString("zt-team")
		zeroTrustClientID, _ := cmd.Flags().GetString("zt-client-id")
		zeroTrustSecretFile, _ := cmd.Flags().GetString("zt-client-secret-file")
		acceptTos, _ := cmd.Flags().GetBool("accept-tos")
		var zeroTrustProvider *api.ZeroTrustServiceTokenProvider
		if zeroTrustTeam != "" && !acceptTos {
			log.Fatalf("--zt-team requires --accept-tos so the short-lived enrollment JWT is not obtained before an interactive TOS prompt")
		}

		if jwt != "" && jwtFile != "" {
			log.Fatalf("--jwt and --jwt-file cannot be used together")
		}
		if (jwt != "" || jwtFile != "") && zeroTrustTeam != "" {
			log.Fatalf("--jwt/--jwt-file and --zt-team cannot be used together")
		}
		if jwtFile != "" {
			data, err := os.ReadFile(jwtFile)
			if err != nil {
				log.Fatalf("Failed to read JWT file: %v", err)
			}
			jwt = strings.TrimSpace(string(data))
			if jwt == "" {
				log.Fatalf("JWT file is empty")
			}
		}
		if zeroTrustTeam != "" {
			if zeroTrustClientID == "" {
				zeroTrustClientID = os.Getenv("USQUE_ZT_CLIENT_ID")
			}
			zeroTrustSecret := ""
			if zeroTrustSecretFile != "" {
				data, err := os.ReadFile(zeroTrustSecretFile)
				if err != nil {
					log.Fatalf("Failed to read Zero Trust service-token secret file: %v", err)
				}
				zeroTrustSecret = strings.TrimSpace(string(data))
			} else {
				zeroTrustSecret = os.Getenv("USQUE_ZT_CLIENT_SECRET")
			}
			provider, err := api.NewZeroTrustServiceTokenProvider(zeroTrustTeam, zeroTrustClientID, zeroTrustSecret)
			if err != nil {
				log.Fatalf("Failed to configure Zero Trust service-token authentication: %v", err)
			}
			zeroTrustProvider = provider
			token, err := provider.Token(context.Background())
			if err != nil {
				log.Fatalf("Failed to obtain Zero Trust enrollment JWT: %v", err)
			}
			jwt = token.Value
			log.Printf("Obtained Zero Trust enrollment JWT (expires %s)", token.ExpiresAt.UTC().Format(time.RFC3339))
		}

		if jwt != "" {
			log.Printf("Registering with locale %s and model %s using jwt authentication", locale, model)
		} else {
			log.Printf("Registering with locale %s and model %s", locale, model)
		}

		accountData, err := api.Register(model, locale, jwt, acceptTos)
		if err != nil && zeroTrustProvider != nil && zeroTrustAuthError(err) {
			log.Printf("Initial Zero Trust enrollment JWT was rejected; obtaining a fresh JWT and retrying registration...")
			token, refreshErr := zeroTrustProvider.Refresh(context.Background())
			if refreshErr != nil {
				log.Fatalf("Failed to refresh Zero Trust enrollment JWT: %v", refreshErr)
			}
			accountData, err = api.Register(model, locale, token.Value, acceptTos)
		}
		if err != nil {
			log.Fatalf("Failed to register: %v", err)
		}

		privKey, pubKey, err := internal.GenerateEcKeyPair()
		if err != nil {
			log.Fatalf("Failed to generate key pair: %v", err)
		}

		log.Printf("Enrolling device key...")

		updatedAccountData, apiErr, err := api.EnrollKey(accountData, pubKey, deviceName)
		if err != nil {
			if apiErr != nil {
				log.Fatalf("Failed to enroll key: %v (API errors: %s)", err, apiErr.ErrorsAsString("; "))
			}
			log.Fatalf("Failed to enroll key: %v", err)
		}

		log.Printf("Successful registration. Saving config...")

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
		if err := fc.SaveFullConfig(configPath); err != nil {
			log.Fatalf("Failed to save config: %v", err)
		}

		log.Printf("Config saved to %s", configPath)
	},
}

func zeroTrustAuthError(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "401") ||
		strings.Contains(message, "403") ||
		strings.Contains(message, "jwt") ||
		strings.Contains(message, "access denied")
}

func init() {
	registerCmd.Flags().StringP("locale", "l", internal.DefaultLocale, "locale")
	registerCmd.Flags().StringP("model", "m", internal.DefaultModel, "model")
	registerCmd.Flags().StringP("name", "n", "", "device name")
	registerCmd.Flags().String("jwt", "", "team token")
	registerCmd.Flags().String("jwt-file", "", "read a one-time Zero Trust enrollment JWT from a file")
	registerCmd.Flags().String("zt-team", "", "Zero Trust team name; obtains a fresh JWT using an Access Service Token")
	registerCmd.Flags().String("zt-client-id", "", "Access Service Token client ID (or USQUE_ZT_CLIENT_ID)")
	registerCmd.Flags().String("zt-client-secret-file", "", "read the Access Service Token client secret from a file (or use USQUE_ZT_CLIENT_SECRET)")
	registerCmd.Flags().BoolP("accept-tos", "a", false, "accept Cloudflare TOS (not interactive setup)")
	rootCmd.AddCommand(registerCmd)
}
