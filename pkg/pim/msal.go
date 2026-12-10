/*
Copyright © 2026 netr0m <netr0m@pm.me>
*/
package pim

import (
	"context"
	"fmt"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/public"
)

func acquireGraphToken(clientID, tenantID string, scopes []string, cachePath, authorityHost, authMethod string, unencryptedCache bool) (string, error) {
	tokenCache, err := newGraphTokenCache(cachePath, unencryptedCache)
	if err != nil {
		return "", err
	}
	client, err := public.New(
		clientID,
		public.WithAuthority(fmt.Sprintf("https://%s/%s", authorityHost, tenantID)),
		public.WithCache(tokenCache),
	)
	if err != nil {
		return "", fmt.Errorf("failed to create MSAL client: %w", err)
	}

	ctx := context.Background()

	if accounts, err := client.Accounts(ctx); err == nil && len(accounts) > 0 {
		result, err := client.AcquireTokenSilent(ctx, scopes, public.WithSilentAccount(accounts[0]))
		if err == nil {
			return result.AccessToken, nil
		}
	}

	if authMethod == AUTH_METHOD_BROWSER {
		result, err := client.AcquireTokenInteractive(ctx, scopes, public.WithRedirectURI("http://localhost"))
		if err != nil {
			return "", fmt.Errorf("failed to complete browser login: %w", err)
		}
		return result.AccessToken, nil
	}

	deviceCode, err := client.AcquireTokenByDeviceCode(ctx, scopes)
	if err != nil {
		return "", fmt.Errorf("failed to start device code login: %w", err)
	}

	fmt.Println(deviceCode.Result.Message) //nolint:forbidigo

	result, err := deviceCode.AuthenticationResult(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to complete device code login: %w", err)
	}

	return result.AccessToken, nil
}
